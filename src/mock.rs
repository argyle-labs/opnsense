use plugin_toolkit::abi::{HttpRequest, HttpResponse};
use plugin_toolkit::reqwest;
use std::sync::{Arc, Mutex};

use crate::{Config, OpnsenseError};
use plugin_toolkit::secrets::Secret;

type Calls = Arc<Mutex<Vec<(String, String)>>>;
pub type Route = (&'static str, &'static str, Vec<(u16, String)>);

pub fn config() -> Config {
    Config {
        base_url: "https://10.0.0.1".into(),
        api_key: Secret::new("k".into()),
        api_secret: Secret::new("s".into()),
        insecure: true,
    }
}

pub fn with_mock<T>(
    routes: Vec<Route>,
    f: impl AsyncFnOnce(&reqwest::Client, &Config) -> Result<T, OpnsenseError>,
) -> (Result<T, OpnsenseError>, Vec<(String, String)>) {
    let calls: Calls = Arc::default();
    let log = calls.clone();
    let hits: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(vec![0; routes.len()]));
    let sink = Box::new(move |cap: &str, op: &str| {
        assert_eq!(cap, "http.request");
        let req: HttpRequest = plugin_toolkit::serde_json::from_str(op).unwrap();
        log.lock()
            .unwrap()
            .push((req.method.clone(), req.url.clone()));
        let i = routes
            .iter()
            .position(|(m, suffix, _)| *m == req.method && req.url.ends_with(suffix))
            .unwrap_or_else(|| panic!("unexpected request {} {}", req.method, req.url));
        let mut hits = hits.lock().unwrap();
        let replies = &routes[i].2;
        let (status, body) = &replies[hits[i].min(replies.len() - 1)];
        hits[i] += 1;
        if *status == 0 {
            return Err("timed out".to_string());
        }
        Ok::<String, String>(
            plugin_toolkit::serde_json::to_string(&HttpResponse {
                status: *status,
                headers: vec![],
                body: body.as_bytes().to_vec(),
            })
            .unwrap(),
        )
    });
    let cfg = config();
    let result = plugin_toolkit::capsink::with_cap_sink(sink, || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let client = cfg.build_client()?;
            f(&client, &cfg).await
        })
    });
    let calls = calls.lock().unwrap().clone();
    (result, calls)
}
