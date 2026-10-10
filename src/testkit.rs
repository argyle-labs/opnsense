//! Mocked `http.request` capability for driving lib functions without a firewall.

use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;

use plugin_toolkit::abi::{HttpRequest, HttpResponse};
use plugin_toolkit::reqwest;

use crate::Config;

/// One request the code under test issued.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub method: String,
    pub url: String,
    pub body: String,
}

impl Seen {
    pub fn path(&self) -> &str {
        self.url.split('?').next().unwrap_or(&self.url)
    }
}

/// `(method, path suffix, status, body)`. Routes matching the same request are
/// consumed in order; the last match is sticky so polls can repeat it.
pub(crate) type Route<'a> = (&'a str, &'a str, u16, &'a str);

/// Run `f` against a mock answering only `routes`; any other request panics.
/// Returns `f`'s output and every request seen, in order.
pub(crate) fn run<T, Fut>(
    routes: &[Route<'_>],
    f: impl FnOnce(reqwest::Client, Config) -> Fut,
) -> (T, Vec<Seen>)
where
    Fut: Future<Output = T>,
{
    let mut routes: Vec<(String, String, u16, String, bool)> = routes
        .iter()
        .map(|(m, p, s, b)| (m.to_string(), p.to_string(), *s, b.to_string(), false))
        .collect();
    let seen = Rc::new(RefCell::new(Vec::<Seen>::new()));
    let log = seen.clone();
    let sink = Box::new(move |cap: &str, op: &str| {
        assert_eq!(cap, "http.request");
        let req: HttpRequest = plugin_toolkit::serde_json::from_str(op).unwrap();
        let s = Seen {
            method: req.method.clone(),
            url: req.url.clone(),
            body: String::from_utf8_lossy(&req.body).into_owned(),
        };
        let matching: Vec<usize> = routes
            .iter()
            .enumerate()
            .filter(|(_, (m, p, ..))| *m == s.method && s.path().ends_with(p.as_str()))
            .map(|(i, _)| i)
            .collect();
        let idx = matching
            .iter()
            .copied()
            .find(|i| !routes[*i].4)
            .or(matching.last().copied())
            .unwrap_or_else(|| panic!("unexpected request {} {}", s.method, s.url));
        routes[idx].4 = true;
        let (_, _, status, body, _) = &routes[idx];
        log.borrow_mut().push(s);
        Ok::<String, String>(
            plugin_toolkit::serde_json::to_string(&HttpResponse {
                status: *status,
                headers: vec![],
                body: body.as_bytes().to_vec(),
            })
            .unwrap(),
        )
    });
    let cfg = Config::new("https://10.0.0.1", "k", "s").insecure(true);
    let out = plugin_toolkit::capsink::with_cap_sink(sink, || {
        // Paused clock: sleeps auto-advance, so no test waits on real time.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        rt.block_on(async {
            let client = cfg.build_client().unwrap();
            f(client, cfg).await
        })
    });
    let seen = seen.borrow().clone();
    (out, seen)
}
