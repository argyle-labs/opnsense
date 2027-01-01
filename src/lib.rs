#![allow(clippy::disallowed_types)]

pub mod firewall;
pub mod instance;
#[cfg(test)]
mod mock;
pub mod tunnel;

use plugin_toolkit::reqwest;
use plugin_toolkit::secrets::Secret;
use plugin_toolkit::serde_json::Value;
use plugin_toolkit::service::{
    BoxFuture, Routes, Runtime, ServiceBackend, ServiceError, ServiceStatus, WorkloadSpec,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

#[derive(Debug, Clone)]
pub struct OpnsenseBackend {
    provider: &'static str,
}

impl OpnsenseBackend {
    pub fn new(provider: &'static str) -> Self {
        Self { provider }
    }
}

impl ServiceBackend for OpnsenseBackend {
    fn provider(&self) -> &str {
        self.provider
    }

    fn runtimes(&self) -> Vec<Runtime> {
        vec![Runtime::Vm]
    }

    fn default_port(&self) -> u16 {
        443
    }

    fn data_paths(&self) -> Vec<String> {
        vec!["/conf".to_string()]
    }

    fn workload_spec<'a>(
        &'a self,
        _runtime: Runtime,
        _instance: &'a str,
        _routes: &'a Routes,
    ) -> BoxFuture<'a, Result<WorkloadSpec, ServiceError>> {
        Box::pin(async move { Err(ServiceError::unimplemented("opnsense.workload_spec")) })
    }

    fn configure<'a>(
        &'a self,
        _instance: &'a str,
        _routes: &'a Routes,
        _config: &'a str,
    ) -> BoxFuture<'a, Result<(), ServiceError>> {
        Box::pin(async move { Err(ServiceError::unimplemented("opnsense.configure")) })
    }

    fn status<'a>(
        &'a self,
        instance: &'a str,
        _routes: &'a Routes,
    ) -> BoxFuture<'a, Result<ServiceStatus, ServiceError>> {
        Box::pin(async move {
            let cfg = instance::resolve_config(instance)
                .map_err(|e| ServiceError::Other(format!("{e:#}")))?;
            let client = cfg
                .build_client()
                .map_err(|e| ServiceError::Transport(e.to_string()))?;
            let state = status(&client, &cfg)
                .await
                .map_err(|e| ServiceError::Transport(e.to_string()))?;
            Ok(resolver_status(&state))
        })
    }
}

pub fn resolver_status(state: &ServiceState) -> ServiceStatus {
    let run_state = state.status.as_deref().unwrap_or("unknown");
    ServiceStatus {
        healthy: run_state == "running",
        detail: format!("unbound {run_state}"),
        ..Default::default()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceState {
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SearchResult<T> {
    #[serde(default = "Vec::new")]
    rows: Vec<T>,
}

#[derive(Debug, Deserialize)]
struct WriteResult {
    #[serde(default)]
    result: String,
}

#[derive(Debug, Error)]
pub enum OpnsenseError {
    #[error("opnsense transport: {0}")]
    Transport(String),
    #[error("opnsense api error (status {status}): {body}")]
    Api { status: u16, body: String },
    #[error("opnsense rejected the write (result={result}): {body}")]
    Rejected { result: String, body: String },
    #[error("malformed opnsense response: {0}")]
    Malformed(String),
    #[error("alias saved but not applied (uuid {uuid}, restored: {compensated}): {reason}")]
    NotApplied {
        uuid: String,
        compensated: bool,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct Config {
    pub base_url: String,
    pub api_key: Secret<String>,
    pub api_secret: Secret<String>,
    pub insecure: bool,
}

impl Config {
    pub fn build_client(&self) -> Result<reqwest::Client, OpnsenseError> {
        plugin_toolkit::api_client::ApiClientBuilder::new()
            .basic_auth(&self.api_key, &self.api_secret)
            .and_then(|b| b.insecure(self.insecure).build())
            .map_err(|e| OpnsenseError::Transport(format!("client build: {e}")))
    }

    fn api_url(&self, path: &str) -> String {
        format!(
            "{}/api/{}",
            self.base_url.trim_end_matches('/'),
            path.trim_start_matches('/')
        )
    }
}

fn transport(e: impl std::fmt::Display) -> OpnsenseError {
    OpnsenseError::Transport(e.to_string())
}

async fn body_of(resp: reqwest::Response) -> Result<String, OpnsenseError> {
    let status = resp.status();
    let body = resp.text().await.map_err(transport)?;
    if status.is_success() {
        Ok(body)
    } else {
        Err(OpnsenseError::Api {
            status: status.as_u16(),
            body,
        })
    }
}

fn parse<T: DeserializeOwned>(body: &str) -> Result<T, OpnsenseError> {
    plugin_toolkit::serde_json::from_str(body).map_err(|e| OpnsenseError::Malformed(e.to_string()))
}

async fn get_json<T: DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
) -> Result<T, OpnsenseError> {
    parse(&body_of(client.get(url).send().await.map_err(transport)?).await?)
}

async fn post_json(
    client: &reqwest::Client,
    url: &str,
    body: &Value,
) -> Result<Value, OpnsenseError> {
    parse(
        &body_of(
            client
                .post(url)
                .json(body)
                .send()
                .await
                .map_err(transport)?,
        )
        .await?,
    )
}

async fn post_write(
    client: &reqwest::Client,
    url: &str,
    body: &Value,
) -> Result<(), OpnsenseError> {
    let value = post_json(client, url, body).await?;
    let wr: WriteResult = plugin_toolkit::serde_json::from_value(value.clone())
        .map_err(|e| OpnsenseError::Malformed(e.to_string()))?;
    if wr.result == "saved" {
        Ok(())
    } else {
        Err(OpnsenseError::Rejected {
            result: wr.result,
            body: value.to_string(),
        })
    }
}

fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64() == Some(1),
        Value::String(s) => s == "1",
        _ => false,
    }
}

fn alias_content_entries(content: &Value) -> Vec<String> {
    match content {
        Value::String(s) => s
            .split(['\n', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
        Value::Object(map) => map
            .iter()
            .filter(|(_, opt)| opt.get("selected").is_some_and(truthy))
            .map(|(key, _)| key.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn value_str(row: &Value, key: &str) -> Option<String> {
    match row.get(key)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn value_u64(row: &Value, key: &str) -> Option<u64> {
    match row.get(key)? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireguardPeerHandshake {
    pub interface: String,
    pub peer: String,
    pub public_key: String,
    pub endpoint: Option<String>,
    pub latest_handshake: Option<u64>,
}

fn is_wg_device(name: &str) -> bool {
    name.strip_prefix("wg")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn show_device(row: &Value) -> Option<String> {
    ["ifname", "if"]
        .iter()
        .filter_map(|k| value_str(row, k))
        .find(|d| is_wg_device(d))
}

pub fn handshakes(rows: &[Value]) -> Vec<WireguardPeerHandshake> {
    rows.iter()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("peer"))
        .map(|r| WireguardPeerHandshake {
            interface: show_device(r).unwrap_or_default(),
            peer: value_str(r, "name").unwrap_or_default(),
            public_key: value_str(r, "public-key").unwrap_or_default(),
            endpoint: value_str(r, "endpoint").filter(|e| e != "(none)"),
            latest_handshake: value_u64(r, "latest-handshake").filter(|t| *t > 0),
        })
        .collect()
}

pub async fn wireguard_handshakes(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<WireguardPeerHandshake>, OpnsenseError> {
    let url = cfg.api_url("wireguard/service/show");
    let result: SearchResult<Value> = get_json(client, &url).await?;
    Ok(handshakes(&result.rows))
}

pub async fn status(client: &reqwest::Client, cfg: &Config) -> Result<ServiceState, OpnsenseError> {
    get_json(client, &cfg.api_url("unbound/service/status")).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::serde_json::json;

    #[test]
    fn api_url_joins_cleanly() {
        let cfg = mock::config();
        assert_eq!(
            cfg.api_url("/unbound/service/status"),
            "https://10.0.0.1/api/unbound/service/status"
        );
    }

    #[test]
    fn running_unbound_is_healthy() {
        let up = ServiceState {
            status: Some("running".into()),
        };
        assert!(resolver_status(&up).healthy);
        assert!(!resolver_status(&ServiceState { status: None }).healthy);
    }

    #[test]
    fn handshakes_read_peers_and_skip_missing_handshakes() {
        let rows = vec![
            json!({"type":"interface","ifname":"wg0"}),
            json!({"type":"peer","ifname":"wg0","name":"fresh","public-key":"a","endpoint":"10.0.0.2:51820","latest-handshake":990}),
            json!({"type":"peer","ifname":"PIA_Vancouver","if":"wg4","name":"old","public-key":"b","latest-handshake":"100"}),
            json!({"type":"peer","ifname":"wg0","name":"never","public-key":"c","endpoint":"(none)","latest-handshake":0}),
        ];
        let peers = handshakes(&rows);
        assert_eq!(peers.len(), 3);
        assert_eq!(peers[0].latest_handshake, Some(990));
        assert_eq!(peers[1].interface, "wg4");
        assert_eq!(peers[1].latest_handshake, Some(100));
        assert_eq!(peers[2].latest_handshake, None);
        assert_eq!(peers[2].endpoint, None);
    }
}
