//! WireGuard tunnel health from `GET /api/wireguard/service/show` (`wg show all dump`).
//!
//! Handshake age is the tunnel's liveness signal: PIA does not answer ICMP on
//! the tunnel VIP, so gateway monitoring reports a live tunnel as down.

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::Value;
use serde::{Deserialize, Serialize};

use crate::{Config, OpnsenseError, SearchResult, get_json};

/// A peer older than this (seconds since the last handshake) is stale. WireGuard
/// re-handshakes every ~120s on an active tunnel.
pub const DEFAULT_STALE_AFTER_SECS: u64 = 180;

/// One row of `wireguard/service/show`. Counters arrive as numbers or strings.
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ShowRow {
    #[serde(default, rename = "if")]
    pub interface: String,
    #[serde(default, rename = "type")]
    pub kind: String,
    /// Instance name for this row's interface.
    #[serde(default)]
    pub ifname: String,
    /// Peer (client) name for peer rows.
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "public-key")]
    pub public_key: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default, rename = "latest-handshake-age")]
    pub handshake_age: Value,
    #[serde(default, rename = "transfer-rx")]
    pub rx: Value,
    #[serde(default, rename = "transfer-tx")]
    pub tx: Value,
}

pub(crate) fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PeerHealth {
    pub peer: String,
    pub public_key: String,
    /// `host:port`, or `None` when WireGuard reports `(none)`.
    pub endpoint: Option<String>,
    /// `None` when the peer has never completed a handshake.
    pub handshake_age_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub stale: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TunnelHealth {
    pub instance: String,
    /// Kernel interface, e.g. `wg4`.
    pub interface: String,
    pub stale_after_secs: u64,
    /// True when at least one peer handshook within `stale_after_secs`.
    pub healthy: bool,
    pub peers: Vec<PeerHealth>,
}

/// Every interface and peer row WireGuard reports.
pub(crate) async fn show(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<ShowRow>, OpnsenseError> {
    let rows: SearchResult<ShowRow> =
        get_json(client, &cfg.api_url("wireguard/service/show")).await?;
    Ok(rows.rows)
}

/// Pick the instance: `wanted` matches an instance name (case-insensitive) or
/// interface; with no `wanted`, the single instance whose name contains `pia`.
fn select_instance(
    rows: &[ShowRow],
    wanted: Option<&str>,
) -> Result<(String, String), OpnsenseError> {
    let mut instances: Vec<(String, String)> = rows
        .iter()
        .filter(|r| r.kind == "interface")
        .map(|r| (r.ifname.clone(), r.interface.clone()))
        .collect();
    instances.dedup();
    let candidates: Vec<(String, String)> = match wanted {
        Some(w) => instances
            .into_iter()
            .filter(|(name, iface)| name.eq_ignore_ascii_case(w) || iface == w)
            .collect(),
        None => instances
            .into_iter()
            .filter(|(name, _)| name.to_ascii_lowercase().contains("pia"))
            .collect(),
    };
    match <[(String, String); 1]>::try_from(candidates) {
        Ok([one]) => Ok(one),
        Err(none) if none.is_empty() => Err(OpnsenseError::NotFound {
            kind: "wireguard instance",
            selector: wanted.unwrap_or("*pia*").to_string(),
        }),
        Err(many) => Err(OpnsenseError::InvalidArgument(format!(
            "{} wireguard instances match ({}); pass --instance",
            many.len(),
            many.iter()
                .map(|(n, i)| format!("{n}/{i}"))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Handshake-age health of one WireGuard instance and its peers.
pub(crate) fn health_of(
    rows: &[ShowRow],
    instance: Option<&str>,
    stale_after_secs: u64,
) -> Result<TunnelHealth, OpnsenseError> {
    let (name, interface) = select_instance(rows, instance)?;
    let peers: Vec<PeerHealth> = rows
        .iter()
        .filter(|r| r.kind == "peer" && r.interface == interface)
        .map(|r| {
            let age = as_u64(&r.handshake_age);
            PeerHealth {
                peer: r.name.clone(),
                public_key: r.public_key.clone(),
                endpoint: Some(r.endpoint.clone()).filter(|e| !e.is_empty() && e != "(none)"),
                handshake_age_secs: age,
                rx_bytes: as_u64(&r.rx).unwrap_or(0),
                tx_bytes: as_u64(&r.tx).unwrap_or(0),
                stale: age.is_none_or(|a| a > stale_after_secs),
            }
        })
        .collect();
    Ok(TunnelHealth {
        instance: name,
        interface,
        stale_after_secs,
        healthy: peers.iter().any(|p| !p.stale),
        peers,
    })
}

/// Read-only tunnel health for `instance` (see [`select_instance`]).
pub async fn tunnel_health(
    client: &reqwest::Client,
    cfg: &Config,
    instance: Option<&str>,
    stale_after_secs: u64,
) -> Result<TunnelHealth, OpnsenseError> {
    health_of(&show(client, cfg).await?, instance, stale_after_secs)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testkit::{Route, run};

    /// Two instances: `PIA` on wg4 (one live, one never-handshaken peer) and
    /// `office` on wg1.
    pub(crate) const SHOW: &str = r#"{"rows":[
        {"if":"wg4","type":"interface","ifname":"PIA","name":"","public-key":"srvkey"},
        {"if":"wg4","type":"peer","ifname":"PIA","name":"pia-ca","public-key":"pk-ca",
         "endpoint":"203.0.113.10:1337","latest-handshake":1700000000,"latest-handshake-age":42,
         "transfer-rx":"1000","transfer-tx":500,"peer-status":"online"},
        {"if":"wg4","type":"peer","ifname":"PIA","name":"pia-nl","public-key":"pk-nl",
         "endpoint":"(none)","latest-handshake":0,"latest-handshake-age":null,
         "transfer-rx":0,"transfer-tx":0,"peer-status":"offline"},
        {"if":"wg1","type":"interface","ifname":"office","public-key":"k2"},
        {"if":"wg1","type":"peer","ifname":"office","name":"laptop","public-key":"pk-l",
         "latest-handshake-age":9000}
    ]}"#;

    fn health(
        show: &str,
        instance: Option<&'static str>,
        stale: u64,
    ) -> Result<TunnelHealth, OpnsenseError> {
        let routes: [Route; 1] = [("GET", "/api/wireguard/service/show", 200, show)];
        run(&routes, |c, cfg| async move {
            tunnel_health(&c, &cfg, instance, stale).await
        })
        .0
    }

    #[test]
    fn discovers_the_pia_instance_and_ages_peers() {
        let h = health(SHOW, None, DEFAULT_STALE_AFTER_SECS).unwrap();
        assert_eq!((h.instance.as_str(), h.interface.as_str()), ("PIA", "wg4"));
        assert!(h.healthy);
        assert_eq!(h.peers.len(), 2, "peers of other instances are excluded");
        let ca = &h.peers[0];
        assert_eq!(ca.handshake_age_secs, Some(42));
        assert_eq!(ca.endpoint.as_deref(), Some("203.0.113.10:1337"));
        assert_eq!((ca.rx_bytes, ca.tx_bytes), (1000, 500));
        assert!(!ca.stale);
        let nl = &h.peers[1];
        assert_eq!(nl.endpoint, None);
        assert!(nl.stale, "a never-handshaken peer is stale");
    }

    #[test]
    fn stale_threshold_is_exclusive() {
        let h = health(SHOW, Some("PIA"), 42).unwrap();
        assert!(h.healthy, "age == threshold is still fresh");
        let h = health(SHOW, Some("PIA"), 41).unwrap();
        assert!(!h.healthy);
    }

    #[test]
    fn selects_by_interface_or_name() {
        let h = health(SHOW, Some("wg1"), 180).unwrap();
        assert_eq!(h.instance, "office");
        assert!(!h.healthy);
        assert_eq!(health(SHOW, Some("pia"), 180).unwrap().interface, "wg4");
    }

    #[test]
    fn missing_or_ambiguous_instance_errors() {
        let err = health(SHOW, Some("nope"), 180).unwrap_err();
        assert!(matches!(err, OpnsenseError::NotFound { .. }), "{err}");
        let two = r#"{"rows":[
            {"if":"wg2","type":"interface","ifname":"pia_a"},
            {"if":"wg3","type":"interface","ifname":"pia_b"}]}"#;
        let err = health(two, None, 180).unwrap_err();
        assert!(err.to_string().contains("pia_a/wg2, pia_b/wg3"), "{err}");
    }
}
