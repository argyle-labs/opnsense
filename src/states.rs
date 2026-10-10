//! Kill pf states for given hosts (`pfctl -k <ip>` over REST).
//!
//! After a gateway or peer change, existing states keep the old route-to
//! next hop, so the routed hosts stay on the dead path until their states
//! are dropped (#16: mandatory after any gateway/route change).

use std::net::IpAddr;

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::{Config, OpnsenseError, post_json};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FlushResult {
    pub host: String,
    pub dropped_states: Option<u64>,
    pub error: Option<String>,
}

/// Parse `--flush-host` values; every one must be an IP address.
pub fn parse_hosts(hosts: &[String]) -> Result<Vec<IpAddr>, OpnsenseError> {
    hosts
        .iter()
        .map(|h| {
            h.trim()
                .parse()
                .map_err(|_| OpnsenseError::InvalidArgument(format!("{h:?} is not an IP address")))
        })
        .collect()
}

/// Plan-step text for flushing `hosts`.
pub fn steps(hosts: &[IpAddr]) -> Vec<String> {
    hosts
        .iter()
        .map(|h| format!("POST diagnostics/firewall/killStates filter={h}"))
        .collect()
}

/// Kill every state involving each host. Failures are reported per host;
/// one failing host does not stop the others.
pub async fn flush(client: &reqwest::Client, cfg: &Config, hosts: &[IpAddr]) -> Vec<FlushResult> {
    let mut out = Vec::with_capacity(hosts.len());
    for h in hosts {
        let r = post_json(
            client,
            &cfg.api_url("diagnostics/firewall/killStates"),
            &json!({"filter": h.to_string()}),
        )
        .await;
        out.push(match r {
            Ok(v) => FlushResult {
                host: h.to_string(),
                dropped_states: dropped(&v),
                error: None,
            },
            Err(e) => FlushResult {
                host: h.to_string(),
                dropped_states: None,
                error: Some(e.to_string()),
            },
        });
    }
    out
}

fn dropped(v: &Value) -> Option<u64> {
    match v.get("dropped_states")? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::run;

    #[test]
    fn rejects_non_ip_hosts() {
        assert!(parse_hosts(&["10.0.0.5".into(), "sab.lan".into()]).is_err());
        assert_eq!(parse_hosts(&[" 10.0.0.5 ".into()]).unwrap().len(), 1);
    }

    #[test]
    fn flushes_each_host_and_reports_failures_per_host() {
        let routes = [
            (
                "POST",
                "/api/diagnostics/firewall/killStates",
                200,
                r#"{"result":"ok","dropped_states":"7"}"#,
            ),
            ("POST", "/api/diagnostics/firewall/killStates", 500, "{}"),
        ];
        let hosts = parse_hosts(&["10.0.0.5".into(), "10.0.0.6".into()]).unwrap();
        let (r, seen) = run(
            &routes,
            |c, cfg| async move { flush(&c, &cfg, &hosts).await },
        );
        assert_eq!(r[0].dropped_states, Some(7));
        assert!(r[0].error.is_none());
        assert!(r[1].error.is_some());
        assert_eq!(seen[0].body, r#"{"filter":"10.0.0.5"}"#);
        assert_eq!(seen[1].body, r#"{"filter":"10.0.0.6"}"#);
    }
}
