//! PIA's public server list (`serverlist.piaservers.net/vpninfo/servers/v6`).
//!
//! The body is one JSON object followed by a detached signature, so only the
//! first JSON value is parsed.

use plugin_toolkit::reqwest;
use serde::{Deserialize, Serialize};

use crate::OpnsenseError;

pub const SERVER_LIST_URL: &str = "https://serverlist.piaservers.net/vpninfo/servers/v6";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PiaServer {
    pub ip: String,
    /// TLS common name PIA presents for this server.
    pub cn: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PiaRegion {
    /// Region id used by PIA tooling (`ca` is Montreal).
    pub id: String,
    pub name: String,
    pub port_forward: bool,
    pub offline: bool,
    /// WireGuard servers in this region.
    pub wireguard: Vec<PiaServer>,
}

#[derive(Debug, Deserialize)]
struct RawList {
    #[serde(default)]
    regions: Vec<RawRegion>,
}

#[derive(Debug, Deserialize)]
struct RawRegion {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    port_forward: bool,
    #[serde(default)]
    offline: bool,
    #[serde(default)]
    servers: RawServers,
}

#[derive(Debug, Default, Deserialize)]
struct RawServers {
    #[serde(default)]
    wg: Vec<PiaServer>,
}

/// Parse a server-list body, keeping regions that are online and have a
/// WireGuard server (and, with `port_forward_only`, support port forwarding).
pub fn parse(body: &str, port_forward_only: bool) -> Result<Vec<PiaRegion>, OpnsenseError> {
    let raw: RawList = plugin_toolkit::serde_json::Deserializer::from_str(body)
        .into_iter::<RawList>()
        .next()
        .ok_or_else(|| OpnsenseError::Malformed("empty PIA server list".to_string()))?
        .map_err(|e| OpnsenseError::Malformed(format!("PIA server list: {e}")))?;
    Ok(raw
        .regions
        .into_iter()
        .filter(|r| !r.offline && !r.servers.wg.is_empty())
        .filter(|r| r.port_forward || !port_forward_only)
        .map(|r| PiaRegion {
            id: r.id,
            name: r.name,
            port_forward: r.port_forward,
            offline: r.offline,
            wireguard: r.servers.wg,
        })
        .collect())
}

/// Fetch and [`parse`] the live list. This is a public read from orca, not
/// from the firewall.
pub async fn fetch(
    client: &reqwest::Client,
    port_forward_only: bool,
) -> Result<Vec<PiaRegion>, OpnsenseError> {
    let resp = client
        .get(SERVER_LIST_URL)
        .send()
        .await
        .map_err(crate::transport)?;
    let status = resp.status();
    let body = resp.text().await.map_err(crate::transport)?;
    if !status.is_success() {
        return Err(OpnsenseError::Api {
            status: status.as_u16(),
            body,
        });
    }
    parse(&body, port_forward_only)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const LIST: &str = concat!(
        r#"{"groups":{},"regions":["#,
        r#"{"id":"ca","name":"CA Montreal","port_forward":true,"offline":false,"servers":{"wg":[{"ip":"198.51.100.1","cn":"montreal401"},{"ip":"198.51.100.3","cn":"montreal402"}]}},"#,
        r#"{"id":"nl_amsterdam","name":"Netherlands","port_forward":true,"offline":false,"servers":{"wg":[{"ip":"198.51.100.2","cn":"amsterdam401"}]}},"#,
        r#"{"id":"us_east","name":"US East","port_forward":false,"offline":false,"servers":{"wg":[{"ip":"198.51.100.9","cn":"east"}]}},"#,
        r#"{"id":"down","name":"Down","port_forward":true,"offline":true,"servers":{"wg":[{"ip":"198.51.100.8","cn":"x"}]}},"#,
        r#"{"id":"ovpn_only","name":"No WG","port_forward":true,"offline":false,"servers":{"ovpnudp":[{"ip":"198.51.100.7","cn":"y"}]}}"#,
        "]}\n\nc2lnbmF0dXJlLWJsb2Itbm90LWpzb24=\n"
    );

    #[test]
    fn parses_past_the_trailing_signature() {
        let all = parse(LIST, false).unwrap();
        assert_eq!(
            all.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["ca", "nl_amsterdam", "us_east"],
            "offline and WireGuard-less regions are dropped"
        );
        assert_eq!(all[0].wireguard[1].ip, "198.51.100.3");
    }

    #[test]
    fn port_forward_filter() {
        let pf = parse(LIST, true).unwrap();
        assert_eq!(pf.len(), 2);
        assert!(pf.iter().all(|r| r.port_forward));
    }

    #[test]
    fn garbage_is_malformed() {
        assert!(matches!(parse("", true), Err(OpnsenseError::Malformed(_))));
        assert!(matches!(
            parse("<html>", true),
            Err(OpnsenseError::Malformed(_))
        ));
    }

    #[test]
    fn fetch_reads_the_public_list() {
        let routes: [crate::testkit::Route; 1] = [("GET", "/vpninfo/servers/v6", 200, LIST)];
        let (out, seen) = crate::testkit::run(&routes, |c, _| async move { fetch(&c, true).await });
        assert_eq!(out.unwrap().len(), 2);
        assert_eq!(seen[0].url, SERVER_LIST_URL);
    }
}
