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
    /// ISO 3166-1 alpha-2 code as PIA reports it (`CA`, `MX`).
    #[serde(default)]
    pub country: String,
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
    country: String,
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
            country: r.country.to_ascii_uppercase(),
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

/// Countries server selection may use; empty allows every country.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CountryPolicy {
    pub allow: Vec<String>,
}

impl CountryPolicy {
    /// Build from `--country` values: two-letter codes, case-insensitive.
    pub fn new(codes: &[String]) -> Result<Self, OpnsenseError> {
        let mut allow = Vec::new();
        for c in codes {
            let c = c.trim().to_ascii_uppercase();
            if c.len() != 2 || !c.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(OpnsenseError::InvalidArgument(format!(
                    "{c:?} is not a two-letter country code"
                )));
            }
            if !allow.contains(&c) {
                allow.push(c);
            }
        }
        Ok(Self { allow })
    }

    pub fn is_open(&self) -> bool {
        self.allow.is_empty()
    }

    /// An unknown (empty) country is refused unless the policy is open.
    pub fn permits(&self, country: &str) -> bool {
        self.is_open() || self.allow.iter().any(|a| a.eq_ignore_ascii_case(country))
    }

    /// WireGuard server IPs in permitted regions; `None` when the policy is
    /// open (no restriction).
    pub fn allowed_ips(&self, regions: &[PiaRegion]) -> Option<Vec<String>> {
        if self.is_open() {
            return None;
        }
        Some(
            regions
                .iter()
                .filter(|r| self.permits(&r.country))
                .flat_map(|r| r.wireguard.iter().map(|s| s.ip.clone()))
                .collect(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RegionCheck {
    pub peer: String,
    pub server_ip: String,
    /// Region id the server belongs to, if it is in the online list.
    pub region: Option<String>,
    pub region_name: Option<String>,
    pub port_forward: Option<bool>,
    pub expected: Option<String>,
    /// Empty when the peer is on a known, port-forwarding, expected region.
    pub problems: Vec<String>,
}

/// `vpn.region.correct` for one peer: map its endpoint IP to a region in the
/// (online, WireGuard) server list and check port forwarding and, when
/// given, the expected region id.
pub fn region_check(
    regions: &[PiaRegion],
    peer: &str,
    server_ip: &str,
    expected: Option<&str>,
) -> RegionCheck {
    let found = regions
        .iter()
        .find(|r| r.wireguard.iter().any(|s| s.ip == server_ip));
    let mut problems = Vec::new();
    match found {
        None => problems.push(format!(
            "{server_ip} is not in PIA's online WireGuard server list (offline or retired server)"
        )),
        Some(r) if !r.port_forward => problems.push(format!(
            "region {} ({}) does not support port forwarding",
            r.id, r.name
        )),
        Some(_) => {}
    }
    if let Some(want) = expected {
        if !regions.iter().any(|r| r.id == want) {
            problems.push(format!(
                "expected region {want:?} is not a known online region id (e.g. Montreal is `ca`)"
            ));
        } else if found.is_some_and(|r| r.id != want) {
            problems.push(format!(
                "connected to region {} but {want} is expected",
                found.map(|r| r.id.as_str()).unwrap_or("")
            ));
        }
    }
    RegionCheck {
        peer: peer.to_string(),
        server_ip: server_ip.to_string(),
        region: found.map(|r| r.id.clone()),
        region_name: found.map(|r| r.name.clone()),
        port_forward: found.map(|r| r.port_forward),
        expected: expected.map(str::to_string),
        problems,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const LIST: &str = concat!(
        r#"{"groups":{},"regions":["#,
        r#"{"id":"ca","name":"CA Montreal","country":"CA","port_forward":true,"offline":false,"servers":{"wg":[{"ip":"198.51.100.1","cn":"montreal401"},{"ip":"198.51.100.3","cn":"montreal402"}]}},"#,
        r#"{"id":"nl_amsterdam","name":"Netherlands","country":"NL","port_forward":true,"offline":false,"servers":{"wg":[{"ip":"198.51.100.2","cn":"amsterdam401"}]}},"#,
        r#"{"id":"us_east","name":"US East","country":"US","port_forward":false,"offline":false,"servers":{"wg":[{"ip":"198.51.100.9","cn":"east"}]}},"#,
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
    fn country_policy_limits_regions_and_servers() {
        let all = parse(LIST, false).unwrap();
        let p = CountryPolicy::new(&["ca".into(), "MX".into(), "ca".into()]).unwrap();
        assert_eq!(p.allow, ["CA", "MX"]);
        assert!(p.permits("CA") && !p.permits("US") && !p.permits(""));
        assert_eq!(
            p.allowed_ips(&all).unwrap(),
            ["198.51.100.1", "198.51.100.3"]
        );
        assert!(CountryPolicy::default().allowed_ips(&all).is_none());
        assert!(CountryPolicy::default().permits(""));
        assert!(CountryPolicy::new(&["USA".into()]).is_err());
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
    #[test]
    fn region_check_maps_ip_to_region() {
        let all = parse(LIST, false).unwrap();
        let c = region_check(&all, "pia-ca", "198.51.100.3", Some("ca"));
        assert_eq!(c.region.as_deref(), Some("ca"));
        assert!(c.problems.is_empty(), "{c:?}");
    }

    #[test]
    fn region_check_problems() {
        let all = parse(LIST, false).unwrap();
        let c = region_check(&all, "p", "198.51.100.9", None);
        assert!(c.problems[0].contains("does not support port forwarding"));
        let c = region_check(&all, "p", "203.0.113.99", None);
        assert!(c.problems[0].contains("not in PIA's online"));
        let c = region_check(&all, "p", "198.51.100.1", Some("ca_montreal"));
        assert!(c.problems[0].contains("not a known online region id"));
        let c = region_check(&all, "p", "198.51.100.1", Some("nl_amsterdam"));
        assert!(c.problems[0].contains("connected to region ca but nl_amsterdam"));
    }
}
