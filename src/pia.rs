//! PIA WireGuard status: tunnel, forwarded port, gateway, kill switch and inbound
//! port-forward, read over the REST API.
//!
//! Only MVC ("new") filter and destination-NAT rules are visible to the API;
//! legacy rules are not, so an absent rule means "not found in MVC rules".

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::Value;
use serde::{Deserialize, Serialize};

use crate::wireguard::{TunnelHealth, tunnel_health};
use crate::{
    Config, OpnsenseError, PiaForwardedPort, SearchResult, get_json, pia_forwarded_port, truthy,
};

/// `System > Settings > Advanced > Skip rules when gateway is down` lives outside
/// the MVC models, so no endpoint reads or writes it.
pub const SKIP_RULES_UNSUPPORTED: &str = "skiprulewhengwdown is not exposed by the OPNsense REST API; \
     verify it in System > Settings > Advanced (the kill switch leaks without it)";

/// One section of a status report: its value, or why it could not be read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Check<T> {
    Ok { value: T },
    Error { message: String },
}

impl<T> From<Result<T, OpnsenseError>> for Check<T> {
    fn from(r: Result<T, OpnsenseError>) -> Self {
        match r {
            Ok(value) => Check::Ok { value },
            Err(e) => Check::Error {
                message: e.to_string(),
            },
        }
    }
}

impl<T> Check<T> {
    pub fn ok(&self) -> Option<&T> {
        match self {
            Check::Ok { value } => Some(value),
            Check::Error { .. } => None,
        }
    }
}

/// Read a field from a search row that may be flat (`"a.b"`) or nested (`{"a":{"b"}}`).
pub(crate) fn field<'a>(row: &'a Value, path: &str) -> Option<&'a Value> {
    row.get(path).or_else(|| {
        path.split('.')
            .try_fold(row, |v, k| v.get(k))
            .filter(|_| path.contains('.'))
    })
}

pub(crate) fn field_str(row: &Value, path: &str) -> String {
    match field(row, path) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GatewayInfo {
    pub uuid: String,
    pub name: String,
    pub interface: String,
    /// The far-gateway address (PIA's per-server `server_vip`).
    pub address: String,
    pub disabled: bool,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KillSwitch {
    pub gateway: String,
    pub source: Option<String>,
    pub pass_rule: Option<String>,
    pub block_rule: Option<String>,
    pub state: KillSwitchState,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KillSwitchState {
    /// A pass-via-gateway rule is directly followed by a quick block for the
    /// same source.
    Present,
    /// The pass rule exists in MVC rules but the block below it does not.
    Missing,
    /// No MVC rule routes via the gateway; the pair may exist as legacy rules,
    /// which the API cannot read.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InboundForward {
    pub uuid: String,
    pub interface: String,
    pub destination_port: String,
    pub target: String,
    pub local_port: String,
    pub description: String,
    /// Destination port is the PIA alias, or equals the live forwarded port.
    pub matches_forwarded_port: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PiaStatus {
    pub tunnel: Check<TunnelHealth>,
    pub forwarded_port: Check<PiaForwardedPort>,
    /// Every gateway whose name contains `pia`; more than one usually means
    /// stale gateways from an earlier region.
    pub gateways: Check<Vec<GatewayInfo>>,
    pub kill_switch: Check<KillSwitch>,
    pub inbound_forwards: Check<Vec<InboundForward>>,
    /// Enabled PIA gateways, other than the one checked, whose status is down.
    pub stale_gateways: Vec<String>,
    pub skip_rules_when_gateway_down: String,
    /// True when the tunnel is healthy, the port alias reads, the kill switch is
    /// not missing and some inbound forward targets the forwarded port. An
    /// `unknown` kill switch does not fail this but is listed in `unverified`.
    pub healthy: bool,
    pub unverified: Vec<String>,
}

/// Selectors for [`status`]; `None` means discover.
#[derive(Debug, Clone, Default)]
pub struct PiaSelectors {
    pub instance: Option<String>,
    pub alias: Option<String>,
    pub gateway: Option<String>,
    pub stale_after_secs: u64,
}

/// Every gateway whose name contains `pia` (case-insensitive).
pub async fn pia_gateways(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<GatewayInfo>, OpnsenseError> {
    let rows: SearchResult<Value> =
        get_json(client, &cfg.api_url("routing/settings/searchGateway")).await?;
    Ok(rows
        .rows
        .iter()
        .filter(|r| field_str(r, "name").to_ascii_lowercase().contains("pia"))
        .map(|r| GatewayInfo {
            uuid: field_str(r, "uuid"),
            name: field_str(r, "name"),
            interface: field_str(r, "interface"),
            address: field_str(r, "gateway"),
            disabled: r.get("disabled").is_some_and(truthy),
            status: field_str(r, "status"),
        })
        .collect())
}

/// The gateway to check: `wanted`, else the single enabled PIA gateway.
pub(crate) fn choose_gateway(
    gateways: &[GatewayInfo],
    wanted: Option<&str>,
) -> Result<GatewayInfo, OpnsenseError> {
    let pick: Vec<&GatewayInfo> = match wanted {
        Some(w) => gateways.iter().filter(|g| g.name == w).collect(),
        None => gateways.iter().filter(|g| !g.disabled).collect(),
    };
    match pick.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(OpnsenseError::NotFound {
            kind: "PIA gateway",
            selector: wanted.unwrap_or("*pia* (enabled)").to_string(),
        }),
        many => Err(OpnsenseError::InvalidArgument(format!(
            "{} enabled PIA gateways ({}); pass --gateway",
            many.len(),
            many.iter()
                .map(|g| g.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

fn sort_key(row: &Value) -> (f64, String) {
    let order = field_str(row, "sort_order");
    let seq = field_str(row, "sequence");
    let n = order
        .parse::<f64>()
        .or_else(|_| seq.parse::<f64>())
        .unwrap_or(f64::MAX);
    (n, field_str(row, "uuid"))
}

/// Find the pass-via-`gateway` rule and require the next enabled rule for the
/// same source to be a quick block/reject without a gateway.
pub(crate) fn kill_switch_of(rules: &[Value], gateway: &str) -> KillSwitch {
    let mut enabled: Vec<&Value> = rules
        .iter()
        .filter(|r| r.get("enabled").is_none_or(truthy))
        .collect();
    enabled.sort_by(|a, b| {
        sort_key(a)
            .partial_cmp(&sort_key(b))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut ks = KillSwitch {
        gateway: gateway.to_string(),
        source: None,
        pass_rule: None,
        block_rule: None,
        state: KillSwitchState::Missing,
        note: None,
    };
    let Some(pass_idx) = enabled
        .iter()
        .position(|r| field_str(r, "action") == "pass" && field_str(r, "gateway") == gateway)
    else {
        ks.state = KillSwitchState::Unknown;
        ks.note = Some(format!(
            "unknown (legacy rules): no MVC pass rule routes via {gateway}, and legacy rules are not visible to the API"
        ));
        return ks;
    };
    let pass = enabled[pass_idx];
    let source = field_str(pass, "source_net");
    ks.pass_rule = Some(field_str(pass, "uuid"));
    ks.source = Some(source.clone());
    let next = enabled[pass_idx + 1..]
        .iter()
        .find(|r| field_str(r, "source_net") == source);
    match next {
        Some(r)
            if matches!(field_str(r, "action").as_str(), "block" | "reject")
                && r.get("quick").is_none_or(truthy)
                && field_str(r, "gateway").is_empty() =>
        {
            ks.block_rule = Some(field_str(r, "uuid"));
            ks.state = KillSwitchState::Present;
        }
        Some(r) => {
            ks.note = Some(format!(
                "rule {} follows the pass rule for {source} but is not a quick block without a gateway",
                field_str(r, "uuid")
            ));
        }
        None => {
            ks.note = Some(format!("no block rule for {source} below the pass rule"));
        }
    }
    ks
}

/// Kill-switch presence over `GET /api/firewall/filter/searchRule`.
pub async fn kill_switch(
    client: &reqwest::Client,
    cfg: &Config,
    gateway: &str,
) -> Result<KillSwitch, OpnsenseError> {
    let rows: SearchResult<Value> =
        get_json(client, &cfg.api_url("firewall/filter/searchRule")).await?;
    Ok(kill_switch_of(&rows.rows, gateway))
}

/// Enabled destination-NAT rules, flagged when they carry the PIA port.
pub(crate) fn inbound_of(rules: &[Value], port: Option<&PiaForwardedPort>) -> Vec<InboundForward> {
    rules
        .iter()
        .filter(|r| !r.get("disabled").is_some_and(truthy))
        .map(|r| {
            let dport = field_str(r, "destination.port");
            let matches = port.is_some_and(|p| dport == p.alias || dport == p.port.to_string());
            InboundForward {
                uuid: field_str(r, "uuid"),
                interface: field_str(r, "interface"),
                destination_port: dport,
                target: field_str(r, "target"),
                local_port: field_str(r, "local-port"),
                description: field_str(r, "descr"),
                matches_forwarded_port: matches,
            }
        })
        .collect()
}

/// Destination-NAT rules over `GET /api/firewall/d_nat/searchRule`.
pub async fn inbound_forwards(
    client: &reqwest::Client,
    cfg: &Config,
    port: Option<&PiaForwardedPort>,
) -> Result<Vec<InboundForward>, OpnsenseError> {
    let rows: SearchResult<Value> =
        get_json(client, &cfg.api_url("firewall/d_nat/searchRule")).await?;
    Ok(inbound_of(&rows.rows, port))
}

/// Read-only end-to-end PIA status. Each section fails independently.
pub async fn status(client: &reqwest::Client, cfg: &Config, sel: &PiaSelectors) -> PiaStatus {
    let tunnel: Check<TunnelHealth> =
        tunnel_health(client, cfg, sel.instance.as_deref(), sel.stale_after_secs)
            .await
            .into();
    let forwarded_port: Check<PiaForwardedPort> =
        pia_forwarded_port(client, cfg, sel.alias.as_deref())
            .await
            .into();
    let gateways_res = pia_gateways(client, cfg).await;
    let mut checked: Option<String> = None;
    let kill_switch: Check<KillSwitch> = match &gateways_res {
        Ok(gws) => match choose_gateway(gws, sel.gateway.as_deref()) {
            Ok(gw) => {
                checked = Some(gw.name.clone());
                kill_switch(client, cfg, &gw.name).await.into()
            }
            Err(e) => Err(e).into(),
        },
        Err(e) => Check::Error {
            message: format!("gateways unreadable: {e}"),
        },
    };
    let stale_gateways = gateways_res
        .as_ref()
        .map(|gws| stale_gateways_of(gws, checked.as_deref()))
        .unwrap_or_default();
    let gateways: Check<Vec<GatewayInfo>> = gateways_res.into();
    let inbound_forwards: Check<Vec<InboundForward>> =
        inbound_forwards(client, cfg, forwarded_port.ok())
            .await
            .into();
    let healthy = tunnel.ok().is_some_and(|t| t.healthy)
        && forwarded_port.ok().is_some()
        && kill_switch
            .ok()
            .is_some_and(|k| k.state != KillSwitchState::Missing)
        && inbound_forwards
            .ok()
            .is_some_and(|f| f.iter().any(|r| r.matches_forwarded_port));
    PiaStatus {
        tunnel,
        forwarded_port,
        gateways,
        unverified: kill_switch
            .ok()
            .filter(|k| k.state == KillSwitchState::Unknown)
            .and_then(|k| k.note.clone())
            .into_iter()
            .collect(),
        kill_switch,
        inbound_forwards,
        stale_gateways,
        skip_rules_when_gateway_down: SKIP_RULES_UNSUPPORTED.to_string(),
        healthy,
    }
}

/// Enabled PIA gateways other than `checked` whose monitor status reads down.
pub(crate) fn stale_gateways_of(gws: &[GatewayInfo], checked: Option<&str>) -> Vec<String> {
    gws.iter()
        .filter(|g| !g.disabled && Some(g.name.as_str()) != checked)
        .filter(|g| {
            let st = g.status.to_ascii_lowercase();
            st.contains("down") || st.contains("offline")
        })
        .map(|g| g.name.clone())
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};
    use crate::wireguard::tests::SHOW;
    use plugin_toolkit::serde_json::json;

    pub(crate) const GATEWAYS: &str = r#"{"rows":[
        {"uuid":"g1","name":"GW_PIA_VANCOUVER","interface":"opt4","gateway":"10.20.128.1","disabled":false,"status":"Online"},
        {"uuid":"g2","name":"GW_PIA_SWEDEN","interface":"opt3","gateway":"10.9.128.1","disabled":true,"status":"Offline"},
        {"uuid":"g3","name":"WAN_GW","interface":"wan","gateway":"198.51.100.1","disabled":false}
    ]}"#;
    pub(crate) const RULES: &str = r#"{"rows":[
        {"uuid":"r-block","enabled":"1","action":"block","quick":"1","source_net":"vpn_hosts","gateway":"","sort_order":"200000.0000020"},
        {"uuid":"r-other","enabled":"1","action":"pass","quick":"1","source_net":"lan","gateway":"","sort_order":"200000.0000015"},
        {"uuid":"r-pass","enabled":"1","action":"pass","quick":"1","source_net":"vpn_hosts","gateway":"GW_PIA_VANCOUVER","sort_order":"200000.0000010"}
    ]}"#;
    pub(crate) const DNAT: &str = r#"{"rows":[
        {"uuid":"n1","disabled":"0","interface":"opt4","destination":{"port":"pia_vancouver_port"},"target":"10.0.0.15","local-port":"6881","descr":"torrent"},
        {"uuid":"n2","disabled":"0","interface":"wan","destination.port":"32400","target":"10.0.0.20","local-port":"32400","descr":"plex"},
        {"uuid":"n3","disabled":"1","interface":"opt4","destination.port":"51234","target":"10.0.0.15"}
    ]}"#;
    const UUID: &str = r#"{"uuid":"1111-2222"}"#;
    pub(crate) const PORT_ITEM: &str =
        r#"{"alias":{"name":"pia_vancouver_port","enabled":"1","type":"port","content":"51234"}}"#;

    pub(crate) fn status_routes<'a>(rules: &'a str) -> Vec<Route<'a>> {
        vec![
            ("GET", "/api/wireguard/service/show", 200, SHOW),
            ("GET", "/getAliasUUID/pia_vancouver_port", 200, UUID),
            (
                "GET",
                "/api/firewall/alias/getItem/1111-2222",
                200,
                PORT_ITEM,
            ),
            ("GET", "/api/routing/settings/searchGateway", 200, GATEWAYS),
            ("GET", "/api/firewall/filter/searchRule", 200, rules),
            ("GET", "/api/firewall/d_nat/searchRule", 200, DNAT),
        ]
    }

    fn sel() -> PiaSelectors {
        PiaSelectors {
            alias: Some("pia_vancouver_port".into()),
            stale_after_secs: 180,
            ..Default::default()
        }
    }

    fn run_status(routes: &[Route<'_>]) -> (PiaStatus, Vec<Seen>) {
        run(
            routes,
            |c, cfg| async move { status(&c, &cfg, &sel()).await },
        )
    }

    #[test]
    fn full_status_is_healthy_and_read_only() {
        let (s, seen) = run_status(&status_routes(RULES));
        assert!(s.healthy, "{s:#?}");
        let ks = s.kill_switch.ok().unwrap();
        assert_eq!(ks.pass_rule.as_deref(), Some("r-pass"));
        assert_eq!(
            ks.block_rule.as_deref(),
            Some("r-block"),
            "ordered by sort_order, not row order"
        );
        assert_eq!(
            s.gateways.ok().unwrap().len(),
            2,
            "WAN_GW is not a PIA gateway"
        );
        let fwd = s.inbound_forwards.ok().unwrap();
        assert_eq!(fwd.len(), 2, "disabled rules are dropped");
        assert!(fwd[0].matches_forwarded_port && !fwd[1].matches_forwarded_port);
        assert!(s.skip_rules_when_gateway_down.contains("not exposed"));
        assert!(seen.iter().all(|r| r.method == "GET"));
    }

    #[test]
    fn missing_block_rule_is_reported_not_present() {
        let rules = json!({"rows":[
            {"uuid":"r-pass","enabled":"1","action":"pass","source_net":"vpn_hosts","gateway":"GW_PIA_VANCOUVER","sort_order":"1"},
            {"uuid":"r-pass2","enabled":"1","action":"pass","source_net":"vpn_hosts","gateway":"","sort_order":"2"}
        ]})
        .to_string();
        let (s, _) = run_status(&status_routes(&rules));
        let ks = s.kill_switch.ok().unwrap();
        assert_eq!(ks.state, KillSwitchState::Missing);
        assert!(ks.note.as_deref().unwrap().contains("r-pass2"));
        assert!(!s.healthy);
    }

    #[test]
    fn disabled_block_rule_does_not_count() {
        let rules = json!({"rows":[
            {"uuid":"p","enabled":"1","action":"pass","source_net":"h","gateway":"GW","sort_order":"1"},
            {"uuid":"b","enabled":"0","action":"block","source_net":"h","gateway":"","sort_order":"2"}
        ]});
        let ks = kill_switch_of(rules["rows"].as_array().unwrap(), "GW");
        assert_eq!(ks.state, KillSwitchState::Missing);
        assert!(ks.note.unwrap().contains("no block rule"));
    }

    #[test]
    fn no_pass_rule_mentions_legacy_rules() {
        let ks = kill_switch_of(&[], "GW");
        assert_eq!(ks.state, KillSwitchState::Unknown);
        assert!(ks.note.unwrap().contains("unknown (legacy rules)"));
    }

    #[test]
    fn sections_fail_independently() {
        let mut routes = status_routes(RULES);
        routes[0] = ("GET", "/api/wireguard/service/show", 500, "boom");
        let (s, _) = run_status(&routes);
        assert!(matches!(s.tunnel, Check::Error { .. }));
        assert_eq!(s.kill_switch.ok().unwrap().state, KillSwitchState::Present);
        assert!(!s.healthy);
    }

    #[test]
    fn legacy_only_kill_switch_is_unverified_not_unhealthy() {
        let (s, _) = run_status(&status_routes(r#"{"rows":[]}"#));
        assert_eq!(s.kill_switch.ok().unwrap().state, KillSwitchState::Unknown);
        assert!(s.healthy, "{s:#?}");
        assert!(s.unverified[0].contains("legacy rules"));
    }

    #[test]
    fn down_enabled_pia_gateways_other_than_the_checked_one_are_stale() {
        let g = |name: &str, disabled: bool, status: &str| GatewayInfo {
            uuid: name.into(),
            name: name.into(),
            interface: String::new(),
            address: String::new(),
            disabled,
            status: status.into(),
        };
        let gws = [
            g("GW_PIA_LIVE", false, "Offline"),
            g("GW_PIA_SWEDEN", false, "Offline"),
            g("GW_PIA_USWEST", true, "Offline"),
            g("GW_PIA_OK", false, "Online"),
        ];
        assert_eq!(
            stale_gateways_of(&gws, Some("GW_PIA_LIVE")),
            ["GW_PIA_SWEDEN"]
        );
    }

    #[test]
    fn ambiguous_gateway_needs_a_selector() {
        let gws = vec![
            GatewayInfo {
                uuid: "a".into(),
                name: "GW_PIA_A".into(),
                interface: "opt1".into(),
                address: String::new(),
                disabled: false,
                status: String::new(),
            },
            GatewayInfo {
                uuid: "b".into(),
                name: "GW_PIA_B".into(),
                interface: "opt2".into(),
                address: String::new(),
                disabled: false,
                status: String::new(),
            },
        ];
        let err = choose_gateway(&gws, None).unwrap_err();
        assert!(err.to_string().contains("GW_PIA_A, GW_PIA_B"), "{err}");
        assert_eq!(choose_gateway(&gws, Some("GW_PIA_B")).unwrap().uuid, "b");
    }

    #[test]
    fn field_reads_flat_and_nested() {
        let v = json!({"a.b": "flat", "c": {"d": 7}});
        assert_eq!(field_str(&v, "a.b"), "flat");
        assert_eq!(field_str(&v, "c.d"), "7");
        assert_eq!(field_str(&v, "x.y"), "");
    }
}
