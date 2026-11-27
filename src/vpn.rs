//! WireGuard tunnel health and self-heal over the OPNsense REST API.
//!
//! `vpn_health` joins four views per tunnel: handshakes (`wireguard/service/show`),
//! instances (`wireguard/server/search_server`), gateways
//! (`routing/settings/search_gateway` + `routes/gateway/status`), and the
//! policy rules that send LAN hosts out each gateway
//! (`firewall/filter/search_rule`, sources expanded through
//! `firewall/alias/searchItem`). A 403 or 404 on any view becomes a finding.

use std::collections::BTreeSet;
use std::time::Duration;

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{
    Config, OpnsenseError, SearchResult, WG_DEVICE_KEYS, alias_content_entries, get_json,
    post_json, truthy, value_str, value_u64,
};

const SHOW: &str = "wireguard/service/show";
const SERVERS: &str = "wireguard/server/search_server?current=1&rowCount=-1";
const GATEWAYS: &str = "routing/settings/search_gateway?current=1&rowCount=-1";
const GATEWAY_STATUS: &str = "routes/gateway/status";
const RULES: &str = "firewall/filter/search_rule?current=1&rowCount=-1";
const ALIASES: &str = "firewall/alias/searchItem";
const CRON_JOBS: &str = "cron/settings/search_jobs?current=1&rowCount=-1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    MissingPrivilege,
    EndpointUnavailable,
    StaleTunnel,
    GatewayUnmonitored,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VpnFinding {
    pub kind: FindingKind,
    /// WireGuard device (`wg4`) the finding is about, when tunnel-specific.
    pub tunnel: Option<String>,
    pub message: String,
    pub endpoint: Option<String>,
    /// OPNsense privilege to grant, for `missing_privilege`.
    pub privilege: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TunnelGateway {
    pub name: String,
    pub address: Option<String>,
    /// Assigned interface id (`opt4`).
    pub interface: Option<String>,
    /// The gateway is (or may become) the default route; heal refuses to bounce its tunnel.
    pub default_route: bool,
    pub monitor_disabled: bool,
    pub monitor_ip: Option<String>,
    /// dpinger status from `routes/gateway/status` (`none` = not monitored).
    pub status: Option<String>,
    pub status_translated: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PolicyRoute {
    pub rule_uuid: Option<String>,
    pub description: Option<String>,
    pub gateway: String,
    /// Rule source as written (an alias name, address, or list).
    pub source: String,
    /// Source expanded through firewall aliases.
    pub hosts: Vec<String>,
}

/// Outbound tunnels have a gateway (egress for policy routing); inbound
/// instances (road-warrior servers) have none and idle peers are normal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TunnelRole {
    Outbound,
    Inbound,
    /// Gateways were unreadable, so the role is unknown.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VpnTunnel {
    pub device: String,
    pub instance: Option<String>,
    pub uuid: Option<String>,
    pub enabled: bool,
    pub role: TunnelRole,
    pub peer_endpoints: Vec<String>,
    /// Freshest peer handshake (unix seconds).
    pub latest_handshake: Option<u64>,
    pub handshake_age_secs: Option<u64>,
    /// `None` when the handshakes could not be read; always `false` for inbound.
    pub stale: Option<bool>,
    pub gateways: Vec<TunnelGateway>,
    pub routes: Vec<PolicyRoute>,
    /// Hosts policy-routed into this tunnel while it is stale.
    pub stranded_hosts: Vec<String>,
    /// Group routes from `VpnHealth::possible_group_routes` whose group name shares
    /// a token with this tunnel's gateway, instance or device name.
    pub possibly_stranded: Vec<PolicyRoute>,
    /// Why heal must not bounce this instance; `None` when bouncing is safe.
    pub bounce_refused: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VpnHealth {
    pub stale_after_secs: u64,
    pub tunnels: Vec<VpnTunnel>,
    pub findings: Vec<VpnFinding>,
    /// Routes via a gateway group while any outbound tunnel is stale; `gateway`
    /// is the group name. Group membership is not readable over the API.
    pub possible_group_routes: Vec<PolicyRoute>,
    pub healthy: bool,
}

/// Raw views read from the appliance; `None` marks one that was denied or absent.
#[derive(Debug, Default)]
pub struct VpnViews {
    pub show: Option<Vec<Value>>,
    pub servers: Option<Vec<Value>>,
    pub gateways: Option<Vec<Value>>,
    pub gateway_status: Option<Vec<Value>>,
    pub rules: Option<Vec<Value>>,
    pub aliases: Option<Vec<Value>>,
}

fn endpoint_finding(path: &str, e: &OpnsenseError) -> Option<VpnFinding> {
    let endpoint = format!("/api/{}", path.split('?').next().unwrap_or(path));
    match e {
        OpnsenseError::Forbidden { privilege, .. } => Some(VpnFinding {
            kind: FindingKind::MissingPrivilege,
            tunnel: None,
            message: e.to_string(),
            endpoint: Some(endpoint),
            privilege: Some(privilege.to_string()),
        }),
        OpnsenseError::Api { status: 404, .. } => Some(VpnFinding {
            kind: FindingKind::EndpointUnavailable,
            tunnel: None,
            message: format!("{endpoint} is not available on this OPNsense release (404)"),
            endpoint: Some(endpoint),
            privilege: None,
        }),
        _ => None,
    }
}

/// GET `path`, turning a 403/404 into a finding instead of an error.
async fn optional<T: DeserializeOwned>(
    client: &reqwest::Client,
    cfg: &Config,
    path: &str,
    findings: &mut Vec<VpnFinding>,
) -> Result<Option<T>, OpnsenseError> {
    match get_json(client, &cfg.api_url(path)).await {
        Ok(v) => Ok(Some(v)),
        Err(e) => match endpoint_finding(path, &e) {
            Some(f) => {
                findings.push(f);
                Ok(None)
            }
            None => Err(e),
        },
    }
}

async fn rows(
    client: &reqwest::Client,
    cfg: &Config,
    path: &str,
    findings: &mut Vec<VpnFinding>,
) -> Result<Option<Vec<Value>>, OpnsenseError> {
    Ok(optional::<SearchResult<Value>>(client, cfg, path, findings)
        .await?
        .map(|r| r.rows))
}

pub async fn read_views(
    client: &reqwest::Client,
    cfg: &Config,
    findings: &mut Vec<VpnFinding>,
) -> Result<VpnViews, OpnsenseError> {
    let status: Option<Value> = optional(client, cfg, GATEWAY_STATUS, findings).await?;
    Ok(VpnViews {
        show: rows(client, cfg, SHOW, findings).await?,
        servers: rows(client, cfg, SERVERS, findings).await?,
        gateways: rows(client, cfg, GATEWAYS, findings).await?,
        gateway_status: status.map(|s| {
            s.get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        }),
        rules: rows(client, cfg, RULES, findings).await?,
        aliases: rows(client, cfg, ALIASES, findings).await?,
    })
}

fn field_true(row: &Value, key: &str) -> bool {
    row.get(key).is_some_and(truthy)
}

fn is_wg_device(name: &str) -> bool {
    name.strip_prefix("wg")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// OPNsense names an instance's device `wg<instance>` (Wireguard/FieldTypes/ServerField.php);
/// an assigned id (`opt4`) in `interface` is mapped through the gateway rows.
fn server_device(row: &Value, gateways: &[Value]) -> Option<String> {
    if let Some(i) = value_str(row, "instance") {
        return Some(format!("wg{i}"));
    }
    let iface = value_str(row, "interface")?;
    if is_wg_device(&iface) {
        return Some(iface);
    }
    gateways
        .iter()
        .find(|g| value_str(g, "interface").as_deref() == Some(iface.as_str()))
        .and_then(|g| value_str(g, "if"))
        .filter(|d| is_wg_device(d))
}

/// `ifname` may hold the instance name rather than the device, so only a `wgN` value counts.
pub(crate) fn show_device(row: &Value) -> Option<String> {
    WG_DEVICE_KEYS
        .iter()
        .filter_map(|k| value_str(row, k))
        .find(|d| is_wg_device(d))
}

/// Freshest handshake and the endpoints of `device`'s peers in `show` rows;
/// `None` when `show` has no peer rows for `device`.
fn device_handshake(show: &[Value], device: &str) -> Option<(Option<u64>, Vec<String>)> {
    let peers: Vec<&Value> = show
        .iter()
        .filter(|r| {
            r.get("type").and_then(Value::as_str) == Some("peer")
                && WG_DEVICE_KEYS
                    .iter()
                    .any(|k| value_str(r, k).as_deref() == Some(device))
        })
        .collect();
    if peers.is_empty() {
        return None;
    }
    let mut latest = None;
    let mut endpoints = Vec::new();
    for p in peers {
        if let Some(t) = value_u64(p, "latest-handshake").filter(|t| *t > 0) {
            latest = latest.max(Some(t));
        }
        if let Some(e) = value_str(p, "endpoint").filter(|e| e != "(none)") {
            endpoints.push(e);
        }
    }
    Some((latest, endpoints))
}

fn is_stale(latest: Option<u64>, now: u64, stale_after_secs: u64) -> bool {
    latest.is_none_or(|t| now.saturating_sub(t) > stale_after_secs)
}

/// Expand rule-source tokens through aliases (nested aliases included).
fn expand_hosts(source: &str, aliases: &[Value]) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut todo: Vec<String> = alias_content_entries(&Value::String(source.to_string()));
    while let Some(token) = todo.pop() {
        let alias = aliases
            .iter()
            .find(|a| value_str(a, "name").as_deref() == Some(token.as_str()));
        match alias {
            Some(a) => {
                if seen.insert(token) {
                    todo.extend(alias_content_entries(
                        a.get("content").unwrap_or(&Value::Null),
                    ));
                }
            }
            None => {
                out.insert(token);
            }
        }
    }
    out.into_iter().collect()
}

/// `search_rule` may render the gateway as `NAME` or `NAME - address`.
fn rule_uses_gateway(rule_gateway: &str, name: &str) -> bool {
    rule_gateway == name
        || rule_gateway
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(' '))
}

fn routing_rule(rule: &Value) -> bool {
    rule.get("enabled").is_none_or(truthy)
        && value_str(rule, "action").is_none_or(|a| a.eq_ignore_ascii_case("pass"))
}

fn policy_routes(rules: &[Value], aliases: &[Value], gateway: &str) -> Vec<PolicyRoute> {
    rules
        .iter()
        .filter(|r| routing_rule(r))
        .filter(|r| value_str(r, "gateway").is_some_and(|g| rule_uses_gateway(&g, gateway)))
        .map(|r| {
            let source = value_str(r, "source_net").unwrap_or_else(|| "any".to_string());
            PolicyRoute {
                rule_uuid: value_str(r, "uuid"),
                description: value_str(r, "description"),
                gateway: gateway.to_string(),
                hosts: expand_hosts(&source, aliases),
                source,
            }
        })
        .collect()
}

fn tunnel_gateway(row: &Value, status: &[Value]) -> TunnelGateway {
    let name = value_str(row, "name").unwrap_or_default();
    let st = status
        .iter()
        .find(|s| value_str(s, "name").as_deref() == Some(name.as_str()));
    TunnelGateway {
        address: value_str(row, "gateway"),
        interface: value_str(row, "interface"),
        default_route: field_true(row, "defaultgw") || field_true(row, "upstream"),
        monitor_disabled: field_true(row, "monitor_disable"),
        monitor_ip: value_str(row, "monitor").filter(|m| m != "~"),
        status: st.and_then(|s| value_str(s, "status")),
        status_translated: st.and_then(|s| value_str(s, "status_translated")),
        name,
    }
}

/// search_gateway carries no gateway-group membership, so a rule gateway
/// naming no known gateway is treated as a group that may contain this tunnel.
fn group_gateways(rules: &[Value], known: &[Value]) -> Vec<String> {
    let names: Vec<String> = known.iter().filter_map(|g| value_str(g, "name")).collect();
    rules
        .iter()
        .filter(|r| routing_rule(r))
        .filter_map(|r| value_str(r, "gateway"))
        .filter(|g| !g.is_empty())
        .filter(|g| !names.iter().any(|n| rule_uses_gateway(g, n)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn name_tokens(name: &str) -> BTreeSet<String> {
    name.split(|c: char| !c.is_ascii_alphanumeric())
        .map(str::to_ascii_lowercase)
        .filter(|t| !t.is_empty() && !matches!(t.as_str(), "gw" | "wg" | "vpn"))
        .collect()
}

fn group_relates(group: &str, names: &[&str]) -> bool {
    let group = name_tokens(group);
    names.iter().any(|n| !name_tokens(n).is_disjoint(&group))
}

fn bounce_refusal(views: &VpnViews, gateways: &[TunnelGateway], names: &[&str]) -> Option<String> {
    let Some(known) = views.gateways.as_ref() else {
        return Some(
            "gateways unreadable (needs System: Gateways); refusing to bounce".to_string(),
        );
    };
    if let Some(g) = gateways.iter().find(|g| g.default_route) {
        return Some(format!(
            "gateway {} is default/upstream; refusing to bounce",
            g.name
        ));
    }
    let Some(rules) = views.rules.as_ref() else {
        return Some(
            "firewall rules unreadable, so gateway-group membership is unknown; refusing to bounce"
                .to_string(),
        );
    };
    let groups = group_gateways(rules, known);
    if let Some(g) = groups.iter().find(|g| group_relates(g, names)) {
        return Some(format!(
            "rules route via {g}, which may be a gateway group containing this tunnel; refusing to bounce"
        ));
    }
    (!groups.is_empty()).then(|| {
        format!(
            "rules route via groups {}; membership unreadable, refusing to bounce",
            groups.join(", ")
        )
    })
}

fn monitor_finding(device: &str, gw: &TunnelGateway) -> Option<VpnFinding> {
    let unmonitored_status = gw.status.as_deref() == Some("none");
    if !gw.monitor_disabled && gw.monitor_ip.is_some() && !unmonitored_status {
        return None;
    }
    let what = if gw.monitor_disabled {
        "has gateway monitoring disabled".to_string()
    } else if gw.monitor_ip.is_none() {
        "has no monitor IP".to_string()
    } else {
        "reports dpinger status \"none\"".to_string()
    };
    Some(VpnFinding {
        kind: FindingKind::GatewayUnmonitored,
        tunnel: Some(device.to_string()),
        message: format!(
            "gateway {} ({device}) {what}, so a dead tunnel never marks it down. Set System > Gateways > Configuration > {} > \"Monitor IP\" (`monitor`) to an address reachable only through the tunnel and clear \"Disable Gateway Monitoring\" (`monitor_disable`). PIA does not answer ICMP on its tunnel VIP, so do not use the gateway address.",
            gw.name, gw.name
        ),
        endpoint: Some("/api/routing/settings/set_gateway/<uuid>".to_string()),
        privilege: None,
    })
}

pub fn vpn_health(
    views: VpnViews,
    mut findings: Vec<VpnFinding>,
    now: u64,
    stale_after_secs: u64,
) -> VpnHealth {
    let empty = Vec::new();
    let known_gateways = views.gateways.as_ref().unwrap_or(&empty);
    let mut devices: BTreeSet<String> = BTreeSet::new();
    for r in views.servers.iter().flatten() {
        devices.extend(server_device(r, known_gateways));
    }
    for r in views.show.iter().flatten() {
        devices.extend(show_device(r));
    }
    let status = views.gateway_status.as_ref().unwrap_or(&empty);
    let rules = views.rules.as_ref().unwrap_or(&empty);
    let aliases = views.aliases.as_ref().unwrap_or(&empty);
    let groups = views
        .gateways
        .as_ref()
        .map(|g| group_gateways(rules, g))
        .unwrap_or_default();
    let group_routes: Vec<PolicyRoute> = groups
        .iter()
        .flat_map(|g| policy_routes(rules, aliases, g))
        .collect();

    let tunnels: Vec<VpnTunnel> = devices
        .into_iter()
        .map(|device| {
            let server = views
                .servers
                .iter()
                .flatten()
                .find(|r| server_device(r, known_gateways).as_deref() == Some(device.as_str()));
            let enabled = server.is_none_or(|s| s.get("enabled").is_none_or(truthy));
            let handshake = views
                .show
                .as_deref()
                .and_then(|show| device_handshake(show, &device));
            let peers_known = handshake.is_some();
            let (latest_handshake, peer_endpoints) = handshake.unwrap_or_default();
            let gateways: Vec<TunnelGateway> = views
                .gateways
                .iter()
                .flatten()
                .filter(|g| value_str(g, "if").as_deref() == Some(device.as_str()))
                .filter(|g| !field_true(g, "disabled"))
                .map(|g| tunnel_gateway(g, status))
                .collect();
            let role = match (&views.gateways, gateways.is_empty()) {
                (None, _) => TunnelRole::Unknown,
                (Some(_), true) => TunnelRole::Inbound,
                (Some(_), false) => TunnelRole::Outbound,
            };
            let stale = peers_known.then(|| {
                role != TunnelRole::Inbound
                    && enabled
                    && is_stale(latest_handshake, now, stale_after_secs)
            });
            let routes: Vec<PolicyRoute> = gateways
                .iter()
                .flat_map(|g| policy_routes(rules, aliases, &g.name))
                .collect();
            let stranded_hosts = if stale == Some(true) {
                routes
                    .iter()
                    .flat_map(|r| r.hosts.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            let instance = server.and_then(|s| value_str(s, "name"));
            let mut names: Vec<&str> = gateways.iter().map(|g| g.name.as_str()).collect();
            names.push(&device);
            names.extend(instance.as_deref());
            let possibly_stranded = if stale == Some(true) && role == TunnelRole::Outbound {
                group_routes
                    .iter()
                    .filter(|r| group_relates(&r.gateway, &names))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let bounce_refused = bounce_refusal(&views, &gateways, &names);
            VpnTunnel {
                instance,
                uuid: server.and_then(|s| value_str(s, "uuid")),
                enabled,
                role,
                peer_endpoints,
                latest_handshake,
                handshake_age_secs: latest_handshake.map(|t| now.saturating_sub(t)),
                stale,
                gateways,
                routes,
                stranded_hosts,
                possibly_stranded,
                bounce_refused,
                device,
            }
        })
        .collect();

    for t in &tunnels {
        if t.stale == Some(true) {
            let age = t
                .handshake_age_secs
                .map_or("no handshake".to_string(), |a| {
                    format!("last handshake {a}s ago")
                });
            let hosts = if t.stranded_hosts.is_empty() {
                String::new()
            } else {
                format!("; stranding {}", t.stranded_hosts.join(", "))
            };
            let groups: Vec<String> = t
                .possibly_stranded
                .iter()
                .map(|r| format!("{} via group {}", r.hosts.join(", "), r.gateway))
                .collect();
            let hosts = if groups.is_empty() {
                hosts
            } else {
                format!("{hosts}; possibly stranding {}", groups.join("; "))
            };
            findings.push(VpnFinding {
                kind: FindingKind::StaleTunnel,
                tunnel: Some(t.device.clone()),
                message: format!("tunnel {} is stale ({age}){hosts}", t.device),
                endpoint: None,
                privilege: None,
            });
        }
        findings.extend(
            t.gateways
                .iter()
                .filter_map(|g| monitor_finding(&t.device, g)),
        );
    }
    let any_stale_outbound = tunnels
        .iter()
        .any(|t| t.stale == Some(true) && t.role == TunnelRole::Outbound);
    let possible_group_routes = if any_stale_outbound {
        group_routes
    } else {
        Vec::new()
    };
    if !possible_group_routes.is_empty() {
        let routes: Vec<String> = possible_group_routes
            .iter()
            .map(|r| format!("{} via group {}", r.hosts.join(", "), r.gateway))
            .collect();
        findings.push(VpnFinding {
            kind: FindingKind::StaleTunnel,
            tunnel: None,
            message: format!(
                "a tunnel is stale and gateway-group membership is not readable over the API, so these routes may be stranded: {}",
                routes.join("; ")
            ),
            endpoint: None,
            privilege: None,
        });
    }
    let healthy = findings.is_empty();
    VpnHealth {
        stale_after_secs,
        tunnels,
        findings,
        possible_group_routes,
        healthy,
    }
}

pub async fn read_vpn_health(
    client: &reqwest::Client,
    cfg: &Config,
    stale_after_secs: u64,
    now: u64,
) -> Result<VpnHealth, OpnsenseError> {
    let mut findings = Vec::new();
    let views = read_views(client, cfg, &mut findings).await?;
    Ok(vpn_health(views, findings, now, stale_after_secs))
}

// ── heal ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VpnHealStep {
    pub action: String,
    pub endpoint: String,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct TunnelHeal {
    pub device: String,
    pub instance: Option<String>,
    pub steps: Vec<VpnHealStep>,
    pub healed: bool,
    pub handshake_age_secs_after: Option<u64>,
    /// What remains when the API has no further fix; the operator needs a shell.
    pub needs_shell: Option<String>,
    /// Why healing this tunnel stopped early; `steps` holds everything sent first.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VpnHealReport {
    pub before: VpnHealth,
    pub tunnels: Vec<TunnelHeal>,
    /// Re-read after healing; `None` when nothing was healed or the re-read failed.
    pub after: Option<VpnHealth>,
    pub after_error: Option<String>,
    /// Any tunnel recorded an `error`.
    pub failed: bool,
}

pub struct HealOptions<'a> {
    /// Device (`wg4`) or instance name; `None` heals every stale tunnel.
    pub tunnel: Option<&'a str>,
    pub stale_after_secs: u64,
    /// Wait after each fix before re-reading handshakes.
    pub settle: Duration,
    pub now: &'a (dyn Fn() -> u64 + Sync),
}

struct Healer<'a> {
    client: &'a reqwest::Client,
    cfg: &'a Config,
    opts: &'a HealOptions<'a>,
    steps: Vec<VpnHealStep>,
    /// Outcome of the one shared reconfigure, sent before the first target's bounce.
    applied: Option<bool>,
    /// Set by a step that failed without stopping the heal of the current tunnel.
    error: Option<String>,
}

impl Healer<'_> {
    /// POST `path`; a 403 is recorded as a denied step and returns `false`.
    /// OPNsense reports some failures as HTTP 200 with `"result":"failed"` or a
    /// non-ok `"status"`; those are recorded and returned as errors.
    async fn post(&mut self, action: &str, path: &str) -> Result<bool, OpnsenseError> {
        let endpoint = format!("/api/{path}");
        match post_json(self.client, &self.cfg.api_url(path), &json!({})).await {
            Ok(v) => {
                let field = |k| v.get(k).and_then(Value::as_str);
                let failed = field("result").is_some_and(|r| r.eq_ignore_ascii_case("failed"))
                    || field("status").is_some_and(|s| !s.eq_ignore_ascii_case("ok"));
                let result = field("result")
                    .or(field("status"))
                    .unwrap_or("ok")
                    .to_string();
                self.steps.push(VpnHealStep {
                    action: action.to_string(),
                    endpoint: endpoint.clone(),
                    result: result.clone(),
                });
                if failed {
                    return Err(OpnsenseError::Rejected {
                        result,
                        body: format!("{action} ({endpoint})"),
                    });
                }
                Ok(true)
            }
            Err(e @ OpnsenseError::Forbidden { .. }) => {
                self.steps.push(VpnHealStep {
                    action: action.to_string(),
                    endpoint,
                    result: format!("denied: {e}"),
                });
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    fn skip(&mut self, action: &str, endpoint: &str, why: String) {
        self.steps.push(VpnHealStep {
            action: action.to_string(),
            endpoint: format!("/api/{endpoint}"),
            result: format!("skipped: {why}"),
        });
    }

    /// Wait the settle window, then measure the device's handshake.
    async fn recheck(&mut self, device: &str) -> Result<Recheck, OpnsenseError> {
        if !self.opts.settle.is_zero() {
            plugin_toolkit::time::sleep(self.opts.settle).await;
        }
        let show: SearchResult<Value> = match get_json(self.client, &self.cfg.api_url(SHOW)).await {
            Ok(s) => s,
            Err(e @ OpnsenseError::Forbidden { .. }) => {
                self.steps.push(VpnHealStep {
                    action: "re-check handshake".to_string(),
                    endpoint: format!("/api/{SHOW}"),
                    result: format!("denied: {e}"),
                });
                self.error
                    .get_or_insert_with(|| format!("re-check handshake denied: {e}"));
                return Ok(Recheck::Unknown);
            }
            Err(e) => return Err(e),
        };
        let latest = device_handshake(&show.rows, device).and_then(|(t, _)| t);
        let now = (self.opts.now)();
        self.steps.push(VpnHealStep {
            action: "re-check handshake".to_string(),
            endpoint: format!("/api/{SHOW}"),
            result: latest.map_or("no handshake".to_string(), |t| {
                format!("last handshake {}s ago", now.saturating_sub(t))
            }),
        });
        Ok(latest
            .filter(|_| !is_stale(latest, now, self.opts.stale_after_secs))
            .map_or(Recheck::Stale, |t| Recheck::Fresh(now.saturating_sub(t))))
    }

    /// Sent once per heal run: `wireguard configure` only restarts instances
    /// whose rendered config changed, so repeating it with nothing changed is a no-op.
    async fn reconfigure(&mut self) -> Result<bool, OpnsenseError> {
        if let Some(applied) = self.applied {
            return Ok(applied);
        }
        let applied = self
            .post("reconfigure WireGuard", "wireguard/service/reconfigure")
            .await?;
        self.applied = Some(applied);
        Ok(applied)
    }

    /// A rescue POST; any error is recorded as a step instead of returned.
    async fn rescue(&mut self, action: &str, path: &str) -> bool {
        let before = self.steps.len();
        match self.post(action, path).await {
            Ok(sent) => sent,
            Err(e) => {
                if self.steps.len() == before {
                    self.steps.push(VpnHealStep {
                        action: action.to_string(),
                        endpoint: format!("/api/{path}"),
                        result: format!("error: {e}"),
                    });
                }
                false
            }
        }
    }

    /// Disable then re-enable one instance; re-enables on any failure after
    /// the disable so the tunnel is never left off.
    async fn bounce(&mut self, uuid: &str, instance: &str) -> Result<bool, OpnsenseError> {
        let off = format!("wireguard/server/toggle_server/{uuid}/0");
        let on = format!("wireguard/server/toggle_server/{uuid}/1");
        let rest = async {
            if !self.post("disable instance", &off).await? {
                return Ok(None);
            }
            if !self
                .post("reconfigure WireGuard", "wireguard/service/reconfigure")
                .await?
            {
                return Ok(Some(Some("reconfigure denied after disable")));
            }
            if !self.post("enable instance", &on).await? {
                return Ok(Some(Some("enable denied")));
            }
            if !self
                .post("reconfigure WireGuard", "wireguard/service/reconfigure")
                .await?
            {
                return Ok(Some(Some("reconfigure denied after enable")));
            }
            Ok::<Option<Option<&str>>, OpnsenseError>(Some(None))
        }
        .await;
        let cause = match rest {
            Ok(None) => return Ok(false),
            Ok(Some(None)) => return Ok(true),
            Ok(Some(Some(c))) => c.to_string(),
            // OPNsense may have saved enabled=0 even when the disable reply was lost.
            Err(e) => e.to_string(),
        };
        let rescued = self.rescue("re-enable instance (rescue)", &on).await
            && self
                .rescue(
                    "reconfigure WireGuard (rescue)",
                    "wireguard/service/reconfigure",
                )
                .await;
        let state = if rescued {
            "was re-enabled".to_string()
        } else {
            format!("may be left disabled; check VPN > WireGuard > Instances > {instance}")
        };
        Err(OpnsenseError::Rejected {
            result: "bounce failed".to_string(),
            body: format!("instance {instance} (uuid {uuid}) {state}: {cause}"),
        })
    }

    /// Enable a disabled PIAWireguard cron job, or say why a shell is needed.
    async fn pia_cron(&mut self, t: &VpnTunnel) -> Result<Option<String>, OpnsenseError> {
        let jobs: SearchResult<Value> = match get_json(self.client, &self.cfg.api_url(CRON_JOBS))
            .await
        {
            Ok(j) => j,
            Err(e @ OpnsenseError::Forbidden { .. }) => {
                self.skip("find PIAWireguard cron job", CRON_JOBS, e.to_string());
                return Ok(Some(format!(
                    "could not read cron jobs ({e}); otherwise run /conf/PIAWireguard.py from the firewall shell"
                )));
            }
            Err(e) => return Err(e),
        };
        let pia: Vec<&Value> = jobs
            .rows
            .iter()
            .filter(|j| {
                value_str(j, "command")
                    .is_some_and(|v| v.to_ascii_lowercase().contains("piawireguard"))
            })
            .collect();
        if !plausibly_pia(t, &pia) {
            self.skip(
                "enable PIAWireguard cron job",
                CRON_JOBS,
                format!(
                    "tunnel {} is not one PIAWireguard manages (no PIA instance or gateway name, and no PIA cron job names it)",
                    t.device
                ),
            );
            return Ok(Some(format!(
                "tunnel {} is still stale and is not a PIA tunnel; check its peer from VPN > WireGuard",
                t.device
            )));
        }
        if pia.is_empty() {
            return Ok(Some(
                "no cron job runs PIAWireguard.py, and the OPNsense API cannot run a configd action on demand. Install its configd action (actions_piawireguard.conf) and add the job in System > Settings > Cron, or run /conf/PIAWireguard.py from the firewall shell".to_string(),
            ));
        }
        if pia.iter().any(|j| j.get("enabled").is_some_and(truthy)) {
            return Ok(Some(
                "the PIAWireguard cron job is enabled yet the tunnel stays stale, so PIAWireguard.py itself is failing (for example TLS verification of the PIA meta server). The API cannot run it on demand or show its output: run /conf/PIAWireguard.py from the firewall shell".to_string(),
            ));
        }
        // Enable one job only: extra disabled matches are likely duplicates the operator turned off.
        if let Some(uuid) = pia.iter().find_map(|j| value_str(j, "uuid"))
            && self
                .post(
                    "enable PIAWireguard cron job",
                    &format!("cron/settings/toggle_job/{uuid}/1"),
                )
                .await?
        {
            self.post("apply cron", "cron/service/reconfigure").await?;
            return Ok(None);
        }
        Ok(Some(
            "the PIAWireguard cron job is disabled and could not be enabled; run /conf/PIAWireguard.py from the firewall shell".to_string(),
        ))
    }

    async fn heal(&mut self, t: &VpnTunnel) -> TunnelHeal {
        let mut after = None;
        let (needs_shell, error) = match self.try_heal(t, &mut after).await {
            Ok(n) => (n, None),
            Err(e) => (None, Some(e.to_string())),
        };
        let error = error.or(self.error.take());
        TunnelHeal {
            device: t.device.clone(),
            instance: t.instance.clone(),
            steps: std::mem::take(&mut self.steps),
            healed: error.is_none() && after.is_some(),
            handshake_age_secs_after: after,
            needs_shell,
            error,
        }
    }

    async fn try_heal(
        &mut self,
        t: &VpnTunnel,
        after: &mut Option<u64>,
    ) -> Result<Option<String>, OpnsenseError> {
        let applied = self.reconfigure().await?;
        let mut check = Recheck::Stale;
        if applied {
            check = self.recheck(&t.device).await?;
        }
        let bounce = "wireguard/server/toggle_server";
        if check == Recheck::Unknown {
            self.skip("bounce instance", bounce, UNREADABLE.to_string());
        } else if check == Recheck::Stale {
            match (&t.uuid, &t.bounce_refused) {
                // A bounce saves toggles it cannot apply without reconfigure.
                _ if !applied => self.skip(
                    "bounce instance",
                    bounce,
                    "wireguard/service/reconfigure denied; grant VPN: WireGuard: Configuration/Status".to_string(),
                ),
                (_, Some(why)) => self.skip("bounce instance", bounce, why.clone()),
                (None, None) => self.skip(
                    "bounce instance",
                    bounce,
                    "instance uuid unknown (wireguard/server/search_server unreadable)".to_string(),
                ),
                (Some(uuid), None) => {
                    if self
                        .bounce(uuid, t.instance.as_deref().unwrap_or(&t.device))
                        .await?
                    {
                        check = self.recheck(&t.device).await?;
                    }
                }
            }
        }
        match check {
            Recheck::Fresh(age) => {
                *after = Some(age);
                Ok(None)
            }
            Recheck::Stale => self.pia_cron(t).await,
            Recheck::Unknown => {
                self.skip(
                    "find PIAWireguard cron job",
                    CRON_JOBS,
                    UNREADABLE.to_string(),
                );
                Ok(None)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recheck {
    Fresh(u64),
    Stale,
    Unknown,
}

const UNREADABLE: &str = "handshake unreadable after reconfigure; grant VPN: WireGuard: Status";

/// PIAWireguard names its instances and gateways after PIA; a cron job may
/// also name the tunnel it manages in its parameters.
fn plausibly_pia(t: &VpnTunnel, pia_jobs: &[&Value]) -> bool {
    let named_pia = t
        .instance
        .iter()
        .chain(t.gateways.iter().map(|g| &g.name))
        .any(|n| {
            n.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w.eq_ignore_ascii_case("pia"))
        });
    let names: Vec<String> = t
        .instance
        .iter()
        .chain(std::iter::once(&t.device))
        .map(|n| n.to_ascii_lowercase())
        .collect();
    named_pia
        || pia_jobs.iter().any(|j| {
            ["command", "parameters", "description"].iter().any(|k| {
                value_str(j, k).is_some_and(|v| {
                    let v = v.to_ascii_lowercase();
                    names.iter().any(|n| v.contains(n.as_str()))
                })
            })
        })
}

/// Heal stale outbound tunnels: reconfigure WireGuard once, then bounce the one instance,
/// then fall back to the PIAWireguard cron job. Never writes gateways or routes.
pub async fn heal_vpn(
    client: &reqwest::Client,
    cfg: &Config,
    opts: &HealOptions<'_>,
) -> Result<VpnHealReport, OpnsenseError> {
    let before = read_vpn_health(client, cfg, opts.stale_after_secs, (opts.now)()).await?;
    if let Some(sel) = opts.tunnel {
        let Some(t) = before
            .tunnels
            .iter()
            .find(|t| t.device == sel || t.instance.as_deref() == Some(sel))
        else {
            return Err(OpnsenseError::NotFound {
                kind: "WireGuard tunnel",
                selector: sel.to_string(),
            });
        };
        match t.role {
            TunnelRole::Outbound => {}
            TunnelRole::Inbound => {
                return Err(OpnsenseError::InvalidArgument(format!(
                    "tunnel {sel} ({}) has no gateway, so it is an inbound instance; heal only touches outbound tunnels",
                    t.device
                )));
            }
            TunnelRole::Unknown => {
                return Err(OpnsenseError::InvalidArgument(format!(
                    "cannot tell whether tunnel {sel} is outbound: gateways unreadable (needs System: Gateways)"
                )));
            }
        }
    }
    let targets: Vec<VpnTunnel> = before
        .tunnels
        .iter()
        .filter(|t| t.role == TunnelRole::Outbound && t.stale == Some(true))
        .filter(|t| {
            opts.tunnel
                .is_none_or(|sel| t.device == sel || t.instance.as_deref() == Some(sel))
        })
        .cloned()
        .collect();
    let mut healer = Healer {
        client,
        cfg,
        opts,
        steps: Vec::new(),
        applied: None,
        error: None,
    };
    let mut tunnels = Vec::new();
    for t in &targets {
        tunnels.push(healer.heal(t).await);
    }
    let (after, after_error) = if targets.is_empty() {
        (None, None)
    } else {
        match read_vpn_health(client, cfg, opts.stale_after_secs, (opts.now)()).await {
            Ok(h) => (Some(h), None),
            Err(e) => (None, Some(e.to_string())),
        }
    };
    let failed = tunnels.iter().any(|t| t.error.is_some());
    Ok(VpnHealReport {
        before,
        tunnels,
        after,
        after_error,
        failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::abi::{HttpRequest, HttpResponse};
    use std::sync::{Arc, Mutex};

    type Calls = Arc<Mutex<Vec<(String, String)>>>;
    /// `(method, url suffix, responses)`: the n-th matching call gets the n-th
    /// response, the last one repeating.
    type Route = (&'static str, &'static str, Vec<(u16, String)>);

    fn with_mock<T>(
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
        let cfg = Config::new("https://10.0.0.1", "k", "s").insecure(true);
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

    const NOW: u64 = 1_000_000;
    const STALE_AT: u64 = NOW - 35 * 3600;

    fn ok(v: Value) -> Vec<(u16, String)> {
        vec![(200, v.to_string())]
    }

    fn denied() -> Vec<(u16, String)> {
        vec![(403, String::new())]
    }

    fn show(handshake: u64) -> Value {
        json!({"rows": [
            {"type": "interface", "if": "wg4", "ifname": "PIA_Vancouver"},
            {"type": "peer", "if": "wg4", "ifname": "PIA_Vancouver", "name": "pia",
             "public-key": "pk", "endpoint": "140.228.21.128:1337", "latest-handshake": handshake},
            {"type": "peer", "if": "wg1", "ifname": "Home", "name": "phone",
             "public-key": "pk2", "endpoint": "(none)", "latest-handshake": NOW - 10},
        ]})
    }

    fn servers() -> Value {
        json!({"rows": [
            {"uuid": "srv-4", "name": "PIA_Vancouver", "enabled": "1", "instance": "4", "interface": "wg4"},
            {"uuid": "srv-1", "name": "Home", "enabled": "1", "instance": "1"},
        ]})
    }

    fn gateways(monitor_disable: &str) -> Value {
        json!({"rows": [
            {"name": "WAN_DHCP", "interface": "wan", "if": "igb0", "gateway": "203.0.113.1",
             "defaultgw": true, "upstream": true, "monitor_disable": "0", "monitor": "9.9.9.9", "disabled": false},
            {"name": "WG_VANCOUVER_GW", "interface": "opt4", "if": "wg4", "gateway": "10.29.128.1",
             "defaultgw": false, "upstream": false, "monitor_disable": monitor_disable, "monitor": "", "disabled": false},
            {"name": "HOME_GW", "interface": "opt1", "if": "wg1", "gateway": "10.9.0.1",
             "defaultgw": false, "upstream": false, "monitor_disable": "0", "monitor": "10.9.0.1", "disabled": false},
        ]})
    }

    fn gateway_status() -> Value {
        json!({"status": "ok", "items": [
            {"name": "WAN_DHCP", "address": "203.0.113.1", "status": "none", "status_translated": "Online", "monitor": "9.9.9.9"},
            {"name": "WG_VANCOUVER_GW", "address": "10.29.128.1", "status": "none", "status_translated": "Online", "monitor": "~"},
            {"name": "HOME_GW", "address": "10.9.0.1", "status": "", "status_translated": "Online", "monitor": "10.9.0.1"},
        ]})
    }

    fn rules() -> Value {
        json!({"rows": [
            {"uuid": "r1", "enabled": "1", "action": "pass", "source_net": "vpn_hosts_sweden",
             "gateway": "WG_VANCOUVER_GW", "description": "downloads via PIA"},
            {"uuid": "r2", "enabled": "0", "action": "pass", "source_net": "10.10.10.99",
             "gateway": "WG_VANCOUVER_GW"},
            {"uuid": "r3", "enabled": "1", "action": "pass", "source_net": "lan", "gateway": ""},
        ]})
    }

    fn aliases() -> Value {
        json!({"rows": [
            {"name": "vpn_hosts_sweden", "type": "host", "content": "freyr_hosts\n10.10.10.16"},
            {"name": "freyr_hosts", "type": "host", "content": "10.10.10.15"},
        ]})
    }

    fn read_routes(handshake: u64, monitor_disable: &str) -> Vec<Route> {
        vec![
            ("GET", SHOW, ok(show(handshake))),
            ("GET", SERVERS, ok(servers())),
            ("GET", GATEWAYS, ok(gateways(monitor_disable))),
            ("GET", GATEWAY_STATUS, ok(gateway_status())),
            ("GET", RULES, ok(rules())),
            ("GET", ALIASES, ok(aliases())),
        ]
    }

    #[test]
    fn health_names_stale_tunnel_its_gateway_and_stranded_hosts() {
        let (r, calls) = with_mock(read_routes(STALE_AT, "1"), async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        let h = r.unwrap();
        assert!(calls.iter().all(|(m, _)| m == "GET"));
        assert!(!h.healthy);
        let wg4 = h.tunnels.iter().find(|t| t.device == "wg4").unwrap();
        assert_eq!(wg4.instance.as_deref(), Some("PIA_Vancouver"));
        assert_eq!(wg4.stale, Some(true));
        assert_eq!(wg4.handshake_age_secs, Some(35 * 3600));
        assert_eq!(wg4.peer_endpoints, ["140.228.21.128:1337"]);
        assert_eq!(wg4.gateways.len(), 1);
        assert_eq!(wg4.gateways[0].name, "WG_VANCOUVER_GW");
        assert_eq!(wg4.gateways[0].status.as_deref(), Some("none"));
        assert_eq!(wg4.routes.len(), 1);
        assert_eq!(wg4.stranded_hosts, ["10.10.10.15", "10.10.10.16"]);

        let wg1 = h.tunnels.iter().find(|t| t.device == "wg1").unwrap();
        assert_eq!(wg1.stale, Some(false));
        assert!(wg1.stranded_hosts.is_empty());

        let kinds: Vec<(FindingKind, Option<&str>)> = h
            .findings
            .iter()
            .map(|f| (f.kind, f.tunnel.as_deref()))
            .collect();
        assert_eq!(
            kinds,
            [
                (FindingKind::StaleTunnel, Some("wg4")),
                (FindingKind::GatewayUnmonitored, Some("wg4")),
            ]
        );
        let stale = &h.findings[0].message;
        assert!(stale.contains("10.10.10.15"), "{stale}");
        let monitor = &h.findings[1].message;
        assert!(
            monitor.contains("monitoring disabled") && monitor.contains("Monitor IP"),
            "{monitor}"
        );
    }

    #[test]
    fn monitored_gateway_has_no_monitor_finding() {
        let gw = TunnelGateway {
            name: "G".into(),
            address: None,
            interface: None,
            default_route: false,
            monitor_disabled: false,
            monitor_ip: Some("10.29.0.1".into()),
            status: Some("".into()),
            status_translated: None,
        };
        assert!(monitor_finding("wg4", &gw).is_none());
        let no_ip = TunnelGateway {
            monitor_ip: None,
            ..gw
        };
        let f = monitor_finding("wg4", &no_ip).unwrap();
        assert!(f.message.contains("no monitor IP"), "{}", f.message);
    }

    #[test]
    fn missing_privileges_are_findings_not_errors() {
        let routes: Vec<Route> = vec![
            ("GET", SHOW, denied()),
            ("GET", SERVERS, ok(servers())),
            ("GET", GATEWAYS, denied()),
            ("GET", GATEWAY_STATUS, denied()),
            ("GET", RULES, vec![(404, String::new())]),
            ("GET", ALIASES, ok(aliases())),
        ];
        let (r, _) = with_mock(routes, async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        let h = r.unwrap();
        let privs: Vec<&str> = h
            .findings
            .iter()
            .filter_map(|f| f.privilege.as_deref())
            .collect();
        assert_eq!(
            privs,
            [
                "System: Gateways",
                "VPN: WireGuard: Status",
                "System: Gateways"
            ]
        );
        assert!(
            h.findings
                .iter()
                .any(|f| f.kind == FindingKind::EndpointUnavailable)
        );
        let wg4 = h.tunnels.iter().find(|t| t.device == "wg4").unwrap();
        assert_eq!(wg4.stale, None);
        assert!(!h.healthy);
    }

    fn health_with_show(rows: Value) -> VpnHealth {
        let mut routes = read_routes(STALE_AT, "0");
        routes[0].2 = ok(json!({ "rows": rows }));
        let (r, _) = with_mock(routes, async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        r.unwrap()
    }

    fn wg4(h: &VpnHealth) -> &VpnTunnel {
        h.tunnels.iter().find(|t| t.device == "wg4").unwrap()
    }

    #[test]
    fn ifname_only_peer_rows_give_a_fresh_tunnel() {
        let h = health_with_show(json!([
            {"type": "peer", "ifname": "wg4", "name": "pia", "public-key": "pk",
             "endpoint": "140.228.21.128:1337", "latest-handshake": NOW - 30},
        ]));
        let t = wg4(&h);
        assert_eq!(t.stale, Some(false));
        assert_eq!(t.handshake_age_secs, Some(30));
        assert_eq!(t.peer_endpoints, ["140.228.21.128:1337"]);
    }

    #[test]
    fn device_without_peer_rows_has_unknown_staleness() {
        let h = health_with_show(json!([
            {"type": "peer", "if": "wg1", "name": "phone", "public-key": "pk2",
             "endpoint": "(none)", "latest-handshake": NOW - 10},
        ]));
        assert_eq!(wg4(&h).stale, None);
        assert!(wg4(&h).stranded_hosts.is_empty());
    }

    #[test]
    fn peers_with_zero_or_missing_handshake_are_stale() {
        for peer in [
            json!({"type": "peer", "if": "wg4", "name": "pia", "public-key": "pk", "latest-handshake": 0}),
            json!({"type": "peer", "if": "wg4", "name": "pia", "public-key": "pk"}),
        ] {
            let h = health_with_show(json!([peer]));
            assert_eq!(wg4(&h).stale, Some(true));
            assert_eq!(wg4(&h).latest_handshake, None);
        }
    }

    #[test]
    fn heal_sends_nothing_for_a_device_without_peer_rows() {
        let mut routes = read_routes(STALE_AT, "1");
        routes[0].2 = ok(json!({"rows": []}));
        let (r, calls) = heal_with(routes, None);
        r.unwrap();
        assert!(posts(&calls).is_empty());
    }

    #[test]
    fn server_device_comes_from_the_instance_or_maps_an_opt_id_through_gateways() {
        let gw = gateways("0")["rows"].as_array().unwrap().clone();
        let opt = json!({"name": "PIA_Vancouver", "interface": "opt4"});
        assert_eq!(server_device(&opt, &gw).as_deref(), Some("wg4"));
        let both = json!({"instance": "4", "interface": "opt1"});
        assert_eq!(server_device(&both, &gw).as_deref(), Some("wg4"));
        assert_eq!(server_device(&json!({"interface": "opt9"}), &gw), None);
        assert_eq!(server_device(&json!({"interface": "wan"}), &gw), None);
    }

    #[test]
    fn opt_interface_on_a_server_row_gives_no_extra_device() {
        let mut routes = read_routes(STALE_AT, "1");
        let mut sv = servers();
        sv["rows"][0] =
            json!({"uuid": "srv-4", "name": "PIA_Vancouver", "enabled": "1", "interface": "opt4"});
        routes[1].2 = ok(sv);
        let (r, _) = with_mock(routes, async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        let h = r.unwrap();
        let devices: Vec<&str> = h.tunnels.iter().map(|t| t.device.as_str()).collect();
        assert_eq!(devices, ["wg1", "wg4"]);
        assert_eq!(wg4(&h).uuid.as_deref(), Some("srv-4"));
    }

    #[test]
    fn ifname_only_show_rows_list_devices_without_an_instance() {
        let mut routes = read_routes(STALE_AT, "1");
        routes[1].2 = ok(json!({"rows": []}));
        routes[0].2 = ok(json!({"rows": [
            {"type": "interface", "ifname": "wg7"},
            {"type": "peer", "ifname": "wg7", "name": "p", "public-key": "pk", "latest-handshake": NOW - 5},
            {"type": "peer", "if": "wg4", "ifname": "PIA_Vancouver", "name": "pia",
             "public-key": "pk", "latest-handshake": STALE_AT},
        ]}));
        let (r, _) = with_mock(routes, async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        let devices: Vec<String> = r.unwrap().tunnels.into_iter().map(|t| t.device).collect();
        assert_eq!(devices, ["wg4", "wg7"]);
    }

    #[test]
    fn hosts_routed_via_a_gateway_group_are_possibly_stranded() {
        let mut routes = read_routes(STALE_AT, "1");
        let mut ru = rules();
        ru["rows"][2]["gateway"] = json!("PIA_FAILOVER");
        ru["rows"][2]["source_net"] = json!("10.10.10.20");
        routes[4].2 = ok(ru);
        let (r, _) = with_mock(routes, async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        let h = r.unwrap();
        let t = wg4(&h);
        assert_eq!(t.possibly_stranded.len(), 1);
        assert_eq!(t.possibly_stranded[0].gateway, "PIA_FAILOVER");
        assert_eq!(t.possibly_stranded[0].hosts, ["10.10.10.20"]);
        assert!(!t.stranded_hosts.contains(&"10.10.10.20".to_string()));
        let msg = &h.findings[0].message;
        assert!(
            msg.contains("possibly stranding 10.10.10.20 via group PIA_FAILOVER"),
            "{msg}"
        );
        let wg1 = h.tunnels.iter().find(|t| t.device == "wg1").unwrap();
        assert!(wg1.possibly_stranded.is_empty());
        assert_eq!(h.possible_group_routes.len(), 1);
    }

    fn two_stale_tunnels(group: &str) -> VpnHealth {
        let mut routes = read_routes(STALE_AT, "0");
        let mut sh = show(STALE_AT);
        sh["rows"].as_array_mut().unwrap().push(json!(
            {"type": "peer", "if": "wg7", "ifname": "Mullvad_Oslo", "name": "mv",
             "public-key": "pk7", "endpoint": "198.51.100.7:51820", "latest-handshake": STALE_AT}
        ));
        routes[0].2 = ok(sh);
        let mut sv = servers();
        sv["rows"].as_array_mut().unwrap().push(json!(
            {"uuid": "srv-7", "name": "Mullvad_Oslo", "enabled": "1", "instance": "7", "interface": "wg7"}
        ));
        routes[1].2 = ok(sv);
        let mut gw = gateways("0");
        gw["rows"].as_array_mut().unwrap().push(json!(
            {"name": "WG_OSLO_GW", "interface": "opt7", "if": "wg7", "gateway": "10.64.0.1",
             "defaultgw": false, "upstream": false, "monitor_disable": "0", "monitor": "10.64.0.1", "disabled": false}
        ));
        routes[2].2 = ok(gw);
        let mut ru = rules();
        ru["rows"][2]["gateway"] = json!(group);
        ru["rows"][2]["source_net"] = json!("10.10.10.20");
        routes[4].2 = ok(ru);
        let (r, _) = with_mock(routes, async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        r.unwrap()
    }

    fn group_findings(h: &VpnHealth) -> usize {
        h.findings
            .iter()
            .filter(|f| f.tunnel.is_none() && f.message.contains("via group"))
            .count()
    }

    #[test]
    fn unrelated_group_is_reported_once_at_health_level() {
        let h = two_stale_tunnels("BACKUP_LINKS");
        let stale: Vec<&VpnTunnel> = h.tunnels.iter().filter(|t| t.stale == Some(true)).collect();
        assert_eq!(stale.len(), 2);
        assert!(stale.iter().all(|t| t.possibly_stranded.is_empty()));
        assert_eq!(h.possible_group_routes.len(), 1);
        assert_eq!(group_findings(&h), 1);
        assert!(
            !h.findings
                .iter()
                .any(|f| f.tunnel.is_some() && f.message.contains("BACKUP_LINKS"))
        );
    }

    #[test]
    fn related_group_is_listed_on_its_tunnel_only() {
        let h = two_stale_tunnels("OSLO_FAILOVER");
        let wg7 = h.tunnels.iter().find(|t| t.device == "wg7").unwrap();
        assert_eq!(wg7.possibly_stranded.len(), 1);
        assert_eq!(wg7.possibly_stranded[0].gateway, "OSLO_FAILOVER");
        assert!(wg4(&h).possibly_stranded.is_empty());
        assert_eq!(group_findings(&h), 1);
    }

    #[test]
    fn heal_stops_after_a_denied_recheck() {
        let mut routes = read_routes(STALE_AT, "1");
        routes[0].2 = vec![(200, show(STALE_AT).to_string()), (403, String::new())];
        routes.push(("POST", "wireguard/service/reconfigure", reply("ok")));
        let (r, calls) = heal_with(routes, Some("wg4"));
        let r = r.unwrap();
        let t = &r.tunnels[0];
        assert!(
            t.steps
                .iter()
                .any(|s| s.action == "re-check handshake" && s.result.starts_with("denied"))
        );
        assert!(
            t.error
                .as_deref()
                .unwrap()
                .contains("re-check handshake denied")
        );
        assert!(!t.healed);
        assert!(r.failed);
        assert_eq!(
            t.steps
                .iter()
                .filter(|s| s.result == format!("skipped: {UNREADABLE}"))
                .count(),
            2
        );
        assert_eq!(posts(&calls), ["wireguard/service/reconfigure"]);
        assert!(!calls.iter().any(|(_, p)| p.contains("cron/")));
    }

    #[test]
    fn non_pass_rules_with_unknown_gateways_are_not_groups() {
        let known = [json!({"name": "WG_GW"})];
        let rules = [
            json!({"enabled": "1", "action": "block", "gateway": "STALE_GW"}),
            json!({"enabled": "1", "action": "reject", "gateway": "STALE_GW"}),
            json!({"enabled": "1", "action": "pass", "gateway": "PIA_FAILOVER"}),
        ];
        assert_eq!(group_gateways(&rules, &known), ["PIA_FAILOVER"]);
        assert!(group_gateways(&rules[..2], &known).is_empty());
    }

    #[test]
    fn rule_gateway_matches_name_or_labelled_name() {
        assert!(rule_uses_gateway("WG_GW", "WG_GW"));
        assert!(rule_uses_gateway("WG_GW - 10.0.0.1", "WG_GW"));
        assert!(!rule_uses_gateway("WG_GW2", "WG_GW"));
    }

    fn heal_with(
        routes: Vec<Route>,
        tunnel: Option<&str>,
    ) -> (Result<VpnHealReport, OpnsenseError>, Vec<(String, String)>) {
        let now = || NOW;
        with_mock(routes, async |c, cfg| {
            let opts = HealOptions {
                tunnel,
                stale_after_secs: 180,
                settle: Duration::ZERO,
                now: &now,
            };
            heal_vpn(c, cfg, &opts).await
        })
    }

    fn posts(calls: &[(String, String)]) -> Vec<String> {
        calls
            .iter()
            .filter(|(m, _)| m == "POST")
            .map(|(_, u)| u.trim_start_matches("https://10.0.0.1/api/").to_string())
            .collect()
    }

    fn reply(result: &str) -> Vec<(u16, String)> {
        ok(json!({"result": result}))
    }

    #[test]
    fn heal_stops_after_reconfigure_when_handshake_recovers() {
        let mut routes = read_routes(STALE_AT, "1");
        routes[0].2 = vec![
            (200, show(STALE_AT).to_string()),
            (200, show(NOW - 5).to_string()),
        ];
        routes.push(("POST", "wireguard/service/reconfigure", reply("ok")));
        let (r, calls) = heal_with(routes, None);
        let r = r.unwrap();
        assert_eq!(posts(&calls), ["wireguard/service/reconfigure"]);
        assert_eq!(r.tunnels.len(), 1);
        assert!(r.tunnels[0].healed);
        assert_eq!(r.tunnels[0].handshake_age_secs_after, Some(5));
        assert_eq!(r.tunnels[0].needs_shell, None);
    }

    #[test]
    fn heal_bounces_the_instance_then_enables_the_pia_cron_job() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "toggle_server/srv-4/0", reply("Disabled")),
            ("POST", "toggle_server/srv-4/1", reply("Enabled")),
            (
                "GET",
                CRON_JOBS,
                ok(json!({"rows": [
                    {"uuid": "c1", "enabled": "0", "command": "/usr/local/bin/python3 /conf/PIAWireguard.py"},
                    {"uuid": "c2", "enabled": "1", "command": "Firmware update check"},
                ]})),
            ),
            ("POST", "cron/settings/toggle_job/c1/1", reply("Enabled")),
            ("POST", "cron/service/reconfigure", reply("ok")),
        ]);
        let (r, calls) = heal_with(routes, Some("PIA_Vancouver"));
        let r = r.unwrap();
        assert_eq!(
            posts(&calls),
            [
                "wireguard/service/reconfigure",
                "wireguard/server/toggle_server/srv-4/0",
                "wireguard/service/reconfigure",
                "wireguard/server/toggle_server/srv-4/1",
                "wireguard/service/reconfigure",
                "cron/settings/toggle_job/c1/1",
                "cron/service/reconfigure",
            ]
        );
        let t = &r.tunnels[0];
        assert!(!t.healed);
        assert_eq!(t.needs_shell, None);
    }

    #[test]
    fn heal_reconfigures_once_for_every_target() {
        let mut routes = read_routes(STALE_AT, "1");
        let mut both_stale = show(STALE_AT);
        both_stale["rows"][2]["latest-handshake"] = json!(STALE_AT);
        routes[0].2 = ok(both_stale);
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "/0", denied()),
            ("GET", CRON_JOBS, ok(json!({"rows": []}))),
        ]);
        let (r, calls) = heal_with(routes, None);
        assert_eq!(r.unwrap().tunnels.len(), 2);
        let reconfigures = posts(&calls)
            .iter()
            .filter(|p| *p == "wireguard/service/reconfigure")
            .count();
        assert_eq!(reconfigures, 1);
    }

    #[test]
    fn heal_reports_shell_needed_when_the_pia_cron_job_already_runs() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "toggle_server/srv-4/0", denied()),
            (
                "GET",
                CRON_JOBS,
                ok(json!({"rows": [{"uuid": "c1", "enabled": "1", "command": "piawireguard monitor"}]})),
            ),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        let t = &r.unwrap().tunnels[0];
        assert_eq!(
            posts(&calls),
            [
                "wireguard/service/reconfigure",
                "wireguard/server/toggle_server/srv-4/0"
            ]
        );
        assert!(
            t.steps
                .iter()
                .any(|s| s.result.contains("VPN: WireGuard: Configuration"))
        );
        let shell = t.needs_shell.as_deref().unwrap();
        assert!(shell.contains("/conf/PIAWireguard.py"), "{shell}");
    }

    fn heal_with_cron(jobs: Value) -> (VpnHealReport, Vec<(String, String)>) {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "toggle_server/srv-4/0", denied()),
            ("GET", CRON_JOBS, ok(json!({ "rows": jobs }))),
            ("POST", "cron/settings/toggle_job/c1/1", reply("Enabled")),
            ("POST", "cron/settings/toggle_job/c2/1", reply("Enabled")),
            ("POST", "cron/service/reconfigure", reply("ok")),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        (r.unwrap(), calls)
    }

    fn cron_posts(calls: &[(String, String)]) -> Vec<String> {
        posts(calls)
            .into_iter()
            .filter(|p| p.starts_with("cron/"))
            .collect()
    }

    #[test]
    fn heal_leaves_a_non_pia_cron_job_alone() {
        let (r, calls) = heal_with_cron(json!([
            {"uuid": "c1", "enabled": "0", "command": "rsync", "description": "Olympia NAS rsync"},
        ]));
        assert!(cron_posts(&calls).is_empty());
        let shell = r.tunnels[0].needs_shell.as_deref().unwrap();
        assert!(shell.contains("no cron job"), "{shell}");
    }

    #[test]
    fn heal_enables_nothing_when_a_pia_cron_job_is_already_enabled() {
        let (r, calls) = heal_with_cron(json!([
            {"uuid": "c1", "enabled": "0", "command": "/conf/PIAWireguard.py"},
            {"uuid": "c2", "enabled": "1", "command": "/conf/PIAWireguard.py"},
        ]));
        assert!(cron_posts(&calls).is_empty());
        let shell = r.tunnels[0].needs_shell.as_deref().unwrap();
        assert!(
            shell.contains("is enabled yet the tunnel stays stale"),
            "{shell}"
        );
    }

    #[test]
    fn heal_enables_only_the_first_disabled_pia_cron_job() {
        let (r, calls) = heal_with_cron(json!([
            {"uuid": "c1", "enabled": "0", "command": "/conf/PIAWireguard.py"},
            {"uuid": "c2", "enabled": "0", "command": "/conf/PIAWireguard.py"},
        ]));
        assert_eq!(
            cron_posts(&calls),
            ["cron/settings/toggle_job/c1/1", "cron/service/reconfigure"]
        );
        assert_eq!(r.tunnels[0].needs_shell, None);
    }

    #[test]
    fn heal_records_a_failed_cron_enable_as_a_failed_step() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "toggle_server/srv-4/0", denied()),
            (
                "GET",
                CRON_JOBS,
                ok(json!({"rows": [{"uuid": "c1", "enabled": "0", "command": "/conf/PIAWireguard.py"}]})),
            ),
            ("POST", "cron/settings/toggle_job/c1/1", reply("failed")),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        let t = &r.unwrap().tunnels[0];
        assert_eq!(cron_posts(&calls), ["cron/settings/toggle_job/c1/1"]);
        assert_eq!(t.steps.last().unwrap().result, "failed");
        assert!(!t.healed);
        assert!(
            t.error
                .as_deref()
                .unwrap()
                .contains("enable PIAWireguard cron job")
        );
    }

    #[test]
    fn heal_treats_a_failed_reconfigure_status_as_not_applied() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.push((
            "POST",
            "wireguard/service/reconfigure",
            ok(json!({"status": "failed"})),
        ));
        let (r, calls) = heal_with(routes, Some("wg4"));
        let t = &r.unwrap().tunnels[0];
        assert_eq!(posts(&calls), ["wireguard/service/reconfigure"]);
        assert_eq!(t.steps.last().unwrap().result, "failed");
        assert!(!t.healed);
        assert!(t.error.is_some());
    }

    #[test]
    fn plausibly_pia_needs_pia_as_a_whole_word() {
        let h = health_with_show(json!([]));
        let mut t = wg4(&h).clone();
        t.gateways.clear();
        t.instance = Some("olympia".to_string());
        assert!(!plausibly_pia(&t, &[]));
        t.instance = Some("PIA_Vancouver".to_string());
        assert!(plausibly_pia(&t, &[]));
        t.instance = Some("wg-pia".to_string());
        assert!(plausibly_pia(&t, &[]));
    }

    fn heal_error(r: Result<VpnHealReport, OpnsenseError>) -> String {
        let r = r.unwrap();
        assert!(r.failed);
        let t = &r.tunnels[0];
        assert!(!t.healed);
        t.error.clone().unwrap()
    }

    #[test]
    fn heal_continues_to_the_next_tunnel_when_a_bounce_fails() {
        let two = |h4: u64, h5: u64| {
            let mut v = show(h4);
            let rows = v["rows"].as_array_mut().unwrap();
            rows.push(json!({"type": "interface", "if": "wg5", "ifname": "PIA_Toronto"}));
            rows.push(
                json!({"type": "peer", "if": "wg5", "ifname": "PIA_Toronto", "name": "pia5",
                "public-key": "pk5", "endpoint": "140.228.21.129:1337", "latest-handshake": h5}),
            );
            (200, v.to_string())
        };
        let mut srv = servers();
        srv["rows"].as_array_mut().unwrap().push(json!(
            {"uuid": "srv-5", "name": "PIA_Toronto", "enabled": "1", "instance": "5", "interface": "wg5"}
        ));
        let mut gw = gateways("1");
        gw["rows"].as_array_mut().unwrap().push(json!(
            {"name": "WG_TORONTO_GW", "interface": "opt5", "if": "wg5", "gateway": "10.29.129.1",
             "defaultgw": false, "upstream": false, "monitor_disable": "1", "monitor": "", "disabled": false}
        ));
        let mut routes = read_routes(STALE_AT, "1");
        routes[0].2 = vec![
            two(STALE_AT, STALE_AT),
            two(STALE_AT, STALE_AT),
            two(STALE_AT, STALE_AT),
            two(STALE_AT, NOW - 5),
        ];
        routes[1].2 = ok(srv);
        routes[2].2 = ok(gw);
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "toggle_server/srv-4/0", reply("Disabled")),
            ("POST", "toggle_server/srv-4/1", reply("failed")),
            ("POST", "toggle_server/srv-5/0", reply("Disabled")),
            ("POST", "toggle_server/srv-5/1", reply("Enabled")),
        ]);
        let (r, _) = heal_with(routes, None);
        let r = r.unwrap();
        assert!(r.failed);
        assert!(r.after.is_some());
        let [wg4, wg5] = &r.tunnels[..] else {
            panic!("{:?}", r.tunnels)
        };
        assert_eq!(wg4.device, "wg4");
        assert!(!wg4.healed);
        let e = wg4.error.as_deref().unwrap();
        assert!(e.contains("srv-4"), "{e}");
        let actions: Vec<&str> = wg4.steps.iter().map(|s| s.action.as_str()).collect();
        assert!(actions.contains(&"disable instance"), "{actions:?}");
        assert!(
            actions.contains(&"re-enable instance (rescue)"),
            "{actions:?}"
        );
        assert_eq!(wg5.device, "wg5");
        assert!(wg5.healed, "{wg5:?}");
        assert!(wg5.error.is_none());
    }

    #[test]
    fn heal_re_enables_the_instance_when_the_bounce_fails() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            (
                "POST",
                "wireguard/service/reconfigure",
                vec![(200, r#"{"result":"ok"}"#.into()), (500, String::new())],
            ),
            ("POST", "toggle_server/srv-4/0", reply("Disabled")),
            ("POST", "toggle_server/srv-4/1", reply("Enabled")),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        heal_error(r);
        assert_eq!(
            posts(&calls).last().map(String::as_str),
            Some("wireguard/service/reconfigure")
        );
        assert!(posts(&calls).contains(&"wireguard/server/toggle_server/srv-4/1".to_string()));
    }

    #[test]
    fn heal_rescues_the_instance_when_the_disable_reply_is_lost() {
        for disable in [
            vec![(0, String::new())],
            vec![(500, String::new())],
            reply("failed"),
        ] {
            let mut routes = read_routes(STALE_AT, "1");
            routes.extend([
                ("POST", "wireguard/service/reconfigure", reply("ok")),
                ("POST", "toggle_server/srv-4/0", disable),
                ("POST", "toggle_server/srv-4/1", reply("Enabled")),
            ]);
            let (r, calls) = heal_with(routes, Some("wg4"));
            let e = heal_error(r);
            assert!(e.contains("was re-enabled"), "{e}");
            assert_eq!(
                posts(&calls),
                [
                    "wireguard/service/reconfigure",
                    "wireguard/server/toggle_server/srv-4/0",
                    "wireguard/server/toggle_server/srv-4/1",
                    "wireguard/service/reconfigure",
                ]
            );
        }
    }

    #[test]
    fn heal_skips_the_bounce_when_reconfigure_is_denied() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            (
                "POST",
                "wireguard/service/reconfigure",
                vec![(403, String::new())],
            ),
            ("POST", "toggle_server/srv-4/0", reply("Disabled")),
            ("GET", CRON_JOBS, ok(json!({ "rows": [] }))),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        let r = r.unwrap();
        assert!(!posts(&calls).iter().any(|p| p.contains("toggle_server")));
        let skip = r.tunnels[0]
            .steps
            .iter()
            .find(|s| s.action == "bounce instance")
            .unwrap();
        assert!(
            skip.result.contains("VPN: WireGuard: Configuration/Status"),
            "{}",
            skip.result
        );
    }

    #[test]
    fn heal_rescues_the_instance_when_reconfigure_is_denied_mid_bounce() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            (
                "POST",
                "wireguard/service/reconfigure",
                vec![(200, r#"{"result":"ok"}"#.into()), (403, String::new())],
            ),
            ("POST", "toggle_server/srv-4/0", reply("Disabled")),
            ("POST", "toggle_server/srv-4/1", reply("Enabled")),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        let e = heal_error(r);
        assert!(e.contains("reconfigure denied after disable"), "{e}");
        assert_eq!(
            posts(&calls)[..3],
            [
                "wireguard/service/reconfigure",
                "wireguard/server/toggle_server/srv-4/0",
                "wireguard/service/reconfigure",
            ]
        );
        assert_eq!(posts(&calls)[3], "wireguard/server/toggle_server/srv-4/1");
    }

    #[test]
    fn heal_says_the_instance_may_be_left_disabled_when_the_rescue_fails() {
        let mut routes = read_routes(STALE_AT, "1");
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "toggle_server/srv-4/0", vec![(0, String::new())]),
            ("POST", "toggle_server/srv-4/1", vec![(500, String::new())]),
        ]);
        let (r, _) = heal_with(routes, Some("wg4"));
        let e = heal_error(r);
        assert!(e.contains("may be left disabled"), "{e}");
        assert!(e.contains("srv-4"), "{e}");
    }

    #[test]
    fn heal_never_bounces_a_default_route_tunnel() {
        let mut routes = read_routes(STALE_AT, "1");
        let mut gw = gateways("1");
        gw["rows"][1]["upstream"] = json!(true);
        routes[2].2 = ok(gw);
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("GET", CRON_JOBS, ok(json!({"rows": []}))),
        ]);
        let (r, calls) = heal_with(routes, None);
        let t = &r.unwrap().tunnels[0];
        assert_eq!(posts(&calls), ["wireguard/service/reconfigure"]);
        assert!(
            t.steps
                .iter()
                .any(|s| s.result.contains("default/upstream"))
        );
        assert!(t.needs_shell.as_deref().unwrap().contains("no cron job"));
    }

    fn refused_bounce(routes: Vec<Route>) -> TunnelHeal {
        let mut routes = routes;
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("GET", CRON_JOBS, ok(json!({"rows": []}))),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        assert_eq!(posts(&calls), ["wireguard/service/reconfigure"]);
        r.unwrap().tunnels.remove(0)
    }

    #[test]
    fn heal_refuses_when_gateways_are_unreadable() {
        let mut routes = read_routes(STALE_AT, "1");
        routes[2].2 = denied();
        let (r, calls) = heal_with(routes.clone(), Some("wg4"));
        assert!(
            matches!(r, Err(OpnsenseError::InvalidArgument(m)) if m.contains("gateways unreadable"))
        );
        assert!(posts(&calls).is_empty());
        let (r, calls) = heal_with(routes, None);
        assert!(r.unwrap().tunnels.is_empty());
        assert!(posts(&calls).is_empty());
    }

    /// wg1 (`Home`) as a road-warrior server: no gateway, idle phone peer.
    fn inbound_idle_routes() -> Vec<Route> {
        let mut routes = read_routes(STALE_AT, "1");
        let mut sh = show(STALE_AT);
        sh["rows"][2]["latest-handshake"] = json!(NOW - 3600);
        routes[0].2 = ok(sh);
        let mut gw = gateways("1");
        gw["rows"].as_array_mut().unwrap().remove(2);
        routes[2].2 = ok(gw);
        routes
    }

    #[test]
    fn idle_inbound_instance_is_never_stale_or_unhealthy() {
        let mut routes = inbound_idle_routes();
        let mut sh = show(NOW - 5);
        sh["rows"][2]["latest-handshake"] = json!(NOW - 3600);
        routes[0].2 = ok(sh);
        let mut gw = gateways("0");
        gw["rows"].as_array_mut().unwrap().remove(2);
        gw["rows"][1]["monitor"] = json!("10.29.0.1");
        routes[2].2 = ok(gw);
        let mut st = gateway_status();
        st["items"][1]["status"] = json!("");
        routes[3].2 = ok(st);
        let (r, _) = with_mock(routes, async |c, cfg| {
            read_vpn_health(c, cfg, 180, NOW).await
        });
        let h = r.unwrap();
        let wg1 = h.tunnels.iter().find(|t| t.device == "wg1").unwrap();
        assert_eq!(wg1.role, TunnelRole::Inbound);
        assert_eq!(wg1.stale, Some(false));
        assert_eq!(wg1.handshake_age_secs, Some(3600));
        assert!(h.findings.is_empty(), "{:?}", h.findings);
        assert!(h.healthy);
    }

    #[test]
    fn heal_leaves_idle_inbound_instance_alone_and_heals_pia() {
        let mut routes = inbound_idle_routes();
        routes[0].2 = vec![
            (200, show(STALE_AT).to_string()),
            (200, show(NOW - 5).to_string()),
        ];
        routes.push(("POST", "wireguard/service/reconfigure", reply("ok")));
        let (r, calls) = heal_with(routes, None);
        let r = r.unwrap();
        assert_eq!(posts(&calls), ["wireguard/service/reconfigure"]);
        let devices: Vec<&str> = r.tunnels.iter().map(|t| t.device.as_str()).collect();
        assert_eq!(devices, ["wg4"]);
        assert!(r.tunnels[0].healed);
    }

    #[test]
    fn heal_refuses_an_explicit_inbound_tunnel() {
        let (r, calls) = heal_with(inbound_idle_routes(), Some("Home"));
        assert!(
            matches!(r, Err(OpnsenseError::InvalidArgument(m)) if m.contains("inbound") && m.contains("wg1"))
        );
        assert!(posts(&calls).is_empty());
    }

    #[test]
    fn heal_skips_the_pia_cron_job_for_a_non_pia_tunnel() {
        let mut routes = read_routes(STALE_AT, "1");
        let mut sv = servers();
        sv["rows"][0]["name"] = json!("Mullvad");
        routes[1].2 = ok(sv);
        let mut gw = gateways("1");
        gw["rows"][1]["name"] = json!("WG_MULLVAD_GW");
        routes[2].2 = ok(gw);
        let mut ru = rules();
        ru["rows"][0]["gateway"] = json!("WG_MULLVAD_GW");
        ru["rows"][1]["gateway"] = json!("WG_MULLVAD_GW");
        routes[4].2 = ok(ru);
        routes.extend([
            ("POST", "wireguard/service/reconfigure", reply("ok")),
            ("POST", "toggle_server/srv-4/0", denied()),
            (
                "GET",
                CRON_JOBS,
                ok(json!({"rows": [{"uuid": "c1", "enabled": "0", "command": "piawireguard monitor"}]})),
            ),
        ]);
        let (r, calls) = heal_with(routes, Some("wg4"));
        let t = &r.unwrap().tunnels[0];
        assert!(!posts(&calls).iter().any(|p| p.starts_with("cron/")));
        assert!(
            t.steps
                .iter()
                .any(|s| s.result.contains("not one PIAWireguard manages"))
        );
        assert!(
            t.needs_shell
                .as_deref()
                .unwrap()
                .contains("not a PIA tunnel")
        );
    }

    #[test]
    fn heal_refuses_to_bounce_the_active_default_gateway() {
        let mut routes = read_routes(STALE_AT, "1");
        let mut gw = gateways("1");
        gw["rows"][1]["defaultgw"] = json!(true);
        routes[2].2 = ok(gw);
        let t = refused_bounce(routes);
        assert!(
            t.steps
                .iter()
                .any(|s| s.result.contains("WG_VANCOUVER_GW is default/upstream"))
        );
    }

    #[test]
    fn heal_refuses_to_bounce_a_possible_gateway_group_member() {
        let mut routes = read_routes(STALE_AT, "1");
        let mut r = rules();
        r["rows"][2]["gateway"] = json!("PIA_FAILOVER");
        routes[4].2 = ok(r);
        let t = refused_bounce(routes);
        assert!(
            t.steps
                .iter()
                .any(|s| s.result.contains("PIA_FAILOVER") && s.result.contains("gateway group"))
        );
    }

    #[test]
    fn heal_skips_fresh_tunnels_and_rejects_unknown_ones() {
        let (r, calls) = heal_with(read_routes(NOW - 5, "0"), None);
        assert!(r.unwrap().tunnels.is_empty());
        assert!(posts(&calls).is_empty());
        let (r, _) = heal_with(read_routes(NOW - 5, "0"), Some("wg9"));
        assert!(matches!(r, Err(OpnsenseError::NotFound { .. })));
    }

    #[test]
    fn bounce_refusal_names_the_group_related_to_the_tunnel() {
        let rule = |gw: &str| json!({"gateway": gw, "enabled": "1", "action": "pass"});
        let views = VpnViews {
            gateways: Some(vec![json!({"name": "WAN_GW"})]),
            rules: Some(vec![rule("HOME_FAILOVER"), rule("VANCOUVER_GROUP")]),
            ..Default::default()
        };
        let msg = bounce_refusal(&views, &[], &["WG_VANCOUVER_GW", "wg1"]).unwrap();
        assert!(msg.contains("VANCOUVER_GROUP"), "{msg}");
        assert!(!msg.contains("HOME_FAILOVER"), "{msg}");
    }
}
