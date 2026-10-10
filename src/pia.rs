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

/// Apply endpoints acknowledge with `status: ok` or `result: ok`.
pub(crate) fn is_ok_status(v: &Value) -> bool {
    field_str(v, "status") == "ok" || field_str(v, "result") == "ok"
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GatewayInfo {
    pub uuid: String,
    pub name: String,
    pub interface: String,
    /// The far-gateway address (PIA's per-server `server_vip`).
    pub address: String,
    pub disabled: bool,
    pub status: String,
    /// dpinger monitoring is off for this gateway.
    pub monitor_disable: bool,
    /// Explicit monitor IP; empty means dpinger pings `address`.
    pub monitor: String,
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
    /// PIA gateways whose dpinger monitoring cannot reflect tunnel health.
    pub monitor_antipatterns: Vec<MonitorIssue>,
    pub skip_rules_when_gateway_down: String,
    /// True when the tunnel is healthy, the port alias reads, the kill switch is
    /// not missing and some inbound forward targets the forwarded port. An
    /// `unknown` kill switch does not fail this but is listed in `unverified`.
    pub healthy: bool,
    pub unverified: Vec<String>,
    /// Endpoint IP of the tunnel's freshest peer (the connected PIA server).
    pub server_ip: Option<String>,
    /// Some enabled destination-NAT rule carries the forwarded port.
    pub rdr_present: bool,
    /// Alias port equals the live PIA port; `None` unless a live port was given
    /// (it comes from PIA's port-forward API, see `pia.port.acquire`).
    pub alias_matches_live: Option<bool>,
    /// `/var/log` headroom (a full RAM disk breaks logging and the scripts).
    pub varlog: Check<crate::host::VarLogCheck>,
    /// The plugin keeps no state between calls, so there is no record of the
    /// last remediation; this field says so instead of guessing.
    pub last_remediation: String,
}

/// Fixed text for [`PiaStatus::last_remediation`].
pub const LAST_REMEDIATION_UNTRACKED: &str =
    "not tracked: the plugin is stateless; see the orca job/audit log of the verb that ran";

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
            monitor_disable: r.get("monitor_disable").is_some_and(truthy),
            monitor: field_str(r, "monitor"),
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
    status_live(client, cfg, sel, None).await
}

/// [`status`], also comparing the alias with `live_port` when given.
pub async fn status_live(
    client: &reqwest::Client,
    cfg: &Config,
    sel: &PiaSelectors,
    live_port: Option<u16>,
) -> PiaStatus {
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
    let monitor_antipatterns = gateways_res
        .as_ref()
        .map(|gws| monitor_antipatterns_of(gws))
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
    let server_ip = tunnel.ok().and_then(|t| {
        let mut peers: Vec<&crate::wireguard::PeerHealth> =
            t.peers.iter().filter(|p| p.endpoint.is_some()).collect();
        peers.sort_by_key(|p| p.handshake_age_secs.unwrap_or(u64::MAX));
        peers.first().and_then(|p| {
            let ep = p.endpoint.as_deref()?;
            Some(
                ep.rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(['[', ']']))
                    .unwrap_or(ep)
                    .to_string(),
            )
        })
    });
    let rdr_present = inbound_forwards
        .ok()
        .is_some_and(|f| f.iter().any(|r| r.matches_forwarded_port));
    let alias_matches_live = live_port.map(|lp| forwarded_port.ok().is_some_and(|p| p.port == lp));
    let varlog = crate::host::varlog(
        client,
        cfg,
        crate::host::DEFAULT_WARN_PCT,
        crate::host::DEFAULT_CRIT_PCT,
    )
    .await
    .into();
    PiaStatus {
        server_ip,
        rdr_present,
        alias_matches_live,
        varlog,
        last_remediation: LAST_REMEDIATION_UNTRACKED.to_string(),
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
        monitor_antipatterns,
        stale_gateways,
        skip_rules_when_gateway_down: SKIP_RULES_UNSUPPORTED.to_string(),
        healthy,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MonitorIssue {
    pub gateway: String,
    /// The address dpinger pings.
    pub target: String,
    pub problem: String,
}

/// Public addresses route out the WAN, not through the tunnel.
fn is_public(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        std::net::IpAddr::V6(v6) => {
            let seg = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (seg & 0xfe00) == 0xfc00
                || (seg & 0xffc0) == 0xfe80)
        }
    }
}

/// `vpn.monitor.antipattern`: enabled PIA gateways with dpinger on, pinging
/// either the PIA VIP (ICMP-blocked, so falsely down) or a public address
/// (exits the WAN, so falsely healthy). Handshake age is the tunnel signal.
pub(crate) fn monitor_antipatterns_of(gws: &[GatewayInfo]) -> Vec<MonitorIssue> {
    gws.iter()
        .filter(|g| !g.disabled && !g.monitor_disable)
        .filter_map(|g| {
            let target = if g.monitor.is_empty() { g.address.clone() } else { g.monitor.clone() };
            let problem = if g.monitor.is_empty() || g.monitor == g.address {
                "monitors the PIA VIP, which drops ICMP: the gateway reads down while the tunnel works"
            } else if target.parse().is_ok_and(is_public) {
                "monitors a public address, which routes out the WAN: the gateway reads up while the tunnel is dead"
            } else {
                return None;
            };
            Some(MonitorIssue {
                gateway: g.name.clone(),
                target,
                problem: format!("{problem}; disable monitoring and rely on handshake age"),
            })
        })
        .collect()
}

/// Enabled PIA gateways other than `checked` whose monitor status reads down.
/// Enabled PIA gateways, other than `live`, whose name lacks the live
/// gateway's region word (VANCOUVER in GW_PIA_VANCOUVER).
pub(crate) fn naming_mismatches(gws: &[GatewayInfo], live: &GatewayInfo) -> Vec<String> {
    let word = live
        .name
        .rsplit('_')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    gws.iter()
        .filter(|g| !g.disabled && g.name != live.name)
        .filter(|g| !g.name.to_ascii_lowercase().contains(&word))
        .map(|g| g.name.clone())
        .collect()
}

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

/// Plan (and, with `execute`, result) of writing the forwarded port to its alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PortSync {
    pub alias: String,
    pub uuid: String,
    /// Entries the alias holds now (may be empty or several).
    pub current: Vec<String>,
    pub desired: u16,
    pub in_sync: bool,
    pub dry_run: bool,
    pub executed: bool,
    /// The API calls that apply the change, in order.
    pub steps: Vec<String>,
    /// Set when the alias was saved but applying it failed.
    pub error: Option<String>,
}

/// Point the PIA port alias at `port`. Dry run unless `execute`: reports the
/// current entries and the writes it would make. Writing sets the alias content
/// and runs `alias/reconfigure`, which also reloads the filter so port-alias
/// macros in NAT rules pick up the new value.
pub async fn sync_port(
    client: &reqwest::Client,
    cfg: &Config,
    alias: Option<&str>,
    port: u16,
    execute: bool,
) -> Result<PortSync, OpnsenseError> {
    if port == 0 {
        return Err(OpnsenseError::InvalidArgument(
            "port must be in 1-65535".to_string(),
        ));
    }
    let (alias, uuid) = crate::resolve_pia_alias(client, cfg, alias).await?;
    let item: Value = get_json(
        client,
        &cfg.api_url(&format!("firewall/alias/getItem/{uuid}")),
    )
    .await?;
    let body = item
        .get("alias")
        .ok_or_else(|| OpnsenseError::Malformed(format!("alias {alias}: no alias object")))?;
    let kind = body.get("type").and_then(crate::selected_option);
    if kind.as_deref() != Some("port") {
        return Err(OpnsenseError::AliasContent {
            alias,
            reason: format!(
                "is of type {}, expected port; refusing to overwrite",
                kind.as_deref().unwrap_or("<missing>")
            ),
        });
    }
    let current = body
        .get("content")
        .map(crate::alias_content_entries)
        .unwrap_or_default();
    let in_sync = current == [port.to_string()];
    let steps = if in_sync {
        Vec::new()
    } else {
        vec![
            format!("POST firewall/alias/setItem/{uuid} content={port}"),
            "POST firewall/alias/reconfigure".to_string(),
        ]
    };
    let mut plan = PortSync {
        alias,
        uuid,
        current,
        desired: port,
        in_sync,
        dry_run: !execute,
        executed: false,
        steps,
        error: None,
    };
    if execute && !in_sync {
        crate::post_write(
            client,
            &cfg.api_url(&format!("firewall/alias/setItem/{}", plan.uuid)),
            &plugin_toolkit::serde_json::json!({"alias": {"content": port.to_string()}}),
        )
        .await?;
        // The alias is saved; a failed apply is reported on the executed plan.
        plan.executed = true;
        if let Err(e) = reconfigure_aliases(client, cfg).await {
            plan.error = Some(format!("alias saved but not applied: {e}"));
        }
    }
    Ok(plan)
}

/// `POST /api/firewall/alias/reconfigure`, requiring `status: ok`.
pub(crate) async fn reconfigure_aliases(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<(), OpnsenseError> {
    let v = crate::post_json(
        client,
        &cfg.api_url("firewall/alias/reconfigure"),
        &plugin_toolkit::serde_json::json!({}),
    )
    .await?;
    if field_str(&v, "status") != "ok" {
        return Err(OpnsenseError::Rejected {
            result: field_str(&v, "status"),
            body: v.to_string(),
        });
    }
    Ok(())
}

/// Plan (and result) of re-pointing the PIA gateway at the live `server_vip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GatewaySync {
    pub gateway: String,
    pub uuid: String,
    pub current: String,
    pub desired: String,
    pub in_sync: bool,
    /// Why the tunnel or gateway was already unhealthy before the change, if
    /// it was. An unhealthy baseline disables the health-gate rollback.
    pub baseline_problem: Option<String>,
    pub dry_run: bool,
    pub executed: bool,
    pub steps: Vec<String>,
    /// pf states killed for `--flush-host` after the change.
    #[serde(default)]
    pub states_flushed: Vec<crate::states::FlushResult>,
}

pub(crate) fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn status_is_down(status: &str) -> bool {
    let st = status.to_ascii_lowercase();
    st.contains("down") || st.contains("offline")
}

async fn save_gateway_address(
    client: &reqwest::Client,
    cfg: &Config,
    uuid: &str,
    address: &str,
) -> Result<(), OpnsenseError> {
    crate::post_write(
        client,
        &cfg.api_url(&format!("routing/settings/setGateway/{uuid}")),
        &plugin_toolkit::serde_json::json!({"gateway_item": {"gateway": address}}),
    )
    .await
    .map(|_| ())
}

pub(crate) async fn reconfigure_routes(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<(), OpnsenseError> {
    let v = crate::post_json(
        client,
        &cfg.api_url("routing/settings/reconfigure"),
        &plugin_toolkit::serde_json::json!({}),
    )
    .await?;
    if field_str(&v, "status") != "ok" {
        return Err(OpnsenseError::Rejected {
            result: field_str(&v, "status"),
            body: v.to_string(),
        });
    }
    Ok(())
}

/// Tunnel and gateway health, judged separately: `Err(reason)` for each part
/// that is unhealthy or unreadable.
#[derive(Debug, Clone)]
pub(crate) struct GateReading {
    tunnel: Result<(), String>,
    gateway: Result<(), String>,
}

impl GateReading {
    pub(crate) fn problem(&self) -> Option<String> {
        let parts: Vec<&String> = [&self.tunnel, &self.gateway]
            .into_iter()
            .filter_map(|r| r.as_ref().err())
            .collect();
        (!parts.is_empty()).then(|| {
            parts
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        })
    }

    /// Parts that were healthy in `before` and are not now.
    pub(crate) fn regressions_from(&self, before: &GateReading) -> Option<String> {
        let mut out = Vec::new();
        if let (Ok(()), Err(e)) = (&before.tunnel, &self.tunnel) {
            out.push(e.clone());
        }
        if let (Ok(()), Err(e)) = (&before.gateway, &self.gateway) {
            out.push(e.clone());
        }
        (!out.is_empty()).then(|| out.join("; "))
    }
}

pub(crate) async fn gateway_gate(
    client: &reqwest::Client,
    cfg: &Config,
    sel: &PiaSelectors,
    uuid: &str,
) -> GateReading {
    let tunnel =
        match tunnel_health(client, cfg, sel.instance.as_deref(), sel.stale_after_secs).await {
            Ok(t) if t.healthy => Ok(()),
            Ok(t) => Err(format!(
                "no handshake within {}s on {}",
                t.stale_after_secs, t.interface
            )),
            Err(e) => Err(format!("tunnel unreadable: {e}")),
        };
    let gateway = match pia_gateways(client, cfg).await {
        Err(e) => Err(format!("gateways unreadable: {e}")),
        Ok(gws) => match gws.iter().find(|g| g.uuid == uuid) {
            None => Err(format!("gateway {uuid} no longer listed")),
            Some(gw) if status_is_down(&gw.status) => {
                Err(format!("gateway {} status {}", gw.name, gw.status))
            }
            Some(_) => Ok(()),
        },
    };
    GateReading { tunnel, gateway }
}

/// Re-point the PIA gateway's far-gateway address at `address`. Dry run unless
/// `execute`.
///
/// Applying runs `interface routes configure`, which churns routing. Tunnel
/// handshake and gateway status are read before the change and again after
/// `settle`; if either was healthy before and is not now, the old address is
/// restored. A failed `reconfigure` after the save also restores it. A
/// restored run returns [`OpnsenseError::RolledBack`]; a failed restore returns
/// [`OpnsenseError::RollbackFailed`] with both addresses.
///
/// Cancelling the call (client timeout, daemon shutdown) during `settle`
/// leaves the new address applied with no health gate; re-run
/// `opnsense.pia.status` to check it.
pub async fn sync_gateway(
    client: &reqwest::Client,
    cfg: &Config,
    sel: &PiaSelectors,
    address: &str,
    settle: std::time::Duration,
    execute: bool,
) -> Result<GatewaySync, OpnsenseError> {
    address
        .parse::<std::net::IpAddr>()
        .map_err(|_| OpnsenseError::InvalidArgument(format!("{address:?} is not an IP address")))?;
    let gw = choose_gateway(&pia_gateways(client, cfg).await?, sel.gateway.as_deref())?;
    // searchGateway reports a legacy gateway's name as its uuid; setGateway on a
    // non-UUID would create a new, incomplete gateway instead of editing it.
    if !is_uuid(&gw.uuid) {
        return Err(OpnsenseError::InvalidArgument(format!(
            "gateway {} has no MVC uuid ({}); save it once in System > Gateways first",
            gw.name, gw.uuid
        )));
    }
    let in_sync = gw.address == address;
    let baseline = gateway_gate(client, cfg, sel, &gw.uuid).await;
    let mut plan = GatewaySync {
        gateway: gw.name.clone(),
        uuid: gw.uuid.clone(),
        current: gw.address.clone(),
        desired: address.to_string(),
        in_sync,
        baseline_problem: baseline.problem(),
        dry_run: !execute,
        executed: false,
        steps: if in_sync {
            Vec::new()
        } else {
            vec![
                format!(
                    "POST routing/settings/setGateway/{} gateway={address}",
                    gw.uuid
                ),
                "POST routing/settings/reconfigure".to_string(),
                format!(
                    "wait {}s, then check handshake + gateway status; restore {} on failure",
                    settle.as_secs(),
                    gw.address
                ),
            ]
        },
        states_flushed: Vec::new(),
    };
    if !execute || in_sync {
        return Ok(plan);
    }
    save_gateway_address(client, cfg, &gw.uuid, address).await?;
    plan.executed = true;
    let failure = match reconfigure_routes(client, cfg).await {
        Err(e) => Some(format!("reconfigure: {e}")),
        Ok(()) => {
            tokio::time::sleep(settle).await;
            gateway_gate(client, cfg, sel, &gw.uuid)
                .await
                .regressions_from(&baseline)
                .map(|r| format!("health gate: {r}"))
        }
    };
    if let Some(cause) = failure {
        let restored = match save_gateway_address(client, cfg, &gw.uuid, &gw.address).await {
            Ok(()) => reconfigure_routes(client, cfg).await,
            Err(e) => Err(e),
        };
        if let Err(e) = restored {
            return Err(OpnsenseError::RollbackFailed {
                what: format!("gateway {}", gw.name),
                old: gw.address.clone(),
                new: address.to_string(),
                cause: format!("{cause}; restore failed: {e}"),
            });
        }
        return Err(OpnsenseError::RolledBack {
            what: format!("gateway {}", gw.name),
            restored: gw.address.clone(),
            attempted: address.to_string(),
            cause,
        });
    }
    Ok(plan)
}

/// Region checks for every enabled peer on the PIA instance.
pub async fn region_checks(
    client: &reqwest::Client,
    cfg: &Config,
    regions: &[crate::pia_servers::PiaRegion],
    instance: Option<&str>,
    expected: Option<&str>,
) -> Result<Vec<crate::pia_servers::RegionCheck>, OpnsenseError> {
    let inst =
        crate::wireguard::health_of(&crate::wireguard::show(client, cfg).await?, instance, 0)?
            .instance;
    let active =
        crate::failover::active_on(&crate::failover::list_peers(client, cfg).await?, &inst);
    if active.is_empty() {
        return Err(OpnsenseError::NotFound {
            kind: "enabled PIA peer",
            selector: inst,
        });
    }
    Ok(active
        .iter()
        .map(|p| crate::pia_servers::region_check(regions, &p.name, &p.serveraddress, expected))
        .collect())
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

    const OK_DISK: &str =
        r#"{"devices":[{"device":"tmpfs","type":"tmpfs","mountpoint":"/var/log","used_pct":20}]}"#;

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
            ("GET", "/api/diagnostics/system/systemDisk", 200, OK_DISK),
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
    fn status_reports_server_rdr_live_port_and_varlog() {
        let (s, _) = run_status(&status_routes(RULES));
        assert_eq!(s.server_ip.as_deref(), Some("203.0.113.10"));
        assert!(s.rdr_present);
        assert_eq!(s.alias_matches_live, None, "no live port given");
        assert_eq!(s.varlog.ok().unwrap().level, crate::host::Level::Ok);
        assert!(s.last_remediation.starts_with("not tracked"));
        let routes = status_routes(RULES);
        let (s, _) = run(&routes, |c, cfg| async move {
            status_live(&c, &cfg, &sel(), Some(40000)).await
        });
        assert_eq!(s.alias_matches_live, Some(false), "alias holds 51234");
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
            ..Default::default()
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
    fn monitor_antipatterns_flag_vip_and_public_targets() {
        let g = |name: &str, monitor: &str, monitor_disable: bool| GatewayInfo {
            name: name.into(),
            address: "10.20.128.1".into(),
            monitor: monitor.into(),
            monitor_disable,
            ..Default::default()
        };
        let gws = [
            g("GW_PIA_VIP", "", false),
            g("GW_PIA_SAME", "10.20.128.1", false),
            g("GW_PIA_PUBLIC", "9.9.9.9", false),
            g("GW_PIA_CGNAT", "100.64.0.1", false),
            g("GW_PIA_OFF", "9.9.9.9", true),
        ];
        let issues = monitor_antipatterns_of(&gws);
        let names: Vec<&str> = issues.iter().map(|i| i.gateway.as_str()).collect();
        assert_eq!(names, ["GW_PIA_VIP", "GW_PIA_SAME", "GW_PIA_PUBLIC"]);
        assert_eq!(issues[0].target, "10.20.128.1");
        assert!(issues[2].problem.contains("routes out the WAN"));
    }

    #[test]
    fn status_reports_monitor_antipatterns_without_failing_health() {
        let (s, _) = run_status(&status_routes(RULES));
        assert!(s.healthy);
        assert_eq!(
            s.monitor_antipatterns.len(),
            1,
            "fixture gateway monitors its VIP"
        );
    }

    #[test]
    fn region_checks_cover_enabled_peers_on_the_instance() {
        let clients = r#"{"rows":[
            {"uuid":"a","name":"pia-ca","enabled":"1","serveraddress":"198.51.100.1","servers":"PIA"},
            {"uuid":"b","name":"pia-nl","enabled":"0","serveraddress":"198.51.100.2","servers":"PIA"},
            {"uuid":"c","name":"laptop","enabled":"1","serveraddress":"203.0.113.5","servers":"office"}]}"#;
        let routes: Vec<Route> = vec![
            ("GET", "/api/wireguard/service/show", 200, SHOW),
            ("GET", "/api/wireguard/client/searchClient", 200, clients),
        ];
        let regions = crate::pia_servers::parse(crate::pia_servers::tests::LIST, false).unwrap();
        let (out, _) = run(&routes, |c, cfg| async move {
            region_checks(&c, &cfg, &regions, None, Some("ca")).await
        });
        let checks = out.unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].peer, "pia-ca");
        assert!(checks[0].problems.is_empty());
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
                ..Default::default()
            },
            GatewayInfo {
                uuid: "b".into(),
                name: "GW_PIA_B".into(),
                interface: "opt2".into(),
                address: String::new(),
                disabled: false,
                status: String::new(),
                ..Default::default()
            },
        ];
        let err = choose_gateway(&gws, None).unwrap_err();
        assert!(err.to_string().contains("GW_PIA_A, GW_PIA_B"), "{err}");
        assert_eq!(choose_gateway(&gws, Some("GW_PIA_B")).unwrap().uuid, "b");
    }

    fn sync(
        item: &str,
        port: u16,
        execute: bool,
        reconf: &str,
    ) -> (Result<PortSync, OpnsenseError>, Vec<Seen>) {
        let routes: Vec<Route> = vec![
            ("GET", "/getAliasUUID/pia_vancouver_port", 200, UUID),
            ("GET", "/api/firewall/alias/getItem/1111-2222", 200, item),
            (
                "POST",
                "/api/firewall/alias/setItem/1111-2222",
                200,
                r#"{"result":"saved"}"#,
            ),
            ("POST", "/api/firewall/alias/reconfigure", 200, reconf),
        ];
        run(&routes, |c, cfg| async move {
            sync_port(&c, &cfg, Some("pia_vancouver_port"), port, execute).await
        })
    }

    const OK: &str = r#"{"status":"ok"}"#;
    const EMPTY_ITEM: &str =
        r#"{"alias":{"name":"pia_vancouver_port","enabled":"1","type":"port","content":""}}"#;

    #[test]
    fn port_sync_is_dry_run_by_default() {
        let (plan, seen) = sync(EMPTY_ITEM, 40000, false, OK);
        let plan = plan.unwrap();
        assert!(plan.dry_run && !plan.executed && !plan.in_sync);
        assert!(
            plan.current.is_empty(),
            "an empty alias is syncable, not an error"
        );
        assert_eq!(plan.steps.len(), 2);
        assert!(
            seen.iter().all(|r| r.method == "GET"),
            "dry run never writes"
        );
    }

    #[test]
    fn port_sync_execute_writes_then_reconfigures() {
        let (plan, seen) = sync(PORT_ITEM, 40000, true, OK);
        let plan = plan.unwrap();
        assert!(plan.executed && !plan.dry_run);
        assert_eq!(plan.current, vec!["51234".to_string()]);
        let writes: Vec<&Seen> = seen.iter().filter(|r| r.method == "POST").collect();
        assert_eq!(writes.len(), 2);
        assert!(writes[0].url.ends_with("/setItem/1111-2222"));
        assert_eq!(writes[0].body, r#"{"alias":{"content":"40000"}}"#);
        assert!(writes[1].url.ends_with("/alias/reconfigure"));
    }

    #[test]
    fn port_sync_in_sync_is_a_no_op_even_with_execute() {
        let (plan, seen) = sync(PORT_ITEM, 51234, true, OK);
        let plan = plan.unwrap();
        assert!(plan.in_sync && !plan.executed && plan.steps.is_empty());
        assert!(seen.iter().all(|r| r.method == "GET"));
    }

    #[test]
    fn port_sync_refuses_non_port_alias_and_zero() {
        let host = r#"{"alias":{"type":"host","content":"10.0.0.1"}}"#;
        let err = sync(host, 40000, true, OK).0.unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"), "{err}");
        let err = sync(PORT_ITEM, 0, true, OK).0.unwrap_err();
        assert!(matches!(err, OpnsenseError::InvalidArgument(_)));
    }

    #[test]
    fn port_sync_reports_executed_when_apply_fails_after_save() {
        let plan = sync(PORT_ITEM, 40000, true, r#"{"status":"failed"}"#)
            .0
            .unwrap();
        assert!(plan.executed);
        assert!(plan.error.unwrap().contains("not applied"));
    }

    const GW_UUID: &str = "0b3c6a1e-1111-4a2b-9c3d-123456789abc";
    const STALE_SHOW: &str = r#"{"rows":[
        {"if":"wg4","type":"interface","ifname":"PIA"},
        {"if":"wg4","type":"peer","ifname":"PIA","name":"p","latest-handshake-age":999}]}"#;

    fn gw_rows(uuid: &str, status: &str) -> String {
        json!({"rows":[{"uuid": uuid, "name":"GW_PIA_VANCOUVER","interface":"opt4",
            "gateway":"10.21.128.1","disabled":false,"status": status}]})
        .to_string()
    }

    /// Per-call bodies: `rows`/`shows` are answered in order (last repeats);
    /// `sets`/`reconfs` likewise for writes.
    struct GwMock<'a> {
        rows: Vec<String>,
        shows: Vec<&'a str>,
        sets: Vec<(u16, &'a str)>,
        reconfs: Vec<(u16, &'a str)>,
    }

    impl<'a> GwMock<'a> {
        fn healthy() -> Self {
            Self {
                rows: vec![gw_rows(GW_UUID, "Online")],
                shows: vec![SHOW],
                sets: vec![(200, r#"{"result":"saved"}"#)],
                reconfs: vec![(200, r#"{"status":"ok"}"#)],
            }
        }

        fn go(
            &self,
            address: &str,
            execute: bool,
        ) -> (Result<GatewaySync, OpnsenseError>, Vec<Seen>) {
            let set = format!("/api/routing/settings/setGateway/{GW_UUID}");
            let mut routes: Vec<Route> = Vec::new();
            for r in &self.rows {
                routes.push(("GET", "/api/routing/settings/searchGateway", 200, r));
            }
            for sh in &self.shows {
                routes.push(("GET", "/api/wireguard/service/show", 200, sh));
            }
            for (st, b) in &self.sets {
                routes.push(("POST", &set, *st, b));
            }
            for (st, b) in &self.reconfs {
                routes.push(("POST", "/api/routing/settings/reconfigure", *st, b));
            }
            let sel = PiaSelectors {
                stale_after_secs: 180,
                ..Default::default()
            };
            run(&routes, |c, cfg| async move {
                sync_gateway(&c, &cfg, &sel, address, std::time::Duration::ZERO, execute).await
            })
        }
    }

    /// Assert a `RolledBack` error naming the old/new addresses; returns the cause.
    fn assert_rolled_back(out: Result<GatewaySync, OpnsenseError>, cause_has: &str) -> String {
        match out {
            Err(OpnsenseError::RolledBack {
                restored,
                attempted,
                cause,
                ..
            }) => {
                assert_eq!(
                    (restored.as_str(), attempted.as_str()),
                    ("10.21.128.1", "10.20.128.1")
                );
                assert!(cause.contains(cause_has), "{cause}");
                cause
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
    }

    fn sets(seen: &[Seen]) -> Vec<&Seen> {
        seen.iter()
            .filter(|r| r.path().contains("setGateway"))
            .collect()
    }

    #[test]
    fn gateway_sync_dry_run_plans_without_writing() {
        let (plan, seen) = GwMock::healthy().go("10.20.128.1", false);
        let plan = plan.unwrap();
        assert_eq!(
            (plan.current.as_str(), plan.desired.as_str()),
            ("10.21.128.1", "10.20.128.1")
        );
        assert!(plan.dry_run && !plan.executed && plan.steps.len() == 3);
        assert!(plan.baseline_problem.is_none());
        assert!(seen.iter().all(|r| r.method == "GET"));
    }

    #[test]
    fn gateway_sync_execute_applies_and_keeps_a_healthy_tunnel() {
        let (plan, seen) = GwMock::healthy().go("10.20.128.1", true);
        let plan = plan.unwrap();
        assert!(plan.executed);
        let s = sets(&seen);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].body, r#"{"gateway_item":{"gateway":"10.20.128.1"}}"#);
    }

    #[test]
    fn gateway_sync_rolls_back_when_the_tunnel_goes_stale() {
        let mut m = GwMock::healthy();
        m.shows = vec![SHOW, STALE_SHOW];
        let (out, seen) = m.go("10.20.128.1", true);
        assert_rolled_back(out, "no handshake");
        let s = sets(&seen);
        assert_eq!(s.len(), 2);
        assert!(
            s[1].body.contains("10.21.128.1"),
            "restores the old address"
        );
        let reconfs = seen
            .iter()
            .filter(|r| r.path().ends_with("/reconfigure"))
            .count();
        assert_eq!(reconfs, 2, "the restore is applied too");
    }

    #[test]
    fn gateway_sync_does_not_roll_back_an_already_stale_tunnel() {
        let mut m = GwMock::healthy();
        m.shows = vec![STALE_SHOW];
        let (plan, seen) = m.go("10.20.128.1", true);
        let plan = plan.unwrap();
        assert!(plan.baseline_problem.unwrap().contains("no handshake"));
        assert!(plan.executed);
        assert_eq!(sets(&seen).len(), 1);
    }

    #[test]
    fn gateway_sync_rolls_back_a_gateway_regression_even_with_a_stale_baseline_handshake() {
        let mut m = GwMock::healthy();
        m.shows = vec![STALE_SHOW];
        m.rows = vec![
            gw_rows(GW_UUID, "Online"),
            gw_rows(GW_UUID, "Online"),
            gw_rows(GW_UUID, "Offline"),
        ];
        let (out, seen) = m.go("10.20.128.1", true);
        let cause = assert_rolled_back(out, "status Offline");
        assert!(
            !cause.contains("no handshake"),
            "the stale tunnel is not a regression: {cause}"
        );
        assert_eq!(sets(&seen).len(), 2);
    }

    #[test]
    fn gateway_sync_rolls_back_when_the_gateway_goes_down_despite_a_fresh_handshake() {
        let mut m = GwMock::healthy();
        m.rows = vec![
            gw_rows(GW_UUID, "Online"),
            gw_rows(GW_UUID, "Online"),
            gw_rows(GW_UUID, "Offline"),
        ];
        let (out, seen) = m.go("10.20.128.1", true);
        assert_rolled_back(out, "status Offline");
        assert_eq!(sets(&seen).len(), 2);
    }

    #[test]
    fn gateway_sync_restores_when_reconfigure_fails_after_the_save() {
        let mut m = GwMock::healthy();
        m.reconfs = vec![(500, "boom"), (200, r#"{"status":"ok"}"#)];
        let (out, seen) = m.go("10.20.128.1", true);
        assert_rolled_back(out, "reconfigure");
        let s = sets(&seen);
        assert_eq!(s.len(), 2);
        assert!(s[1].body.contains("10.21.128.1"));
    }

    #[test]
    fn gateway_sync_failed_restore_is_a_distinct_error_with_both_addresses() {
        let mut m = GwMock::healthy();
        m.reconfs = vec![(500, "boom")];
        m.sets = vec![(200, r#"{"result":"saved"}"#), (500, "restore refused")];
        let err = m.go("10.20.128.1", true).0.unwrap_err();
        match err {
            OpnsenseError::RollbackFailed {
                old, new, cause, ..
            } => {
                assert_eq!((old.as_str(), new.as_str()), ("10.21.128.1", "10.20.128.1"));
                assert!(cause.contains("restore failed"), "{cause}");
            }
            other => panic!("expected RollbackFailed, got {other}"),
        }
    }

    #[test]
    fn gateway_sync_refuses_legacy_gateways_and_bad_addresses() {
        let mut m = GwMock::healthy();
        m.rows = vec![gw_rows("GW_PIA_VANCOUVER", "Online")];
        let err = m.go("10.20.128.1", true).0.unwrap_err();
        assert!(err.to_string().contains("no MVC uuid"), "{err}");
        let err = GwMock::healthy().go("not-an-ip", true).0.unwrap_err();
        assert!(matches!(err, OpnsenseError::InvalidArgument(_)));
    }

    #[test]
    fn gateway_sync_in_sync_is_a_no_op() {
        let (plan, seen) = GwMock::healthy().go("10.21.128.1", true);
        assert!(plan.unwrap().in_sync);
        assert!(seen.iter().all(|r| r.method == "GET"));
    }

    #[test]
    fn field_reads_flat_and_nested() {
        let v = json!({"a.b": "flat", "c": {"d": 7}});
        assert_eq!(field_str(&v, "a.b"), "flat");
        assert_eq!(field_str(&v, "c.d"), "7");
        assert_eq!(field_str(&v, "x.y"), "");
    }
}
