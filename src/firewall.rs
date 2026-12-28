use plugin_toolkit::clap;
use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::plan::{Action, WritePlan};
use crate::staged::{ApplyResult, Staged, StagedWritePlan, Undo, post_ok, usable_uuid};
use crate::vpn::{RULES, VpnFinding, rows};
use crate::{
    Config, OpnsenseError, SearchResult, alias_content_entries, get_json, post_json, post_write,
    truthy, validate_alias_name, value_str, value_u64,
};

pub const OVERVIEW: &str = "interfaces/overview/interfacesInfo?current=1&rowCount=-1";
pub const VLANS: &str = "interfaces/vlan_settings/searchItem?current=1&rowCount=-1";
pub const ALIASES: &str = "firewall/alias/searchItem";

const ALIAS: Staged = Staged {
    key: "alias",
    add: "firewall/alias/addItem",
    set: "firewall/alias/setItem",
    del: "firewall/alias/delItem",
    get: "firewall/alias/getItem",
    apply: "firewall/alias/reconfigure",
    applied: "ok",
    health: ALIASES,
    newline_lists: &["content"],
};

const FILTER: Staged = Staged {
    key: "rule",
    add: "firewall/filter/add_rule",
    set: "firewall/filter/set_rule",
    del: "firewall/filter/del_rule",
    get: "firewall/filter/get_rule",
    apply: "firewall/filter/apply",
    applied: "OK",
    health: RULES,
    newline_lists: &[],
};

const SAVEPOINT: &str = "firewall/filter/savepoint";
const CANCEL_ROLLBACK: &str = "firewall/filter/cancelRollback";
const REVERT: &str = "firewall/filter/revert";

fn invalid(msg: String) -> OpnsenseError {
    OpnsenseError::InvalidArgument(msg)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetInterface {
    pub identifier: Option<String>,
    pub device: String,
    pub description: Option<String>,
    pub vlan_tag: Option<u16>,
    pub vlan_parent: Option<String>,
    pub ipv4: Vec<String>,
    pub up: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InterfaceReport {
    pub interfaces: Vec<NetInterface>,
    pub findings: Vec<VpnFinding>,
}

struct Vlan {
    device: String,
    tag: Option<u16>,
    parent: Option<String>,
    description: Option<String>,
}

impl Vlan {
    fn from_row(row: &Value) -> Option<Self> {
        Some(Vlan {
            device: value_str(row, "vlanif")?,
            tag: value_u64(row, "tag").and_then(|t| u16::try_from(t).ok()),
            parent: value_str(row, "if"),
            description: value_str(row, "descr"),
        })
    }
}

fn ipv4_addresses(row: &Value) -> Vec<String> {
    let listed: Vec<String> = row
        .get("ipv4")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|a| {
            let ip = value_str(a, "ipaddr")?;
            Some(match value_u64(a, "subnetbits") {
                Some(bits) => format!("{ip}/{bits}"),
                None => ip,
            })
        })
        .collect();
    if listed.is_empty() {
        value_str(row, "addr4").into_iter().collect()
    } else {
        listed
    }
}

pub fn interfaces(overview: &[Value], vlan_rows: &[Value]) -> Vec<NetInterface> {
    let vlans: Vec<Vlan> = vlan_rows.iter().filter_map(Vlan::from_row).collect();
    let mut out: Vec<NetInterface> = overview
        .iter()
        .filter_map(|row| {
            let device = value_str(row, "device")?;
            let vlan = vlans.iter().find(|v| v.device == device);
            Some(NetInterface {
                identifier: value_str(row, "identifier"),
                description: value_str(row, "description"),
                vlan_tag: vlan
                    .and_then(|v| v.tag)
                    .or_else(|| value_u64(row, "vlan_tag").and_then(|t| u16::try_from(t).ok())),
                vlan_parent: vlan.and_then(|v| v.parent.clone()),
                ipv4: ipv4_addresses(row),
                up: value_str(row, "status").map(|s| s.eq_ignore_ascii_case("up")),
                device,
            })
        })
        .collect();
    for vlan in vlans {
        if !out.iter().any(|i| i.device == vlan.device) {
            out.push(NetInterface {
                identifier: None,
                device: vlan.device,
                description: vlan.description,
                vlan_tag: vlan.tag,
                vlan_parent: vlan.parent,
                ipv4: Vec::new(),
                up: None,
            });
        }
    }
    out
}

pub async fn read_interfaces(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<InterfaceReport, OpnsenseError> {
    let mut findings = Vec::new();
    let overview = rows(client, cfg, OVERVIEW, &mut findings).await?;
    let vlans = rows(client, cfg, VLANS, &mut findings).await?;
    Ok(InterfaceReport {
        interfaces: interfaces(&overview.unwrap_or_default(), &vlans.unwrap_or_default()),
        findings,
    })
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum AliasType {
    Host,
    Network,
    Port,
    Url,
    Urltable,
    Geoip,
    Networkgroup,
    Mac,
    Asn,
    Dynipv6host,
    Authgroup,
    Internal,
    External,
    #[value(skip)]
    Unknown,
}

const ALIAS_TYPES: [(AliasType, &str, &str); 13] = [
    (AliasType::Host, "host", "host(s)"),
    (AliasType::Network, "network", "network(s)"),
    (AliasType::Port, "port", "port(s)"),
    (AliasType::Url, "url", "url (ips)"),
    (AliasType::Urltable, "urltable", "url table (ips)"),
    (AliasType::Geoip, "geoip", "geoip"),
    (AliasType::Networkgroup, "networkgroup", "network group"),
    (AliasType::Mac, "mac", "mac address"),
    (AliasType::Asn, "asn", "bgp asn"),
    (AliasType::Dynipv6host, "dynipv6host", "dynamic ipv6 host"),
    (AliasType::Authgroup, "authgroup", "openvpn group"),
    (AliasType::Internal, "internal", "internal (automatic)"),
    (AliasType::External, "external", "external (advanced)"),
];

impl AliasType {
    fn wire(self) -> &'static str {
        ALIAS_TYPES
            .iter()
            .find(|(t, _, _)| *t == self)
            .map_or("", |(_, wire, _)| *wire)
    }

    fn from_wire(s: &str) -> Self {
        let s = s.trim().to_ascii_lowercase();
        ALIAS_TYPES
            .iter()
            .find(|(_, wire, label)| *wire == s || *label == s)
            .map_or(AliasType::Unknown, |(t, _, _)| *t)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Alias {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub enabled: bool,
    pub name: String,
    pub kind: AliasType,
    pub content: Vec<String>,
    pub description: String,
}

impl Alias {
    fn from_row(row: &Value) -> Self {
        Alias {
            uuid: value_str(row, "uuid"),
            enabled: row.get("enabled").is_none_or(truthy),
            name: value_str(row, "name").unwrap_or_default(),
            kind: AliasType::from_wire(&value_str(row, "type").unwrap_or_default()),
            content: alias_content_entries(row.get("content").unwrap_or(&Value::Null)),
            description: value_str(row, "description").unwrap_or_default(),
        }
    }

    fn same_settings(&self, other: &Alias) -> bool {
        self.enabled == other.enabled
            && self.name == other.name
            && self.kind == other.kind
            && self.content == other.content
            && self.description == other.description
    }

    fn body(&self) -> Value {
        json!({
            "alias": {
                "enabled": if self.enabled { "1" } else { "0" },
                "name": self.name,
                "type": self.kind.wire(),
                "content": self.content.join("\n"),
                "description": self.description,
            }
        })
    }
}

pub struct AliasSpec {
    pub name: String,
    pub rename_to: Option<String>,
    pub kind: AliasType,
    pub content: Vec<String>,
    pub description: String,
    pub enabled: bool,
}

pub type AliasWritePlan = StagedWritePlan<Alias>;

fn validate_free_text(what: &str, text: &str) -> Result<(), OpnsenseError> {
    if text.len() <= 255 && !text.chars().any(|c| c.is_control() || c == '"') {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} {text:?} must be at most 255 chars with no control characters or double quotes"
        )))
    }
}

fn validate_alias_entry(entry: &str) -> Result<(), OpnsenseError> {
    let ok = !entry.is_empty()
        && entry.len() <= 255
        && entry
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:/-!".contains(c));
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "alias entry {entry:?} must be 1-255 chars of [A-Za-z0-9._:/-!]"
        )))
    }
}

pub fn validate_alias(spec: &AliasSpec) -> Result<(), OpnsenseError> {
    validate_alias_name(&spec.name)?;
    if let Some(to) = &spec.rename_to {
        validate_alias_name(to)?;
    }
    if matches!(
        spec.kind,
        AliasType::Internal | AliasType::External | AliasType::Unknown
    ) {
        return Err(invalid(format!(
            "alias type {:?} is managed by OPNsense and cannot be set",
            spec.kind
        )));
    }
    spec.content
        .iter()
        .map(String::as_str)
        .try_for_each(validate_alias_entry)?;
    validate_free_text("description", &spec.description)
}

pub async fn list_aliases(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<Alias>, OpnsenseError> {
    let result: SearchResult<Value> = get_json(client, &cfg.api_url(ALIASES)).await?;
    Ok(result.rows.iter().map(Alias::from_row).collect())
}

fn references(rule: &FirewallRule, alias: &str) -> bool {
    [
        &rule.source_net,
        &rule.source_port,
        &rule.destination_net,
        &rule.destination_port,
    ]
    .iter()
    .any(|field| field.split(',').any(|t| t.trim() == alias))
}

async fn refuse_referenced_rename(
    client: &reqwest::Client,
    cfg: &Config,
    from: &str,
    to: &str,
) -> Result<(), OpnsenseError> {
    let referencing: Vec<String> = list_filter_rules(client, cfg)
        .await?
        .into_iter()
        .filter(|r| references(r, from))
        .map(|r| format!("{} ({:?})", r.uuid, r.description))
        .collect();
    if referencing.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "refusing to rename alias {from:?} to {to:?}: filter rules reference it by name: {}; repoint them first",
            referencing.join(", ")
        )))
    }
}

const ALIAS_APPLY_STEPS: [&str; 2] = [
    "POST firewall/alias/reconfigure",
    "GET firewall/alias/searchItem (health: proves the OPNsense API still answers orca; on failure undo the write and reconfigure)",
];

fn staged_steps(pre: Option<String>, write: String, apply: &[&str]) -> Vec<String> {
    let mut s: Vec<String> = pre.into_iter().collect();
    s.push(write);
    s.extend(apply.iter().map(|x| x.to_string()));
    s
}

pub async fn plan_alias_set(
    client: &reqwest::Client,
    cfg: &Config,
    spec: AliasSpec,
) -> Result<AliasWritePlan, OpnsenseError> {
    validate_alias(&spec)?;
    let aliases = list_aliases(client, cfg).await?;
    let current = aliases.iter().find(|a| a.name == spec.name).cloned();
    let new_name = spec.rename_to.clone().unwrap_or_else(|| spec.name.clone());
    if current.is_none() && spec.rename_to.is_some() {
        return Err(OpnsenseError::NotFound {
            kind: "firewall alias",
            selector: spec.name,
        });
    }
    if let Some(c) = current
        .as_ref()
        .filter(|c| matches!(c.kind, AliasType::Internal | AliasType::External))
    {
        return Err(invalid(format!(
            "alias {:?} is managed by OPNsense and cannot be set",
            c.name
        )));
    }
    if new_name != spec.name {
        if aliases.iter().any(|a| a.name == new_name) {
            return Err(invalid(format!(
                "cannot rename alias {:?}: an alias named {new_name:?} already exists",
                spec.name
            )));
        }
        refuse_referenced_rename(client, cfg, &spec.name, &new_name).await?;
    }
    let desired = Alias {
        uuid: current.as_ref().and_then(|c| c.uuid.clone()),
        enabled: spec.enabled,
        name: new_name,
        kind: spec.kind,
        content: spec.content,
        description: spec.description,
    };
    let (action, steps) = match &current {
        Some(c) if c.same_settings(&desired) => (Action::Unchanged, Vec::new()),
        Some(c) => {
            let uuid = usable_uuid(c.uuid.as_deref(), "alias", &c.name)?;
            (
                Action::Update,
                staged_steps(
                    Some(format!("GET {} (snapshot)", ALIAS.at(ALIAS.get, uuid))),
                    format!("POST {}", ALIAS.at(ALIAS.set, uuid)),
                    &ALIAS_APPLY_STEPS,
                ),
            )
        }
        None => (
            Action::Create,
            staged_steps(None, format!("POST {}", ALIAS.add), &ALIAS_APPLY_STEPS),
        ),
    };
    Ok(AliasWritePlan {
        plan: WritePlan {
            action,
            current,
            desired: Some(desired),
            executed: false,
            steps,
        },
        apply: None,
    })
}

pub async fn set_alias(
    client: &reqwest::Client,
    cfg: &Config,
    spec: AliasSpec,
) -> Result<AliasWritePlan, OpnsenseError> {
    let mut out = plan_alias_set(client, cfg, spec).await?;
    if out.plan.action == Action::Unchanged {
        return Ok(out);
    }
    let Some(desired) = out.plan.desired.clone() else {
        return Ok(out);
    };
    let body = desired.body();
    let (uuid, undo) = match &out.plan.current {
        Some(c) => {
            let uuid = usable_uuid(c.uuid.as_deref(), "alias", &c.name)?.to_string();
            let before = ALIAS.snapshot(client, cfg, &uuid).await?;
            post_write(client, &cfg.api_url(&ALIAS.at(ALIAS.set, &uuid)), &body).await?;
            (uuid.clone(), Undo::Restore(uuid, before))
        }
        None => {
            let Some(uuid) = post_write(client, &cfg.api_url(ALIAS.add), &body).await? else {
                return Err(OpnsenseError::NotApplied {
                    uuid: String::new(),
                    compensated: false,
                    reason: format!(
                        "addItem saved alias {:?} without returning a uuid; it is staged but not reconfigured",
                        desired.name
                    ),
                });
            };
            (uuid.clone(), Undo::Delete(uuid))
        }
    };
    let applied = ALIAS.apply_and_verify(client, cfg, &uuid, undo).await?;
    out.plan.desired = Some(Alias {
        uuid: Some(uuid),
        ..desired
    });
    out.plan.executed = true;
    out.apply = Some(applied);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FirewallRule {
    pub uuid: String,
    pub enabled: bool,
    pub sequence: Option<u64>,
    pub action: Option<String>,
    pub interface: Option<String>,
    pub direction: Option<String>,
    pub protocol: Option<String>,
    pub source_net: String,
    pub source_port: String,
    pub destination_net: String,
    pub destination_port: String,
    pub gateway: String,
    pub description: String,
}

impl FirewallRule {
    fn from_row(row: &Value) -> Self {
        let s = |k: &str| value_str(row, k).unwrap_or_default();
        FirewallRule {
            uuid: s("uuid"),
            enabled: row.get("enabled").is_none_or(truthy),
            sequence: value_u64(row, "sequence"),
            action: value_str(row, "action"),
            interface: value_str(row, "interface"),
            direction: value_str(row, "direction"),
            protocol: value_str(row, "protocol"),
            source_net: s("source_net"),
            source_port: s("source_port"),
            destination_net: s("destination_net"),
            destination_port: s("destination_port"),
            gateway: s("gateway"),
            description: s("description"),
        }
    }

    fn same_settings(&self, other: &FirewallRule) -> bool {
        self.enabled == other.enabled
            && self.description == other.description
            && self.source_net == other.source_net
            && self.gateway == other.gateway
    }

    fn body(&self) -> Value {
        json!({
            "rule": {
                "enabled": if self.enabled { "1" } else { "0" },
                "description": self.description,
                "source_net": self.source_net,
                "gateway": self.gateway,
            }
        })
    }
}

pub struct FilterRuleChange {
    pub uuid: String,
    pub description: Option<String>,
    pub source_net: Option<String>,
    pub gateway: Option<String>,
    pub enabled: Option<bool>,
}

pub type FilterRuleWritePlan = StagedWritePlan<FirewallRule>;

fn validate_gateway(g: &str) -> Result<(), OpnsenseError> {
    let ok = g.len() <= 64
        && g.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "gateway {g:?} must be empty (default routing) or a gateway name of [A-Za-z0-9_.-]"
        )))
    }
}

pub fn validate_filter_change(change: &FilterRuleChange) -> Result<(), OpnsenseError> {
    if usable_uuid(Some(change.uuid.as_str()), "filter rule", &change.uuid).is_err() {
        return Err(invalid(format!(
            "filter rule uuid {:?} must be hex digits and dashes",
            change.uuid
        )));
    }
    if let Some(d) = &change.description {
        validate_free_text("description", d)?;
    }
    if let Some(net) = &change.source_net {
        net.split(',')
            .map(str::trim)
            .try_for_each(crate::nat::validate_destination)?;
    }
    if let Some(g) = &change.gateway {
        validate_gateway(g)?;
    }
    Ok(())
}

pub async fn list_filter_rules(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<FirewallRule>, OpnsenseError> {
    let result: SearchResult<Value> = get_json(client, &cfg.api_url(RULES)).await?;
    Ok(result.rows.iter().map(FirewallRule::from_row).collect())
}

fn filter_steps(uuid: &str) -> Vec<String> {
    vec![
        format!("GET {} (snapshot)", FILTER.at(FILTER.get, uuid)),
        format!("POST {SAVEPOINT}"),
        format!("POST {}", FILTER.at(FILTER.set, uuid)),
        format!(
            "POST {}/<revision> (OPNsense reverts to the savepoint after 60s unless confirmed)",
            FILTER.apply
        ),
        "GET firewall/filter/search_rule (health: proves the OPNsense API still answers orca)"
            .to_string(),
        format!(
            "POST {CANCEL_ROLLBACK}/<revision> when healthy, else POST {REVERT}/<revision> (falling back to restoring the snapshot)"
        ),
    ]
}

pub async fn plan_filter_rule_set(
    client: &reqwest::Client,
    cfg: &Config,
    change: FilterRuleChange,
) -> Result<FilterRuleWritePlan, OpnsenseError> {
    validate_filter_change(&change)?;
    let current = list_filter_rules(client, cfg)
        .await?
        .into_iter()
        .find(|r| r.uuid == change.uuid)
        .ok_or_else(|| OpnsenseError::NotFound {
            kind: "filter rule",
            selector: change.uuid.clone(),
        })?;
    let desired = FirewallRule {
        enabled: change.enabled.unwrap_or(current.enabled),
        description: change
            .description
            .unwrap_or_else(|| current.description.clone()),
        source_net: change
            .source_net
            .unwrap_or_else(|| current.source_net.clone()),
        gateway: change.gateway.unwrap_or_else(|| current.gateway.clone()),
        ..current.clone()
    };
    let (action, steps) = if current.same_settings(&desired) {
        (Action::Unchanged, Vec::new())
    } else {
        (Action::Update, filter_steps(&current.uuid))
    };
    Ok(FilterRuleWritePlan {
        plan: WritePlan {
            action,
            current: Some(current),
            desired: Some(desired),
            executed: false,
            steps,
        },
        apply: None,
    })
}

async fn savepoint(client: &reqwest::Client, cfg: &Config) -> Result<String, OpnsenseError> {
    let v = post_json(client, &cfg.api_url(SAVEPOINT), &json!({})).await?;
    v.get("revision")
        .and_then(Value::as_str)
        .filter(|r| !r.is_empty() && r.bytes().all(|c| c.is_ascii_digit() || c == b'.'))
        .map(str::to_string)
        .ok_or_else(|| OpnsenseError::Malformed(format!("savepoint returned no revision: {v}")))
}

async fn revert(
    client: &reqwest::Client,
    cfg: &Config,
    revision: &str,
    undo: Undo,
) -> (bool, String) {
    let path = FILTER.at(REVERT, revision);
    match post_json(client, &cfg.api_url(&path), &json!({})).await {
        Ok(_) => (
            true,
            format!("compensated: reverted the filter to savepoint {revision}"),
        ),
        Err(e) => {
            let (ok, note) = FILTER.compensate(client, cfg, undo).await;
            (
                ok,
                format!(
                    "revert to savepoint {revision} FAILED ({e}); {note}; OPNsense still reverts on its own once the 60s rollback timer expires"
                ),
            )
        }
    }
}

async fn apply_with_rollback(
    client: &reqwest::Client,
    cfg: &Config,
    uuid: &str,
    revision: &str,
    undo: Undo,
) -> Result<ApplyResult, OpnsenseError> {
    let apply = FILTER.at(FILTER.apply, revision);
    let status = match post_ok(client, cfg, &apply, FILTER.applied).await {
        Ok(s) => s,
        Err(e) => {
            let (compensated, note) = revert(client, cfg, revision, undo).await;
            return Err(OpnsenseError::NotApplied {
                uuid: uuid.to_string(),
                compensated,
                reason: format!("{e}; {note}"),
            });
        }
    };
    let healthy = match get_json::<Value>(client, &cfg.api_url(FILTER.health)).await {
        Ok(_) => post_json(
            client,
            &cfg.api_url(&FILTER.at(CANCEL_ROLLBACK, revision)),
            &json!({}),
        )
        .await
        .map(|_| ()),
        Err(e) => Err(e),
    };
    if let Err(e) = healthy {
        let (compensated, note) = revert(client, cfg, revision, undo).await;
        return Err(OpnsenseError::Unhealthy {
            uuid: uuid.to_string(),
            compensated,
            reason: format!("{e}; {note}"),
        });
    }
    Ok(ApplyResult {
        rollback_protected: true,
        status,
    })
}

pub async fn set_filter_rule(
    client: &reqwest::Client,
    cfg: &Config,
    change: FilterRuleChange,
) -> Result<FilterRuleWritePlan, OpnsenseError> {
    let mut out = plan_filter_rule_set(client, cfg, change).await?;
    if out.plan.action == Action::Unchanged {
        return Ok(out);
    }
    let Some(desired) = out.plan.desired.clone() else {
        return Ok(out);
    };
    let uuid = desired.uuid.clone();
    let before = FILTER.snapshot(client, cfg, &uuid).await?;
    let revision = savepoint(client, cfg).await?;
    post_write(
        client,
        &cfg.api_url(&FILTER.at(FILTER.set, &uuid)),
        &desired.body(),
    )
    .await?;
    let applied = apply_with_rollback(
        client,
        cfg,
        &uuid,
        &revision,
        Undo::Restore(uuid.clone(), before),
    )
    .await?;
    out.plan.executed = true;
    out.apply = Some(applied);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{Route, with_mock};

    fn ok(v: Value) -> Vec<(u16, String)> {
        vec![(200, v.to_string())]
    }

    fn posts(calls: &[(String, String)]) -> Vec<String> {
        calls
            .iter()
            .filter(|(m, _)| m == "POST")
            .map(|(_, u)| u.trim_start_matches("https://10.0.0.1/api/").to_string())
            .collect()
    }

    #[test]
    fn interfaces_join_vlans_and_keep_unassigned_ones() {
        let overview = vec![
            json!({"identifier": "lan", "device": "vtnet1", "description": "LAN", "status": "up",
                   "ipv4": [{"ipaddr": "10.0.0.1", "subnetbits": 24}]}),
            json!({"identifier": "opt1", "device": "vlan0.20", "description": "IOT", "status": "down",
                   "addr4": "10.0.20.1/24"}),
        ];
        let vlans = vec![
            json!({"vlanif": "vlan0.20", "tag": "20", "if": "vtnet1", "descr": "iot"}),
            json!({"vlanif": "vlan0.30", "tag": 30, "if": "vtnet1", "descr": "spare"}),
        ];
        let got = interfaces(&overview, &vlans);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].ipv4, vec!["10.0.0.1/24"]);
        assert_eq!(got[0].up, Some(true));
        assert_eq!(got[0].vlan_tag, None);
        assert_eq!(got[1].vlan_tag, Some(20));
        assert_eq!(got[1].vlan_parent.as_deref(), Some("vtnet1"));
        assert_eq!(got[1].ipv4, vec!["10.0.20.1/24"]);
        assert_eq!(got[1].up, Some(false));
        assert_eq!(got[2].identifier, None);
        assert_eq!(got[2].vlan_tag, Some(30));
    }

    #[test]
    fn denied_vlan_read_is_a_finding() {
        let routes: Vec<Route> = vec![
            (
                "GET",
                "/interfaces/overview/interfacesInfo?current=1&rowCount=-1",
                ok(json!({"rows": [{"identifier": "lan", "device": "vtnet1"}]})),
            ),
            (
                "GET",
                "/interfaces/vlan_settings/searchItem?current=1&rowCount=-1",
                vec![(403, String::new())],
            ),
        ];
        let (got, _) = with_mock(routes, async |c, cfg| read_interfaces(c, cfg).await);
        let got = got.unwrap();
        assert_eq!(got.interfaces.len(), 1);
        assert_eq!(got.findings.len(), 1);
        assert_eq!(
            got.findings[0].privilege.as_deref(),
            Some("Interfaces: VLAN")
        );
    }

    fn alias_rows() -> Value {
        json!({"rows": [{"uuid": "aaaa-1111", "enabled": "1", "name": "cams", "type": "host",
                         "content": "10.0.0.5\n10.0.0.6", "description": "cameras"}]})
    }

    fn spec(rename_to: Option<&str>) -> AliasSpec {
        AliasSpec {
            name: "cams".into(),
            rename_to: rename_to.map(str::to_string),
            kind: AliasType::Host,
            content: vec!["10.0.0.5".into(), "10.0.0.6".into()],
            description: "cameras".into(),
            enabled: true,
        }
    }

    #[test]
    fn alias_list_maps_rows_and_unchanged_set_writes_nothing() {
        let routes: Vec<Route> = vec![("GET", "/firewall/alias/searchItem", ok(alias_rows()))];
        let (got, calls) = with_mock(routes, async |c, cfg| set_alias(c, cfg, spec(None)).await);
        let got = got.unwrap();
        assert_eq!(got.plan.action, Action::Unchanged);
        assert!(posts(&calls).is_empty());
    }

    fn rules(source: &str) -> Value {
        json!({"rows": [{"uuid": "bbbb-2222", "enabled": "1", "source_net": source,
                         "gateway": "", "description": "cams out"}]})
    }

    #[test]
    fn rename_refuses_when_filter_rules_reference_the_alias() {
        let routes: Vec<Route> = vec![
            ("GET", "/firewall/alias/searchItem", ok(alias_rows())),
            (
                "GET",
                "/firewall/filter/search_rule?current=1&rowCount=-1",
                ok(rules("lan,cams")),
            ),
        ];
        let (got, calls) = with_mock(routes, async |c, cfg| {
            set_alias(c, cfg, spec(Some("cameras"))).await
        });
        assert!(
            matches!(got, Err(OpnsenseError::InvalidArgument(m)) if m.contains("bbbb-2222") && m.contains("cams out"))
        );
        assert!(posts(&calls).is_empty());
    }

    #[test]
    fn rename_snapshots_writes_and_reconfigures() {
        let routes: Vec<Route> = vec![
            ("GET", "/firewall/alias/searchItem", ok(alias_rows())),
            (
                "GET",
                "/firewall/filter/search_rule?current=1&rowCount=-1",
                ok(rules("lan")),
            ),
            (
                "GET",
                "/firewall/alias/getItem/aaaa-1111",
                ok(json!({"alias": {"name": "cams", "content": {
                    "10.0.0.5": {"value": "10.0.0.5", "selected": 1},
                    "10.0.0.6": {"value": "10.0.0.6", "selected": 1}}}})),
            ),
            (
                "POST",
                "/firewall/alias/setItem/aaaa-1111",
                ok(json!({"result": "saved"})),
            ),
            (
                "POST",
                "/firewall/alias/reconfigure",
                ok(json!({"status": "ok"})),
            ),
        ];
        let (got, calls) = with_mock(routes, async |c, cfg| {
            set_alias(c, cfg, spec(Some("cameras"))).await
        });
        let got = got.unwrap();
        assert_eq!(got.plan.action, Action::Update);
        assert!(got.plan.executed);
        assert!(!got.apply.unwrap().rollback_protected);
        assert_eq!(
            posts(&calls),
            vec![
                "firewall/alias/setItem/aaaa-1111",
                "firewall/alias/reconfigure"
            ]
        );
    }

    #[test]
    fn filter_rule_set_uses_a_savepoint_and_confirms_it() {
        let routes: Vec<Route> = vec![
            (
                "GET",
                "/firewall/filter/search_rule?current=1&rowCount=-1",
                ok(rules("lan")),
            ),
            (
                "GET",
                "/firewall/filter/get_rule/bbbb-2222",
                ok(json!({"rule": {"enabled": "1", "source_net": "lan", "gateway": ""}})),
            ),
            (
                "POST",
                "/firewall/filter/savepoint",
                ok(json!({"revision": "1700000000.25"})),
            ),
            (
                "POST",
                "/firewall/filter/set_rule/bbbb-2222",
                ok(json!({"result": "saved"})),
            ),
            (
                "POST",
                "/firewall/filter/apply/1700000000.25",
                ok(json!({"status": "OK\n\n"})),
            ),
            (
                "POST",
                "/firewall/filter/cancelRollback/1700000000.25",
                ok(json!({"status": "ok"})),
            ),
        ];
        let change = FilterRuleChange {
            uuid: "bbbb-2222".into(),
            description: None,
            source_net: Some("cams".into()),
            gateway: Some("PIA_WG".into()),
            enabled: None,
        };
        let (got, calls) = with_mock(routes, async |c, cfg| set_filter_rule(c, cfg, change).await);
        let got = got.unwrap();
        assert!(got.apply.unwrap().rollback_protected);
        assert_eq!(got.plan.desired.unwrap().gateway, "PIA_WG");
        assert_eq!(
            posts(&calls),
            vec![
                "firewall/filter/savepoint",
                "firewall/filter/set_rule/bbbb-2222",
                "firewall/filter/apply/1700000000.25",
                "firewall/filter/cancelRollback/1700000000.25",
            ]
        );
    }

    #[test]
    fn failed_filter_health_reverts_to_the_savepoint() {
        let routes: Vec<Route> = vec![
            (
                "GET",
                "/firewall/filter/search_rule?current=1&rowCount=-1",
                vec![(200, rules("lan").to_string()), (502, "bad".into())],
            ),
            (
                "GET",
                "/firewall/filter/get_rule/bbbb-2222",
                ok(json!({"rule": {"enabled": "1"}})),
            ),
            (
                "POST",
                "/firewall/filter/savepoint",
                ok(json!({"revision": "17.1"})),
            ),
            (
                "POST",
                "/firewall/filter/set_rule/bbbb-2222",
                ok(json!({"result": "saved"})),
            ),
            (
                "POST",
                "/firewall/filter/apply/17.1",
                ok(json!({"status": "OK"})),
            ),
            (
                "POST",
                "/firewall/filter/revert/17.1",
                ok(json!({"status": "ok"})),
            ),
        ];
        let change = FilterRuleChange {
            uuid: "bbbb-2222".into(),
            description: None,
            source_net: None,
            gateway: None,
            enabled: Some(false),
        };
        let (got, calls) = with_mock(routes, async |c, cfg| set_filter_rule(c, cfg, change).await);
        assert!(matches!(
            got,
            Err(OpnsenseError::Unhealthy {
                compensated: true,
                ..
            })
        ));
        assert!(posts(&calls).contains(&"firewall/filter/revert/17.1".to_string()));
    }

    #[test]
    fn filter_change_validation_rejects_bad_inputs() {
        let base = || FilterRuleChange {
            uuid: "bbbb-2222".into(),
            description: None,
            source_net: None,
            gateway: None,
            enabled: None,
        };
        let mut c = base();
        c.uuid = "../x".into();
        assert!(validate_filter_change(&c).is_err());
        let mut c = base();
        c.source_net = Some("10.0.0.0/33".into());
        assert!(validate_filter_change(&c).is_err());
        let mut c = base();
        c.gateway = Some("bad gw".into());
        assert!(validate_filter_change(&c).is_err());
        let mut c = base();
        c.source_net = Some("lan,cams,10.0.0.0/24".into());
        assert!(validate_filter_change(&c).is_ok());
    }
}
