//! OPNsense plugin — firewall/router appliance driven over its REST API.
//!
//! A DUAL-facet plugin: one `Plugin` builder chain registers BOTH the
//! [`OpnsenseBackend`] (generic `service.*` lifecycle) AND the `opnsense.`
//! `#[orca_tool]` surface. The tool surface covers endpoint registry CRUD,
//! Unbound host-override and DoT-upstream CRUD, Kea DHCP reservation CRUD, plus
//! reconfigure and status. The builder emits all the wire dispatch, so the
//! plugin hand-writes no op strings and owns no runtime; it reaches orca only
//! through the socket.
//!
//! The wire surface is the toolkit's cap-backed HTTP client (`delegated-http`),
//! so every request rides orca's `http.request` capability and this plugin links
//! no reqwest/rustls. OPNsense's MVC API is controller-based, shaped as
//! `/api/<module>/<controller>/<command>`, with HTTP Basic auth over the API
//! key/secret pair. Every settings write is staged and only takes effect after
//! the module's `service/reconfigure`.
#![allow(clippy::disallowed_types)]

pub mod authz;
pub mod firewall;
#[cfg(test)]
mod mock;
pub mod nat;
pub mod plan;
pub mod staged;
pub mod tools;
pub mod vpn;

use plugin_toolkit::clap;
use plugin_toolkit::reqwest;
use plugin_toolkit::secrets::Secret;
use plugin_toolkit::serde_json::{Value, json};
use plugin_toolkit::service::{
    BoxFuture, Routes, Runtime, ServiceBackend, ServiceError, ServiceStatus, WorkloadSpec,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// opnsense service backend — OPNsense firewall/router appliance.
///
/// Implements `ServiceBackend` so the generic `service.*` tools
/// (deploy/backup/restore/configure/status/connect/sync) drive opnsense. This
/// facet is registered ALONGSIDE the `#[orca_tool]` REST surface in [`tools`] —
/// one binary, both facets, via the `Plugin` builder. Modeled on the nfs
/// StorageBackend. See orca/docs/PLUGIN-PROGRAM.md.
///
/// Holds only the provider name; per-instance routes/creds come from the
/// `Routes` the generic `service.*` tools hand each op.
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

    /// Runtimes opnsense can be placed on. `service.deploy` hands the
    /// `workload_spec` below to a matching deploy target — this backend never
    /// drives pct/docker itself (that mechanic lives in the deploy-target domain).
    fn runtimes(&self) -> Vec<Runtime> {
        vec![Runtime::Vm]
    }

    fn default_port(&self) -> u16 {
        443
    }

    /// In-workload paths holding config/data. This is ALL opnsense declares for
    /// backup — the generic pluggable backup (tar for containers/LXC, PBS for
    /// Proxmox guests when available) snapshots these. No backup/restore code
    /// here; those are inherited from ServiceBackend's defaults.
    fn data_paths(&self) -> Vec<String> {
        vec!["/conf".to_string()]
    }

    fn workload_spec<'a>(
        &'a self,
        _runtime: Runtime,
        _instance: &'a str,
        _routes: &'a Routes,
    ) -> BoxFuture<'a, Result<WorkloadSpec, ServiceError>> {
        // TODO: describe the opnsense workload (image/template, ports, mounts,
        // env) for the chosen runtime. The deploy target turns this into a
        // compose service / LXC config / VM. See deploy-target::WorkloadSpec.
        Box::pin(async move { Err(ServiceError::unimplemented("opnsense.workload_spec")) })
    }

    fn configure<'a>(
        &'a self,
        _instance: &'a str,
        _routes: &'a Routes,
        _config: &'a str,
    ) -> BoxFuture<'a, Result<(), ServiceError>> {
        // TODO: apply opnsense-specific config idempotently.
        Box::pin(async move { Err(ServiceError::unimplemented("opnsense.configure")) })
    }

    fn status<'a>(
        &'a self,
        _instance: &'a str,
        _routes: &'a Routes,
    ) -> BoxFuture<'a, Result<ServiceStatus, ServiceError>> {
        // TODO: real health/diagnostics.
        Box::pin(async move { Err(ServiceError::unimplemented("opnsense.status")) })
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Wire types
// ═══════════════════════════════════════════════════════════════════════════

/// A single Unbound host override (split-horizon A/AAAA record):
/// `hostname.domain -> server`. Mirrors OPNsense's `unboundplus->hosts->host`
/// element. Boolean/enum fields come off the wire as strings (`"1"`, `"A"`),
/// so they are surfaced verbatim rather than lossily coerced.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HostOverride {
    /// OPNsense row UUID (present on reads; absent when authoring a new record).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default)]
    pub enabled: String,
    pub hostname: String,
    pub domain: String,
    /// Resource-record type — `A`, `AAAA`, etc.
    #[serde(default)]
    pub rr: String,
    /// The IP the name resolves to (for `A`/`AAAA`).
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub description: String,
}

/// A single Unbound DNS-over-TLS upstream forward target. Mirrors OPNsense's
/// `dot` item (the TLS variant of a forward).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DotUpstream {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default)]
    pub enabled: String,
    /// Zone to forward (empty = forward everything).
    #[serde(default)]
    pub domain: String,
    /// Upstream resolver IP.
    #[serde(default)]
    pub server: String,
    /// Upstream port (853 for DoT).
    #[serde(default)]
    pub port: String,
    /// TLS certificate name to validate (empty = opportunistic).
    #[serde(default)]
    pub verify: String,
    #[serde(default)]
    pub description: String,
}

/// A single Kea DHCPv4 reservation (MAC -> fixed IP static mapping).
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Reservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// UUID of the Kea subnet this reservation belongs to (from `search_subnet`).
    #[serde(default)]
    pub subnet: String,
    pub ip_address: String,
    /// The reserved MAC address.
    pub hw_address: String,
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub description: String,
}

/// The subset of a module's `service/status` this plugin surfaces.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Which OPNsense module to apply after a settings write.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Module {
    /// Unbound resolver (`/api/unbound/service/reconfigure`).
    Unbound,
    /// Kea DHCPv4 (`/api/kea/service/reconfigure`).
    Dhcp,
}

impl Module {
    /// The URL path segment of the module owning the `service` controller.
    fn service_module(self) -> &'static str {
        match self {
            Module::Unbound => "unbound",
            Module::Dhcp => "kea",
        }
    }
}

/// The PIA forwarded port as published in an OPNsense firewall alias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PiaForwardedPort {
    pub alias: String,
    pub port: u16,
    /// Where the port was read from — always `opnsense-alias`.
    pub source: String,
    /// Always null: NAT rules are not read.
    pub nat_target_address: Option<String>,
    /// Always null: NAT rules are not read.
    pub nat_target_port: Option<u16>,
}

/// OPNsense's bootgrid search envelope: `{ "rows": [...], "total": n, ... }`.
#[derive(Debug, Deserialize)]
struct SearchResult<T> {
    #[serde(default = "Vec::new")]
    rows: Vec<T>,
}

/// OPNsense's write-endpoint response: `{ "result": "saved", "uuid": "..." }`.
#[derive(Debug, Deserialize)]
struct WriteResult {
    #[serde(default)]
    result: String,
    #[serde(default)]
    uuid: Option<String>,
}

#[derive(Debug, Error)]
pub enum OpnsenseError {
    #[error("opnsense transport: {0}")]
    Transport(String),
    #[error("opnsense api error (status {status}): {body}")]
    Api { status: u16, body: String },
    #[error("{}", forbidden_message(endpoint, privilege))]
    Forbidden {
        endpoint: String,
        privilege: &'static str,
    },
    #[error("opnsense rejected the write (result={result}): {body}")]
    Rejected { result: String, body: String },
    #[error("malformed opnsense response: {0}")]
    Malformed(String),
    #[error("no {kind} matching {selector}")]
    NotFound {
        kind: &'static str,
        selector: String,
    },
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("firewall alias {alias}: {reason}")]
    AliasContent { alias: String, reason: String },
    #[error("PIA port alias discovery: {0}")]
    AliasDiscovery(String),
    #[error("rule saved but not applied (uuid {uuid}, compensated: {compensated}): {reason}")]
    NotApplied {
        uuid: String,
        compensated: bool,
        reason: String,
    },
    #[error(
        "change applied but the health check failed (uuid {uuid}, compensated: {compensated}): {reason}"
    )]
    Unhealthy {
        uuid: String,
        compensated: bool,
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Base URL of the OPNsense appliance (e.g. `https://host`). The
    /// `/api/<module>/<controller>/<command>` path is joined onto this.
    pub base_url: String,
    /// OPNsense API key — the username half of the Basic credential.
    pub api_key: Secret<String>,
    /// OPNsense API secret — the password half of the Basic credential.
    pub api_secret: Secret<String>,
    /// Skip TLS verification (self-signed appliance certs).
    pub insecure: bool,
}

impl Config {
    pub fn new(
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        api_secret: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: Secret::new(api_key.into()),
            api_secret: Secret::new(api_secret.into()),
            insecure: false,
        }
    }

    pub fn insecure(mut self, on: bool) -> Self {
        self.insecure = on;
        self
    }

    /// `Basic <base64(key:secret)>` — OPNsense's API auth scheme.
    fn auth_header_value(&self) -> String {
        let raw = format!(
            "{}:{}",
            self.api_key.expose_secret(),
            self.api_secret.expose_secret()
        );
        format!("Basic {}", base64_encode(raw.as_bytes()))
    }

    /// Build the cap-backed HTTP client with the Basic auth header pre-attached
    /// and TLS verification toggled per `insecure`.
    pub fn build_client(&self) -> Result<reqwest::Client, OpnsenseError> {
        plugin_toolkit::api_client::ApiClientBuilder::new()
            .header("authorization", self.auth_header_value())
            .and_then(|b| b.insecure(self.insecure).build())
            .map_err(|e| OpnsenseError::Transport(format!("client build: {e}")))
    }

    /// Join an `<module>/<controller>/<command>` route onto the `/api` root.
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

// ── generic request helpers ──────────────────────────────────────────────────

/// OPNsense ACL privilege (as named in the GUI privilege list) guarding each
/// `/api/<module>/<controller>/` prefix this plugin calls. First match wins.
/// Names follow opnsense/core `ACL.xml`; [`UNKNOWN_PRIVILEGE`] marks an
/// endpoint with no core ACL entry.
pub const PRIVILEGES: &[(&str, &str)] = &[
    ("unbound/", "Services: Unbound"),
    ("kea/", "Services: DHCP: Kea(v4)"),
    ("wireguard/server/", "VPN: WireGuard: Configuration"),
    ("wireguard/", "VPN: WireGuard: Status"),
    ("routing/settings/", "System: Gateways"),
    ("routes/gateway/status", "System: Gateways"),
    ("firewall/filter/", "Firewall: Rules [new]"),
    ("cron/", "System: Settings: Cron"),
    ("diagnostics/netflow/", "Diagnostics: Netflow configuration"),
    ("diagnostics/interface/", UNKNOWN_PRIVILEGE),
    ("core/service/", "Status: Services"),
    ("firewall/alias/", "Firewall: Aliases"),
    ("firewall/d_nat/", "Firewall: NAT: Destination NAT"),
    ("interfaces/overview/", "Status: Interfaces"),
    ("interfaces/vlan_settings/", "Interfaces: VLAN"),
];

pub const UNKNOWN_PRIVILEGE: &str = "unknown";

fn forbidden_message(endpoint: &str, privilege: &str) -> String {
    if privilege == UNKNOWN_PRIVILEGE {
        format!(
            "opnsense denied {endpoint} (403): the privilege it needs is unknown; run `opnsense.privileges` to probe it live"
        )
    } else {
        format!(
            "opnsense denied {endpoint} (403): the API key's user/group lacks the \"{privilege}\" privilege (System > Access > Groups/Users > Effective Privileges)"
        )
    }
}

/// The `<module>/<controller>/<command>` part of an API URL, query stripped.
fn api_path(url: &str) -> &str {
    let path = url.split_once("/api/").map_or(url, |(_, p)| p);
    path.split('?').next().unwrap_or(path)
}

/// Privilege OPNsense requires for `url`, or `None` for an unmapped endpoint.
pub fn required_privilege(url: &str) -> Option<&'static str> {
    let path = api_path(url);
    PRIVILEGES
        .iter()
        .find(|(prefix, _)| path.starts_with(prefix))
        .map(|(_, privilege)| *privilege)
}

fn api_error(url: &str, status: u16, body: String) -> OpnsenseError {
    match (status, required_privilege(url)) {
        (403, Some(privilege)) => OpnsenseError::Forbidden {
            endpoint: format!("/api/{}", api_path(url)),
            privilege,
        },
        _ => OpnsenseError::Api { status, body },
    }
}

/// `GET <url>` -> deserialize the JSON body into `T`.
async fn get_json<T: DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
) -> Result<T, OpnsenseError> {
    let resp = client.get(url).send().await.map_err(transport)?;
    let status = resp.status();
    let body = resp.text().await.map_err(transport)?;
    if !status.is_success() {
        return Err(api_error(url, status.as_u16(), body));
    }
    plugin_toolkit::serde_json::from_str(&body).map_err(|e| OpnsenseError::Malformed(e.to_string()))
}

/// `POST <url>` with a JSON body -> parsed `Value` on a 2xx (or an `Api` error).
async fn post_json(
    client: &reqwest::Client,
    url: &str,
    body: &Value,
) -> Result<Value, OpnsenseError> {
    let resp = client
        .post(url)
        .json(body)
        .send()
        .await
        .map_err(transport)?;
    let status = resp.status();
    let text = resp.text().await.map_err(transport)?;
    if !status.is_success() {
        return Err(api_error(url, status.as_u16(), text));
    }
    plugin_toolkit::serde_json::from_str(&text).map_err(|e| OpnsenseError::Malformed(e.to_string()))
}

/// POST a settings write and require OPNsense's `result: "saved"` acknowledgement,
/// returning the new/updated row UUID when the API reports one.
async fn post_write(
    client: &reqwest::Client,
    url: &str,
    body: &Value,
) -> Result<Option<String>, OpnsenseError> {
    let value = post_json(client, url, body).await?;
    let wr: WriteResult = plugin_toolkit::serde_json::from_value(value.clone())
        .map_err(|e| OpnsenseError::Malformed(e.to_string()))?;
    if wr.result != "saved" && wr.result != "deleted" {
        return Err(OpnsenseError::Rejected {
            result: wr.result,
            body: value.to_string(),
        });
    }
    Ok(wr.uuid)
}

/// `GET <module>/settings/<search_command>` -> the search rows.
async fn search<T: DeserializeOwned>(
    client: &reqwest::Client,
    cfg: &Config,
    module: &str,
    search_command: &str,
) -> Result<Vec<T>, OpnsenseError> {
    let url = cfg.api_url(&format!("{module}/settings/{search_command}"));
    let result: SearchResult<T> = get_json(client, &url).await?;
    Ok(result.rows)
}

// ═══════════════════════════════════════════════════════════════════════════
// Unbound host overrides
// ═══════════════════════════════════════════════════════════════════════════

/// `GET /api/unbound/settings/search_host_override` — every host override.
pub async fn list_host_overrides(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<HostOverride>, OpnsenseError> {
    search(client, cfg, "unbound", "search_host_override").await
}

/// Idempotent upsert of a host override keyed on `(hostname, domain)`: update the
/// matching row if one exists, else add it. Does NOT reconfigure — callers apply
/// via [`reconfigure`]. Returns the applied record (with UUID when known).
pub async fn set_host_override(
    client: &reqwest::Client,
    cfg: &Config,
    hostname: &str,
    domain: &str,
    rr: &str,
    server: &str,
    description: &str,
) -> Result<HostOverride, OpnsenseError> {
    let body = json!({
        "host": {
            "enabled": "1",
            "hostname": hostname,
            "domain": domain,
            "rr": rr,
            "server": server,
            "description": description,
        }
    });
    let existing = list_host_overrides(client, cfg).await?;
    let matched = existing
        .into_iter()
        .find(|h| h.hostname == hostname && h.domain == domain)
        .and_then(|h| h.uuid);
    let uuid = match matched {
        Some(uuid) => {
            let url = cfg.api_url(&format!("unbound/settings/set_host_override/{uuid}"));
            post_write(client, &url, &body).await?;
            Some(uuid)
        }
        None => {
            let url = cfg.api_url("unbound/settings/add_host_override");
            post_write(client, &url, &body).await?
        }
    };
    Ok(HostOverride {
        uuid,
        enabled: "1".to_string(),
        hostname: hostname.to_string(),
        domain: domain.to_string(),
        rr: rr.to_string(),
        server: server.to_string(),
        description: description.to_string(),
    })
}

/// Delete the host override matching `(hostname, domain)`. Does NOT reconfigure.
pub async fn delete_host_override(
    client: &reqwest::Client,
    cfg: &Config,
    hostname: &str,
    domain: &str,
) -> Result<String, OpnsenseError> {
    let existing = list_host_overrides(client, cfg).await?;
    let uuid = existing
        .into_iter()
        .find(|h| h.hostname == hostname && h.domain == domain)
        .and_then(|h| h.uuid)
        .ok_or_else(|| OpnsenseError::NotFound {
            kind: "host override",
            selector: format!("{hostname}.{domain}"),
        })?;
    let url = cfg.api_url(&format!("unbound/settings/del_host_override/{uuid}"));
    post_write(client, &url, &json!({})).await?;
    Ok(uuid)
}

// ═══════════════════════════════════════════════════════════════════════════
// Unbound DNS-over-TLS upstreams
// ═══════════════════════════════════════════════════════════════════════════

/// `GET /api/unbound/settings/search_dot` — every DoT upstream.
pub async fn list_dot(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<DotUpstream>, OpnsenseError> {
    search(client, cfg, "unbound", "search_dot").await
}

/// Idempotent upsert of a DoT upstream keyed on `(server, domain)`. Does NOT
/// reconfigure.
#[allow(clippy::too_many_arguments)]
pub async fn set_dot(
    client: &reqwest::Client,
    cfg: &Config,
    server: &str,
    port: &str,
    domain: &str,
    verify: &str,
    description: &str,
) -> Result<DotUpstream, OpnsenseError> {
    let body = json!({
        "dot": {
            "enabled": "1",
            "type": "dot",
            "domain": domain,
            "server": server,
            "port": port,
            "verify": verify,
            "description": description,
        }
    });
    let existing = list_dot(client, cfg).await?;
    let matched = existing
        .into_iter()
        .find(|d| d.server == server && d.domain == domain)
        .and_then(|d| d.uuid);
    let uuid = match matched {
        Some(uuid) => {
            let url = cfg.api_url(&format!("unbound/settings/set_dot/{uuid}"));
            post_write(client, &url, &body).await?;
            Some(uuid)
        }
        None => {
            let url = cfg.api_url("unbound/settings/add_dot");
            post_write(client, &url, &body).await?
        }
    };
    Ok(DotUpstream {
        uuid,
        enabled: "1".to_string(),
        domain: domain.to_string(),
        server: server.to_string(),
        port: port.to_string(),
        verify: verify.to_string(),
        description: description.to_string(),
    })
}

/// Delete the DoT upstream matching `(server, domain)`. Does NOT reconfigure.
pub async fn delete_dot(
    client: &reqwest::Client,
    cfg: &Config,
    server: &str,
    domain: &str,
) -> Result<String, OpnsenseError> {
    let existing = list_dot(client, cfg).await?;
    let uuid = existing
        .into_iter()
        .find(|d| d.server == server && d.domain == domain)
        .and_then(|d| d.uuid)
        .ok_or_else(|| OpnsenseError::NotFound {
            kind: "dot upstream",
            selector: format!("{server} ({domain})"),
        })?;
    let url = cfg.api_url(&format!("unbound/settings/del_dot/{uuid}"));
    post_write(client, &url, &json!({})).await?;
    Ok(uuid)
}

// ═══════════════════════════════════════════════════════════════════════════
// Kea DHCPv4 reservations
// ═══════════════════════════════════════════════════════════════════════════

/// `GET /api/kea/dhcpv4/search_reservation` — every DHCP reservation.
pub async fn list_reservations(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<Reservation>, OpnsenseError> {
    let url = cfg.api_url("kea/dhcpv4/search_reservation");
    let result: SearchResult<Reservation> = get_json(client, &url).await?;
    Ok(result.rows)
}

/// Idempotent upsert of a Kea DHCP reservation keyed on `hw_address` (MAC). Does
/// NOT reconfigure.
pub async fn set_reservation(
    client: &reqwest::Client,
    cfg: &Config,
    subnet: &str,
    ip_address: &str,
    hw_address: &str,
    hostname: &str,
    description: &str,
) -> Result<Reservation, OpnsenseError> {
    let body = json!({
        "reservation": {
            "subnet": subnet,
            "ip_address": ip_address,
            "hw_address": hw_address,
            "hostname": hostname,
            "description": description,
        }
    });
    let existing = list_reservations(client, cfg).await?;
    let matched = existing
        .into_iter()
        .find(|r| r.hw_address.eq_ignore_ascii_case(hw_address))
        .and_then(|r| r.uuid);
    let uuid = match matched {
        Some(uuid) => {
            let url = cfg.api_url(&format!("kea/dhcpv4/set_reservation/{uuid}"));
            post_write(client, &url, &body).await?;
            Some(uuid)
        }
        None => {
            let url = cfg.api_url("kea/dhcpv4/add_reservation");
            post_write(client, &url, &body).await?
        }
    };
    Ok(Reservation {
        uuid,
        subnet: subnet.to_string(),
        ip_address: ip_address.to_string(),
        hw_address: hw_address.to_string(),
        hostname: hostname.to_string(),
        description: description.to_string(),
    })
}

/// Delete the DHCP reservation matching `hw_address` (MAC). Does NOT reconfigure.
pub async fn delete_reservation(
    client: &reqwest::Client,
    cfg: &Config,
    hw_address: &str,
) -> Result<String, OpnsenseError> {
    let existing = list_reservations(client, cfg).await?;
    let uuid = existing
        .into_iter()
        .find(|r| r.hw_address.eq_ignore_ascii_case(hw_address))
        .and_then(|r| r.uuid)
        .ok_or_else(|| OpnsenseError::NotFound {
            kind: "reservation",
            selector: hw_address.to_string(),
        })?;
    let url = cfg.api_url(&format!("kea/dhcpv4/del_reservation/{uuid}"));
    post_write(client, &url, &json!({})).await?;
    Ok(uuid)
}

// ═══════════════════════════════════════════════════════════════════════════
// PIA forwarded port (firewall alias)
// ═══════════════════════════════════════════════════════════════════════════

/// Description `PIAWireguard.py` stamps on the `<prefix>_<instance>_port` alias it
/// creates; the instance name follows.
const PIA_ALIAS_DESCRIPTION_PREFIX: &str = "PIA Port forwarded, port from WireGuard PIA instance ";

/// OPNsense's `AliasNameField` pattern: one letter, or 2-31 chars of
/// `[A-Za-z0-9_]` starting with a letter or a single `_` (no `_` alone, no `__`
/// prefix). Reserved pf keywords and service names are not checked — no alias
/// can carry one, so a lookup by such a name just finds nothing. Also keeps the
/// name safe to splice into a URL path.
pub fn validate_alias_name(name: &str) -> Result<(), OpnsenseError> {
    let b = name.as_bytes();
    let word = |c: &u8| c.is_ascii_alphanumeric() || *c == b'_';
    let valid = match b {
        [c] => c.is_ascii_alphabetic(),
        [c0, c1, rest @ ..] => {
            b.len() <= 31
                && (c0.is_ascii_alphabetic() && word(c1)
                    || *c0 == b'_' && c1.is_ascii_alphanumeric())
                && rest.iter().all(word)
        }
        [] => false,
    };
    if valid {
        Ok(())
    } else {
        Err(OpnsenseError::InvalidArgument(format!(
            "alias name {name:?} must be one letter, or 2-31 chars of [A-Za-z0-9_] \
             starting with a letter or a single underscore"
        )))
    }
}

/// OPNsense booleans arrive as `"1"`, `1`, or `true` depending on the endpoint.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_u64() == Some(1),
        Value::String(s) => s == "1",
        _ => false,
    }
}

fn option_selected(opt: &Value) -> bool {
    opt.get("selected").is_some_and(truthy)
}

/// The entries of an alias's `content` field. `getItem` renders it as an option
/// map keyed by the raw entry (`{"<v>": {"value": "<label>", "selected": 1}}`);
/// older releases return a newline-separated string.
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
            .filter(|(_, opt)| option_selected(opt))
            .map(|(key, _)| key.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// The raw value of an option field. In a `getItem` option map the selected
/// entry's KEY is the raw value (its `value` is the display label); older
/// releases return the raw string.
fn selected_option(field: &Value) -> Option<String> {
    match field {
        Value::String(s) => Some(s.clone()),
        Value::Object(map) => map
            .iter()
            .find(|(_, opt)| option_selected(opt))
            .map(|(key, _)| key.clone()),
        _ => None,
    }
}

#[derive(Debug, Deserialize)]
struct AliasRow {
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    enabled: Value,
}

/// Find the PIA port alias via `GET /api/firewall/alias/searchItem`: among
/// `port`-type aliases not marked disabled, those carrying the description
/// `PIAWireguard.py` stamps, else those whose name contains `pia`
/// (case-insensitive) and ends in `_port`. Exactly one candidate must remain.
/// Returns `(name, uuid)`.
async fn discover_pia_alias(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<(String, String), OpnsenseError> {
    let result: SearchResult<AliasRow> =
        get_json(client, &cfg.api_url("firewall/alias/searchItem")).await?;
    // Current releases put the raw type in `type`; older ones put the label there.
    let ports: Vec<AliasRow> = result
        .rows
        .into_iter()
        // A row without `enabled` is kept; getItem rejects it later if disabled.
        .filter(|r| {
            (r.kind == "port" || r.kind == "Port(s)") && (r.enabled.is_null() || truthy(&r.enabled))
        })
        .collect();
    let (stamped, rest): (Vec<AliasRow>, Vec<AliasRow>) = ports
        .into_iter()
        .partition(|r| r.description.starts_with(PIA_ALIAS_DESCRIPTION_PREFIX));
    let candidates = if stamped.is_empty() {
        rest.into_iter()
            .filter(|r| r.name.ends_with("_port") && r.name.to_ascii_lowercase().contains("pia"))
            .collect()
    } else {
        stamped
    };
    match <[AliasRow; 1]>::try_from(candidates) {
        Ok([one]) => Ok((one.name, one.uuid)),
        Err(none) if none.is_empty() => Err(OpnsenseError::AliasDiscovery(
            "no enabled port alias carries the PIAWireguard description or a `*pia*_port` name; pass --alias"
                .to_string(),
        )),
        Err(many) => Err(OpnsenseError::AliasDiscovery(format!(
            "{} candidate aliases ({}); pass --alias",
            many.len(),
            many.iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// Read the port held by firewall alias `alias` (discovered when `None`, see
/// [`discover_pia_alias`]). A named alias is resolved via
/// `GET /api/firewall/alias/getAliasUUID/<name>`; its content is read via
/// `GET /api/firewall/alias/getItem/<uuid>`. The alias must be an enabled
/// `port` alias holding exactly one port in 1–65535. Read-only.
pub async fn pia_forwarded_port(
    client: &reqwest::Client,
    cfg: &Config,
    alias: Option<&str>,
) -> Result<PiaForwardedPort, OpnsenseError> {
    let (alias, uuid) = match alias {
        Some(alias) => {
            validate_alias_name(alias)?;
            let lookup: Value = get_json(
                client,
                &cfg.api_url(&format!("firewall/alias/getAliasUUID/{alias}")),
            )
            .await?;
            // A missing alias comes back as `[]` or `{}` rather than a 404.
            let uuid = lookup
                .get("uuid")
                .and_then(Value::as_str)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| OpnsenseError::NotFound {
                    kind: "firewall alias",
                    selector: alias.to_string(),
                })?;
            (alias.to_string(), uuid.to_string())
        }
        None => discover_pia_alias(client, cfg).await?,
    };
    let alias_err = |reason: String| OpnsenseError::AliasContent {
        alias: alias.clone(),
        reason,
    };

    let item: Value = get_json(
        client,
        &cfg.api_url(&format!("firewall/alias/getItem/{uuid}")),
    )
    .await?;
    let body = item
        .get("alias")
        .ok_or_else(|| OpnsenseError::Malformed(format!("alias {alias}: no alias object")))?;

    let kind = body.get("type").and_then(selected_option);
    if kind.as_deref() != Some("port") {
        return Err(alias_err(format!(
            "is of type {}, expected port",
            kind.as_deref().unwrap_or("<missing>")
        )));
    }
    if !body.get("enabled").is_some_and(truthy) {
        return Err(alias_err("is disabled".to_string()));
    }

    let content = body
        .get("content")
        .ok_or_else(|| OpnsenseError::Malformed(format!("alias {alias}: no alias.content")))?;
    let entries = alias_content_entries(content);
    let entry = match entries.as_slice() {
        [] => return Err(alias_err("is empty".to_string())),
        [one] => one,
        many => {
            return Err(alias_err(format!(
                "holds {} entries ({}), expected exactly one port",
                many.len(),
                many.join(", ")
            )));
        }
    };
    // `u16::from_str` accepts a leading `+`.
    let port = Some(entry)
        .filter(|e| e.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|e| e.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| alias_err(format!("{entry:?} is not a single port in 1-65535")))?;

    Ok(PiaForwardedPort {
        alias,
        port,
        source: "opnsense-alias".to_string(),
        nat_target_address: None,
        nat_target_port: None,
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// WireGuard handshakes
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WireguardPeerHandshake {
    pub interface: String,
    pub peer: String,
    pub public_key: String,
    pub endpoint: Option<String>,
    pub latest_handshake: Option<u64>,
    pub handshake_age_secs: Option<u64>,
    pub stale: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct WireguardHandshakeReport {
    pub stale_after_secs: u64,
    pub peers: Vec<WireguardPeerHandshake>,
    pub stale_count: usize,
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

/// `wireguard/service/show` rows name their device in `ifname` or `if`, depending on release.
pub(crate) const WG_DEVICE_KEYS: [&str; 2] = ["ifname", "if"];

pub fn handshake_report(
    rows: &[Value],
    now: u64,
    stale_after_secs: u64,
) -> WireguardHandshakeReport {
    let peers: Vec<WireguardPeerHandshake> = rows
        .iter()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("peer"))
        .map(|r| {
            let latest_handshake = value_u64(r, "latest-handshake").filter(|t| *t > 0);
            let handshake_age_secs = latest_handshake.map(|t| now.saturating_sub(t));
            WireguardPeerHandshake {
                interface: vpn::show_device(r).unwrap_or_default(),
                peer: value_str(r, "name").unwrap_or_default(),
                public_key: value_str(r, "public-key").unwrap_or_default(),
                endpoint: value_str(r, "endpoint").filter(|e| e != "(none)"),
                latest_handshake,
                handshake_age_secs,
                stale: handshake_age_secs.is_none_or(|age| age > stale_after_secs),
            }
        })
        .collect();
    let stale_count = peers.iter().filter(|p| p.stale).count();
    WireguardHandshakeReport {
        stale_after_secs,
        peers,
        stale_count,
    }
}

pub async fn wireguard_handshakes(
    client: &reqwest::Client,
    cfg: &Config,
    stale_after_secs: u64,
    now: u64,
) -> Result<WireguardHandshakeReport, OpnsenseError> {
    let url = cfg.api_url("wireguard/service/show");
    let result: SearchResult<Value> = get_json(client, &url).await?;
    Ok(handshake_report(&result.rows, now, stale_after_secs))
}

// ═══════════════════════════════════════════════════════════════════════════
// NetFlow / Insight
// ═══════════════════════════════════════════════════════════════════════════

pub const NETFLOW_SERVICES: [&str; 2] = ["flowd", "flowd_aggregate"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetflowServiceState {
    pub id: String,
    pub present: bool,
    pub running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetflowHealth {
    pub capture_enabled: bool,
    pub local_collection_enabled: bool,
    pub services: Vec<NetflowServiceState>,
    pub healthy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetflowRepair {
    pub before: NetflowHealth,
    pub actions: Vec<String>,
    pub after: NetflowHealth,
}

pub fn netflow_health(enabled: &Value, services: &[Value]) -> NetflowHealth {
    let capture_enabled = enabled.get("netflow").is_some_and(truthy);
    let local_collection_enabled = enabled.get("local").is_some_and(truthy);
    let services: Vec<NetflowServiceState> = NETFLOW_SERVICES
        .iter()
        .map(|id| {
            let row = services
                .iter()
                .find(|r| r.get("id").and_then(Value::as_str) == Some(*id));
            NetflowServiceState {
                id: id.to_string(),
                present: row.is_some(),
                running: row.and_then(|r| r.get("running")).is_some_and(truthy),
            }
        })
        .collect();
    let healthy = capture_enabled && local_collection_enabled && services.iter().all(|s| s.running);
    NetflowHealth {
        capture_enabled,
        local_collection_enabled,
        services,
        healthy,
    }
}

pub async fn read_netflow_health(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<NetflowHealth, OpnsenseError> {
    let enabled: Value = get_json(client, &cfg.api_url("diagnostics/netflow/isEnabled")).await?;
    let services: SearchResult<Value> = get_json(
        client,
        &cfg.api_url("core/service/search?searchPhrase=flowd&rowCount=-1"),
    )
    .await?;
    Ok(netflow_health(&enabled, &services.rows))
}

pub async fn repair_netflow(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<NetflowRepair, OpnsenseError> {
    let before = read_netflow_health(client, cfg).await?;
    let mut actions = Vec::new();
    if !before.local_collection_enabled {
        post_write(
            client,
            &cfg.api_url("diagnostics/netflow/setconfig"),
            &json!({"netflow": {"collect": {"enable": "1"}}}),
        )
        .await?;
        post_json(
            client,
            &cfg.api_url("diagnostics/netflow/reconfigure"),
            &json!({}),
        )
        .await?;
        actions.push("enabled local collection".to_string());
    }
    let after_config = if actions.is_empty() {
        before.clone()
    } else {
        read_netflow_health(client, cfg).await?
    };
    for svc in after_config
        .services
        .iter()
        .filter(|s| s.present && !s.running)
    {
        post_json(
            client,
            &cfg.api_url(&format!("core/service/restart/{}", svc.id)),
            &json!({}),
        )
        .await?;
        actions.push(format!("restarted {}", svc.id));
    }
    let after = if actions.is_empty() {
        before.clone()
    } else {
        read_netflow_health(client, cfg).await?
    };
    Ok(NetflowRepair {
        before,
        actions,
        after,
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// Apply / status
// ═══════════════════════════════════════════════════════════════════════════

/// `POST /api/<module>/service/reconfigure` — apply staged settings so they take
/// effect. Every settings write must be followed by this on the owning module.
pub async fn reconfigure(
    client: &reqwest::Client,
    cfg: &Config,
    module: Module,
) -> Result<Value, OpnsenseError> {
    let url = cfg.api_url(&format!("{}/service/reconfigure", module.service_module()));
    post_json(client, &url, &json!({})).await
}

/// `GET /api/unbound/service/status` — Unbound resolver run state.
pub async fn status(client: &reqwest::Client, cfg: &Config) -> Result<ServiceState, OpnsenseError> {
    let url = cfg.api_url("unbound/service/status");
    get_json(client, &url).await
}

/// Read-only probe per tool: the GET each tool depends on.
pub const PRIVILEGE_PROBES: &[(&str, &str)] = &[
    ("opnsense.status", "unbound/service/status"),
    (
        "opnsense.unbound.hostoverride.list",
        "unbound/settings/search_host_override",
    ),
    ("opnsense.unbound.dot.list", "unbound/settings/search_dot"),
    (
        "opnsense.dhcp.reservation.list",
        "kea/dhcpv4/search_reservation",
    ),
    ("opnsense.wireguard.handshakes", "wireguard/service/show"),
    ("opnsense.netflow.health", "diagnostics/netflow/isEnabled"),
    (
        "opnsense.netflow.health",
        "core/service/search?searchPhrase=flowd&rowCount=-1",
    ),
    ("opnsense.pia.forwarded_port", "firewall/alias/searchItem"),
    ("opnsense.vpn.health", "wireguard/service/show"),
    (
        "opnsense.vpn.health",
        "wireguard/server/search_server?current=1&rowCount=-1",
    ),
    (
        "opnsense.vpn.health",
        "routing/settings/search_gateway?current=1&rowCount=-1",
    ),
    ("opnsense.vpn.health", "routes/gateway/status"),
    (
        "opnsense.vpn.health",
        "firewall/filter/search_rule?current=1&rowCount=-1",
    ),
    ("opnsense.vpn.health", "firewall/alias/searchItem"),
    (
        "opnsense.vpn.heal",
        "cron/settings/search_jobs?current=1&rowCount=-1",
    ),
    (
        "opnsense.nat.forward.list",
        "firewall/d_nat/search_rule?current=1&rowCount=-1",
    ),
    (
        "opnsense.nat.forward.set",
        "diagnostics/interface/get_interface_config",
    ),
    ("opnsense.interface_list", crate::firewall::OVERVIEW),
    ("opnsense.interface_list", crate::firewall::VLANS),
    ("opnsense.alias_list", crate::firewall::ALIASES),
    ("opnsense.filter_rule_list", crate::vpn::RULES),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    Granted,
    Denied,
    /// The probe failed for a reason other than a 403, so the grant is undetermined.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PrivilegeCheck {
    pub tool: String,
    pub endpoint: String,
    pub privilege: String,
    pub access: Access,
    /// Failure kind for an `unknown` probe; never carries the response body.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PrivilegeReport {
    pub checks: Vec<PrivilegeCheck>,
    /// Distinct privileges denied with a 403, to grant to the API key's user/group.
    pub missing: Vec<String>,
    /// Endpoints whose probe failed for a reason other than a 403.
    pub unknown: Vec<String>,
    /// The grants that close every missing privilege, as orca manual steps;
    /// orca keeps them as a pending action item.
    #[serde(
        rename = "actionRequired",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub action_required: Option<Value>,
}

/// Manual steps granting `missing` to the API key's user in the OPNsense UI,
/// checked by re-running `opnsense.privileges` on `endpoint`.
pub fn grant_steps(endpoint: &str, missing: &[String]) -> Option<Value> {
    let grantable: Vec<&String> = missing
        .iter()
        .filter(|p| p.as_str() != UNKNOWN_PRIVILEGE && !p.is_empty())
        .collect();
    if grantable.is_empty() {
        return None;
    }
    let steps: Vec<Value> = grantable
        .iter()
        .map(|p| {
            json!({
                "title": format!("Grant \"{p}\""),
                "detail": format!(
                    "System > Access > Users (or the user's group in Groups) > edit orca's API user > Assigned Privileges > tick \"{p}\" > Save"
                ),
                "host": format!("the OPNsense web UI of endpoint '{endpoint}'"),
                "runAs": "an OPNsense admin",
            })
        })
        .collect();
    let names: Vec<&str> = grantable.iter().map(|p| p.as_str()).collect();
    Some(json!({
        "type": "manual",
        "reason": format!("orca's OPNsense API user lacks {}", names.join(", ")),
        "missingAccess": {
            "type": "permission",
            "principal": "orca's OPNsense API user",
            "privilege": names.join(", "),
            "path": "System > Access > Users > Assigned Privileges",
        },
        "steps": steps,
        "completion": {
            "check": { "tool": "opnsense.privileges", "args": { "name": endpoint } }
        },
        "unblocks": "the opnsense tools that need these privileges",
    }))
}

fn probe_failure(e: &OpnsenseError) -> String {
    match e {
        OpnsenseError::Api { status, .. } => format!("status {status}"),
        OpnsenseError::Malformed(_) => "malformed response".to_string(),
        _ => "probe failed".to_string(),
    }
}

/// GET every [`PRIVILEGE_PROBES`] endpoint and report which privileges are denied.
pub async fn check_privileges(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<PrivilegeReport, OpnsenseError> {
    let mut checks = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();
    for (tool, path) in PRIVILEGE_PROBES {
        let url = cfg.api_url(path);
        let privilege = required_privilege(&url).unwrap_or_default().to_string();
        let endpoint = format!("/api/{}", api_path(&url));
        let (access, error) = match get_json::<Value>(client, &url).await {
            Ok(_) => (Access::Granted, None),
            Err(OpnsenseError::Forbidden { .. }) => {
                if !missing.contains(&privilege) {
                    missing.push(privilege.clone());
                }
                (Access::Denied, None)
            }
            Err(OpnsenseError::Transport(e)) => return Err(OpnsenseError::Transport(e)),
            Err(e) => {
                unknown.push(endpoint.clone());
                (Access::Unknown, Some(probe_failure(&e)))
            }
        };
        checks.push(PrivilegeCheck {
            tool: tool.to_string(),
            endpoint,
            privilege,
            access,
            error,
        });
    }
    Ok(PrivilegeReport {
        checks,
        missing,
        unknown,
        action_required: None,
    })
}

/// Standard-alphabet base64 for the Basic auth header. Hand-rolled to keep the
/// dependency set minimal (Basic auth is the only base64 use in the plugin).
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18 & 0x3f) as usize] as char);
        out.push(ALPHABET[(n >> 12 & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6 & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declares_provider() {
        let b = OpnsenseBackend::new("opnsense");
        assert_eq!(b.provider(), "opnsense");
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn auth_header_is_basic_scheme() {
        let cfg = Config::new("https://host", "key", "secret");
        // base64("key:secret")
        assert_eq!(cfg.auth_header_value(), "Basic a2V5OnNlY3JldA==");
    }

    #[test]
    fn api_url_joins_cleanly() {
        let cfg = Config::new("https://host/", "k", "s");
        assert_eq!(
            cfg.api_url("unbound/settings/search_host_override"),
            "https://host/api/unbound/settings/search_host_override"
        );
        assert_eq!(
            cfg.api_url("/kea/service/reconfigure"),
            "https://host/api/kea/service/reconfigure"
        );
    }

    #[test]
    fn module_service_paths() {
        assert_eq!(Module::Unbound.service_module(), "unbound");
        assert_eq!(Module::Dhcp.service_module(), "kea");
    }

    #[test]
    fn search_envelope_defaults_empty() {
        let empty: SearchResult<HostOverride> = plugin_toolkit::serde_json::from_str("{}").unwrap();
        assert!(empty.rows.is_empty());
    }

    /// Run `pia_forwarded_port` against a mocked `http.request` capability that
    /// answers each GET by URL suffix; any non-GET or unrouted request fails.
    fn pia_port_with_mock(
        alias: Option<&str>,
        routes: &[(&str, u16, &str)],
    ) -> Result<PiaForwardedPort, OpnsenseError> {
        use plugin_toolkit::abi::{HttpRequest, HttpResponse};
        let routes: Vec<(String, u16, String)> = routes
            .iter()
            .map(|(p, s, b)| (p.to_string(), *s, b.to_string()))
            .collect();
        let sink = Box::new(move |cap: &str, op: &str| {
            assert_eq!(cap, "http.request");
            let req: HttpRequest = plugin_toolkit::serde_json::from_str(op).unwrap();
            assert_eq!(req.method, "GET", "read tool must only GET");
            let (_, status, body) = routes
                .iter()
                .find(|(suffix, _, _)| req.url.ends_with(suffix.as_str()))
                .unwrap_or_else(|| panic!("unexpected request {}", req.url));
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
        plugin_toolkit::capsink::with_cap_sink(sink, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            rt.block_on(async {
                let client = cfg.build_client()?;
                pia_forwarded_port(&client, &cfg, alias).await
            })
        })
    }

    const ALIAS: &str = "pia_vancouver_port";
    const UUID_FOUND: &str = r#"{"uuid":"1111-2222"}"#;
    const PORT_TYPE: &str =
        r#"{"host":{"value":"Host(s)","selected":0},"port":{"value":"Port(s)","selected":1}}"#;

    fn item(kind: &str, enabled: &str, content: &str) -> String {
        format!(
            r#"{{"alias":{{"name":"{ALIAS}","enabled":"{enabled}","type":{kind},"content":{content}}}}}"#
        )
    }

    fn item_with_content(content: &str) -> String {
        item(PORT_TYPE, "1", content)
    }

    /// Read `ALIAS` by name, with getItem returning `item`.
    fn pia_port_named(item: &str) -> Result<PiaForwardedPort, OpnsenseError> {
        pia_port_with_mock(
            Some(ALIAS),
            &[
                ("/getAliasUUID/pia_vancouver_port", 200, UUID_FOUND),
                ("/getItem/1111-2222", 200, item),
            ],
        )
    }

    fn search_rows(rows: &[(&str, &str, &str, &str)]) -> String {
        let rows: Vec<Value> = rows
            .iter()
            .map(|(uuid, name, kind, description)| {
                json!({"uuid": uuid, "name": name, "type": kind, "description": description, "enabled": "1"})
            })
            .collect();
        json!({ "rows": rows, "total": rows.len() }).to_string()
    }

    fn pia_port_discovered(search: &str) -> Result<PiaForwardedPort, OpnsenseError> {
        let item = item_with_content(r#"{"51234":{"value":"51234","selected":1}}"#);
        pia_port_with_mock(
            None,
            &[
                ("/api/firewall/alias/searchItem", 200, search),
                ("/getItem/1111-2222", 200, &item),
            ],
        )
    }

    const STAMP: &str = "PIA Port forwarded, port from WireGuard PIA instance vancouver";

    #[test]
    fn pia_port_reads_single_port_alias() {
        let got = pia_port_with_mock(
            Some(ALIAS),
            &[
                (
                    "/api/firewall/alias/getAliasUUID/pia_vancouver_port",
                    200,
                    UUID_FOUND,
                ),
                (
                    "/api/firewall/alias/getItem/1111-2222",
                    200,
                    &item_with_content(r#"{"51234":{"value":"51234","selected":1}}"#),
                ),
            ],
        )
        .unwrap();
        assert_eq!(
            got,
            PiaForwardedPort {
                alias: ALIAS.into(),
                port: 51234,
                source: "opnsense-alias".into(),
                nat_target_address: None,
                nat_target_port: None,
            }
        );
        let json = plugin_toolkit::serde_json::to_value(&got).unwrap();
        assert!(json["nat_target_address"].is_null());
        assert!(json["nat_target_port"].is_null());
    }

    #[test]
    fn pia_port_accepts_string_fields() {
        let got = pia_port_named(&item(r#""port""#, "1", r#""40000\n""#)).unwrap();
        assert_eq!(got.port, 40000);
    }

    #[test]
    fn pia_port_discovers_single_stamped_alias() {
        let search = search_rows(&[
            ("9999", "pia_hosts", "host", ""),
            ("8888", "wg_port", "port", "unrelated"),
            ("1111-2222", "pia_vancouver_port", "port", STAMP),
        ]);
        let got = pia_port_discovered(&search).unwrap();
        assert_eq!(got.alias, "pia_vancouver_port");
        assert_eq!(got.port, 51234);
    }

    #[test]
    fn pia_port_discovery_falls_back_to_pia_port_suffix() {
        let search = search_rows(&[
            ("9999", "vpn_port", "host", ""),
            ("8888", "web_ports", "port", ""),
            ("7777", "plex_port", "port", ""),
            ("1111-2222", "my_PIA_port", "Port(s)", "hand-made"),
        ]);
        assert_eq!(pia_port_discovered(&search).unwrap().alias, "my_PIA_port");
    }

    #[test]
    fn pia_port_discovery_with_no_match_errors() {
        let search = search_rows(&[
            ("9999", "pia_port", "host", STAMP),
            ("8888", "web_ports", "port", ""),
        ]);
        let err = pia_port_discovered(&search).unwrap_err();
        assert!(
            matches!(err, OpnsenseError::AliasDiscovery(_))
                && err.to_string().contains("no enabled port alias"),
            "{err}"
        );
        let err = pia_port_discovered(r#"{"rows":[]}"#).unwrap_err();
        assert!(matches!(err, OpnsenseError::AliasDiscovery(_)), "{err}");
    }

    #[test]
    fn pia_port_discovery_with_several_matches_lists_candidates() {
        let montreal = STAMP.replace("vancouver", "montreal");
        let search = search_rows(&[
            ("1111-2222", "pia_vancouver_port", "port", STAMP),
            ("3333", "pia_montreal_port", "port", &montreal),
            ("4444", "other_port", "port", ""),
        ]);
        let err = pia_port_discovered(&search).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, OpnsenseError::AliasDiscovery(_)), "{msg}");
        assert!(
            msg.contains("2 candidate aliases (pia_vancouver_port, pia_montreal_port)"),
            "{msg}"
        );

        let search = search_rows(&[
            ("1", "pia_a_port", "port", ""),
            ("2", "pia_b_port", "port", ""),
        ]);
        let msg = pia_port_discovered(&search).unwrap_err().to_string();
        assert!(msg.contains("(pia_a_port, pia_b_port)"), "{msg}");
    }

    #[test]
    fn pia_port_discovery_skips_disabled_aliases() {
        let search = json!({"rows": [
            {"uuid": "5555", "name": "pia_sweden_port", "type": "port",
             "description": STAMP.replace("vancouver", "sweden"), "enabled": "0"},
            {"uuid": "1111-2222", "name": "pia_vancouver_port", "type": "port",
             "description": STAMP, "enabled": "1"},
        ]})
        .to_string();
        assert_eq!(
            pia_port_discovered(&search).unwrap().alias,
            "pia_vancouver_port"
        );
    }

    #[test]
    fn pia_port_discovery_keeps_rows_without_enabled() {
        let search = json!({"rows": [
            {"uuid": "1111-2222", "name": "pia_vancouver_port", "type": "port",
             "description": STAMP},
        ]})
        .to_string();
        assert_eq!(
            pia_port_discovered(&search).unwrap().alias,
            "pia_vancouver_port"
        );
    }

    #[test]
    fn pia_port_rejects_invalid_alias_name_before_any_request() {
        for bad in ["", "1abc", "pia/../x", "pia port", "a-b"] {
            let err = pia_port_with_mock(Some(bad), &[]).unwrap_err();
            assert!(
                matches!(err, OpnsenseError::InvalidArgument(_)),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn pia_port_missing_alias_is_not_found() {
        for missing in ["[]", "{}", r#"{"uuid":""}"#] {
            let err = pia_port_with_mock(
                Some(ALIAS),
                &[("/getAliasUUID/pia_vancouver_port", 200, missing)],
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    OpnsenseError::NotFound {
                        kind: "firewall alias",
                        ..
                    }
                ),
                "{missing}: {err}"
            );
        }
    }

    #[test]
    fn pia_port_rejects_non_port_alias() {
        let host =
            r#"{"host":{"value":"Host(s)","selected":1},"port":{"value":"Port(s)","selected":0}}"#;
        let err = pia_port_named(&item(host, "1", r#""51234""#)).unwrap_err();
        assert!(err.to_string().contains("is of type host"), "{err}");
    }

    #[test]
    fn pia_port_rejects_disabled_alias() {
        let err = pia_port_named(&item(PORT_TYPE, "0", r#""51234""#)).unwrap_err();
        assert!(
            matches!(err, OpnsenseError::AliasContent { .. })
                && err.to_string().contains("is disabled"),
            "{err}"
        );
    }

    #[test]
    fn pia_port_empty_alias_errors() {
        for content in ["{}", r#""""#, r#"{"":{"value":"","selected":1}}"#] {
            let err = pia_port_named(&item_with_content(content)).unwrap_err();
            assert!(err.to_string().contains("is empty"), "{content}: {err}");
        }
    }

    #[test]
    fn pia_port_multiple_entries_error() {
        let err = pia_port_named(&item_with_content(
            r#"{"1000":{"value":"1000","selected":1},"2000":{"value":"2000","selected":1}}"#,
        ))
        .unwrap_err();
        assert!(err.to_string().contains("holds 2 entries"), "{err}");
    }

    #[test]
    fn pia_port_rejects_non_port_values() {
        for bad in ["0", "65536", "1000:2000", "abc", "-1", "+80"] {
            let err = pia_port_named(&item_with_content(&format!(
                r#"{{"{bad}":{{"value":"{bad}","selected":1}}}}"#
            )))
            .unwrap_err();
            assert!(
                matches!(err, OpnsenseError::AliasContent { .. })
                    && err.to_string().contains("not a single port"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn pia_port_ignores_unselected_options() {
        let got = pia_port_named(&item_with_content(
            r#"{"1000":{"value":"1000","selected":0},"51234":{"value":"51234","selected":1}}"#,
        ))
        .unwrap();
        assert_eq!(got.port, 51234);
    }

    #[test]
    fn pia_port_surfaces_api_errors() {
        let err = pia_port_with_mock(
            Some(ALIAS),
            &[("/getAliasUUID/pia_vancouver_port", 401, "unauthorized")],
        )
        .unwrap_err();
        assert!(
            matches!(err, OpnsenseError::Api { status: 401, .. }),
            "{err}"
        );
    }

    #[test]
    fn pia_port_names_the_missing_privilege_on_403() {
        let err = pia_port_with_mock(
            Some(ALIAS),
            &[("/getAliasUUID/pia_vancouver_port", 403, r#"{"status":403}"#)],
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                OpnsenseError::Forbidden {
                    privilege: "Firewall: Aliases",
                    ..
                }
            ),
            "{err}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("/api/firewall/alias/getAliasUUID/pia_vancouver_port"),
            "{msg}"
        );
    }

    #[test]
    fn every_probe_and_called_endpoint_maps_to_a_privilege() {
        for (_, path) in PRIVILEGE_PROBES {
            assert!(required_privilege(path).is_some(), "{path}");
        }
        let cfg = Config::new("https://host", "k", "s");
        for path in [
            "unbound/settings/add_host_override",
            "unbound/service/reconfigure",
            "kea/service/reconfigure",
            "diagnostics/netflow/setconfig",
            "core/service/restart/flowd",
            "firewall/alias/getItem/x",
            "firewall/d_nat/apply",
            "wireguard/service/reconfigure",
            "wireguard/server/toggle_server/x/0",
            "cron/settings/toggle_job/x/1",
            "cron/service/reconfigure",
            "firewall/alias/addItem",
            "firewall/alias/setItem/x",
            "firewall/alias/reconfigure",
            "firewall/filter/savepoint",
            "firewall/filter/set_rule/x",
            "firewall/filter/apply/1",
            "firewall/filter/cancelRollback/1",
            "firewall/filter/revert/1",
        ] {
            assert!(required_privilege(&cfg.api_url(path)).is_some(), "{path}");
        }
        assert_eq!(
            required_privilege("https://host/api/wireguard/service/show?x=1"),
            Some("VPN: WireGuard: Status")
        );
        assert_eq!(required_privilege("https://host/api/system/x"), None);
        let msg = api_error(
            "https://host/api/diagnostics/interface/get_interface_config",
            403,
            String::new(),
        )
        .to_string();
        assert!(
            msg.contains("unknown") && msg.contains("opnsense.privileges"),
            "{msg}"
        );
    }

    #[test]
    fn unmapped_403_stays_an_api_error() {
        assert!(matches!(
            api_error("https://host/api/system/x", 403, "no".into()),
            OpnsenseError::Api { status: 403, .. }
        ));
    }

    #[test]
    fn grant_steps_name_each_known_privilege_and_recheck() {
        let missing = vec![
            "Services: DHCP: Kea(v4)".to_string(),
            UNKNOWN_PRIVILEGE.to_string(),
        ];
        let v = grant_steps("fw", &missing).unwrap();
        assert_eq!(v["type"], "manual");
        assert_eq!(v["steps"].as_array().unwrap().len(), 1);
        assert!(
            v["steps"][0]["detail"]
                .as_str()
                .unwrap()
                .contains("tick \"Services: DHCP: Kea(v4)\"")
        );
        assert_eq!(v["completion"]["check"]["tool"], "opnsense.privileges");
        assert_eq!(grant_steps("fw", &[UNKNOWN_PRIVILEGE.to_string()]), None);
    }

    #[test]
    fn privilege_report_lists_denied_privileges_once() {
        use plugin_toolkit::abi::{HttpRequest, HttpResponse};
        let sink = Box::new(|_: &str, op: &str| {
            let req: HttpRequest = plugin_toolkit::serde_json::from_str(op).unwrap();
            assert_eq!(req.method, "GET");
            let status = if req.url.contains("/api/firewall/d_nat/") {
                200
            } else if req.url.contains("/api/kea/") {
                500
            } else {
                403
            };
            Ok::<String, String>(
                plugin_toolkit::serde_json::to_string(&HttpResponse {
                    status,
                    headers: vec![],
                    body: if status == 500 {
                        br#"{"error":"db password hunter2-SECRET"}"#.to_vec()
                    } else {
                        b"{}".to_vec()
                    },
                })
                .unwrap(),
            )
        });
        let cfg = Config::new("https://10.0.0.1", "k", "s").insecure(true);
        let report = plugin_toolkit::capsink::with_cap_sink(sink, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            rt.block_on(async {
                let client = cfg.build_client()?;
                check_privileges(&client, &cfg).await
            })
        })
        .unwrap();
        assert_eq!(report.checks.len(), PRIVILEGE_PROBES.len());
        assert_eq!(
            report.missing,
            vec![
                "Services: Unbound",
                "VPN: WireGuard: Status",
                "Diagnostics: Netflow configuration",
                "Status: Services",
                "Firewall: Aliases",
                "VPN: WireGuard: Configuration",
                "System: Gateways",
                "Firewall: Rules [new]",
                "System: Settings: Cron",
                UNKNOWN_PRIVILEGE,
                "Status: Interfaces",
                "Interfaces: VLAN",
            ]
        );
        let nat = report
            .checks
            .iter()
            .find(|c| c.tool == "opnsense.nat.forward.list")
            .unwrap();
        assert!(nat.access == Access::Granted && nat.error.is_none());
        assert_eq!(nat.endpoint, "/api/firewall/d_nat/search_rule");
        let kea = report
            .checks
            .iter()
            .find(|c| c.tool == "opnsense.dhcp.reservation.list")
            .unwrap();
        assert_eq!(kea.access, Access::Unknown);
        assert_eq!(kea.error.as_deref(), Some("status 500"));
        assert_eq!(report.unknown, vec![kea.endpoint.clone()]);
        assert!(!report.missing.iter().any(|m| m == &kea.privilege));
        let json = plugin_toolkit::serde_json::to_string(&report).unwrap();
        assert!(!json.contains("hunter2-SECRET"));
    }

    #[test]
    fn alias_name_follows_opnsense_rules() {
        for ok in ["a", "_1", "_x9", "a_", "a__b", "Ab1", &"a".repeat(31)] {
            assert!(validate_alias_name(ok).is_ok(), "{ok:?}");
        }
        for bad in [
            "",
            "_",
            "__x",
            "1abc",
            "pia/../x",
            "pia port",
            "a-b",
            &"a".repeat(32),
        ] {
            assert!(
                matches!(
                    validate_alias_name(bad),
                    Err(OpnsenseError::InvalidArgument(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn host_override_row_parses() {
        let row: HostOverride = plugin_toolkit::serde_json::from_str(
            r#"{"uuid":"abc","enabled":"1","hostname":"gitea","domain":"example.com","rr":"A","server":"10.0.0.16","description":""}"#,
        )
        .unwrap();
        assert_eq!(row.uuid.as_deref(), Some("abc"));
        assert_eq!(row.hostname, "gitea");
        assert_eq!(row.server, "10.0.0.16");
    }

    #[test]
    fn handshake_report_flags_stale_and_missing_handshakes() {
        let rows = vec![
            json!({"type":"interface","ifname":"wg0"}),
            json!({"type":"peer","ifname":"wg0","name":"fresh","public-key":"a","endpoint":"10.0.0.2:51820","latest-handshake":990}),
            json!({"type":"peer","if":"wg1","name":"old","public-key":"b","latest-handshake":"100"}),
            json!({"type":"peer","ifname":"wg0","name":"never","public-key":"c","endpoint":"(none)","latest-handshake":0}),
        ];
        let r = handshake_report(&rows, 1000, 180);
        assert_eq!(r.peers.len(), 3);
        assert_eq!(r.stale_count, 2);
        assert!(!r.peers[0].stale);
        assert_eq!(r.peers[0].handshake_age_secs, Some(10));
        assert_eq!(r.peers[1].interface, "wg1");
        assert_eq!(r.peers[1].handshake_age_secs, Some(900));
        assert!(r.peers[1].stale);
        assert_eq!(r.peers[2].latest_handshake, None);
        assert_eq!(r.peers[2].endpoint, None);
        assert!(r.peers[2].stale);
    }

    #[test]
    fn handshake_report_skips_instance_name_in_ifname() {
        let rows = vec![json!({"type":"peer","ifname":"PIA_Vancouver","if":"wg4","name":"pia"})];
        assert_eq!(handshake_report(&rows, 1000, 180).peers[0].interface, "wg4");
    }

    #[test]
    fn netflow_health_reports_disabled_and_stopped() {
        let services = vec![
            json!({"id":"flowd","running":1}),
            json!({"id":"flowd_aggregate","running":0}),
        ];
        let h = netflow_health(&json!({"netflow":1,"local":"0"}), &services);
        assert!(h.capture_enabled);
        assert!(!h.local_collection_enabled);
        assert!(h.services[0].running);
        assert!(h.services[1].present && !h.services[1].running);
        assert!(!h.healthy);

        let running = vec![
            json!({"id":"flowd","running":"1"}),
            json!({"id":"flowd_aggregate","running":1}),
        ];
        assert!(netflow_health(&json!({"netflow":"1","local":1}), &running).healthy);
        let missing = netflow_health(&json!({"netflow":1,"local":1}), &[]);
        assert!(!missing.services[0].present);
        assert!(!missing.healthy);
    }
}
