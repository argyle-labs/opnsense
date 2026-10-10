//! OPNsense tool surface.
//!
//! Endpoint registry: `opnsense.{list, detail, create, update, delete}` —
//! generated wholesale by `#[endpoint_resource]` (row struct, db helpers, schema
//! fragment, args/output types, and the five `#[orca_tool]` fns).
//!
//! Hand-written tools over the `/api/<module>/<controller>/<command>` REST API:
//!   - `opnsense.status`                        Unbound resolver run state
//!   - `opnsense.reconfigure`                   apply staged Unbound / DHCP settings
//!   - `opnsense.unbound.hostoverride.list`     list Unbound host overrides
//!   - `opnsense.unbound.hostoverride.set`      idempotent upsert of an A/AAAA override
//!   - `opnsense.unbound.hostoverride.delete`   delete the override for (hostname, domain)
//!   - `opnsense.unbound.dot.list`              list Unbound DoT upstreams
//!   - `opnsense.unbound.dot.set`               idempotent upsert of a DoT upstream
//!   - `opnsense.unbound.dot.delete`            delete the DoT upstream for (server, domain)
//!   - `opnsense.dhcp.reservation.list`         list Kea DHCP reservations
//!   - `opnsense.dhcp.reservation.set`          idempotent upsert of a MAC->IP reservation
//!   - `opnsense.dhcp.reservation.delete`       delete the reservation for a MAC
//!   - `opnsense.pia.forwarded_port`            read the PIA forwarded port from its alias
//!   - `opnsense.pia.tunnel.status`             WireGuard handshake-age health of the PIA tunnel
//!   - `opnsense.pia.status`                    tunnel, port alias, gateways, kill switch, inbound NAT
//!   - `opnsense.pia.port.acquire`              get the PIA forwarded port + publish it (dry run default)
//!   - `opnsense.pia.rules.ensure`              create the kill-switch pair + inbound rdr (dry run default)
//!   - `opnsense.pia.gateways.converge`         disable stale PIA gateways, health-gated (dry run default)
//!   - `opnsense.pia.states.flush`               kill pf states for routed hosts (dry run default)
//!   - `opnsense.pia.guards`                     route-to, tunnel MTU, orphaned gateways, naming
//!   - `opnsense.pia.port.sync`                 write the forwarded port to its alias (dry run default)
//!   - `opnsense.pia.gateway.sync`              re-point the PIA gateway at server_vip (dry run default)
//!   - `opnsense.pia.failover`                  switch to the next PIA peer when stale (dry run default)
//!   - `opnsense.pia.regions`                   PIA regions + WireGuard servers from PIA's public list
//!   - `opnsense.pia.region.check`              the live PIA server's region, PF support, expected id
//!   - `opnsense.pia.rank`                      rank PIA regions by firewall-measured RTT/loss
//!   - `opnsense.pia.optimize`                  switch to a faster provisioned PIA peer (dry run default)
//!   - `opnsense.host.varlog`                   /var/log (RAM disk) headroom
//!   - `opnsense.insight.diagnose`              detect a corrupt Insight/NetFlow database
//!   - `opnsense.insight.bloat`                 NetFlow database growth risk (fs headroom, cache cardinality)
//!   - `opnsense.insight.repair`                flush the NetFlow databases + restart (dry run default)
//!
//! Every mutating verb needs the admin role (also for its dry run) and only
//! writes with `--execute`; without it the verb returns the plan. A `set` or
//! `delete` that changes something is followed by a `reconfigure` of the
//! owning module so the change takes effect. Imports flow through `plugin_toolkit::prelude::*`.

use plugin_toolkit::prelude::*;
use plugin_toolkit::reqwest;

use crate::authz::require_admin;
use crate::plan::{Action, ReconfigurePlan, WritePlan};
use crate::{
    Config, DotUpstream, HostOverride, Module, PiaForwardedPort, Reservation, ServiceState,
};

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.{list,detail,create,update,delete} — endpoint registry CRUD.
// ═══════════════════════════════════════════════════════════════════════════

// `routes` is a built-in column on every `#[endpoint_resource]` — an ordered
// fallback list (`--route kind=url`, repeatable, e.g. `--route lan=https://host`)
// resolved by `route::resolve_reachable`. Each entry's free-form `kind`
// (`fqdn` / `lan` / `tailscale`) doubles as the locality class the fewest-hop
// router consumes.
#[endpoint_resource(plugin = "opnsense")]
pub struct OpnsenseEndpoint {
    pub name: String,
    pub api_key: String,
    #[secret]
    pub api_secret: String,
    pub insecure: bool,
    pub enabled: bool,
}

// ── HTTP client helper ─────────────────────────────────────────────────────

/// Resolve a registered endpoint into a ready [`Config`]: the first reachable
/// base URL (`resolve_reachable` over the endpoint's `routes` fallback list)
/// plus the secure-first API secret.
pub(crate) async fn resolve_config(name: &str) -> Result<Config> {
    let row = endpoint_db::require(name)?;
    // Prefer the abstract secrets domain (`opnsense.<endpoint>.api_secret`),
    // falling back to a legacy plaintext column value only if the domain has none.
    let api_secret = plugin_toolkit::secrets::resolve_scoped(
        "opnsense",
        name,
        "api_secret",
        (!row.api_secret.is_empty()).then_some(row.api_secret.as_str()),
    )?;
    let base_url = route::resolve_reachable(name, &row.routes, row.insecure).await?;
    Ok(Config::new(base_url, row.api_key, api_secret).insecure(row.insecure))
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.status
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct EndpointArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
}

/// Read an OPNsense appliance's Unbound resolver run state.
#[orca_tool(domain = "opnsense", verb = "status", role = "any")]
async fn opnsense_status(args: EndpointArgs, _ctx: &ToolCtx) -> Result<ServiceState> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::status(&client, &cfg).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.reconfigure
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ReconfigureArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Module to apply: `unbound` (resolver) or `dhcp` (Kea DHCPv4).
    #[arg(long, value_enum)]
    pub module: Module,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Apply staged settings for a module so they
/// take effect. Dry run by default.
#[orca_tool(domain = "opnsense", verb = "reconfigure", data_mutation = true)]
async fn opnsense_reconfigure(args: ReconfigureArgs, ctx: &ToolCtx) -> Result<ReconfigurePlan> {
    require_admin(ctx)?;
    let mut plan = crate::plan::reconfigure_plan(args.module, args.execute);
    if args.execute {
        let cfg = resolve_config(&args.name).await?;
        let client = cfg.build_client()?;
        plan.result = Some(crate::reconfigure(&client, &cfg, args.module).await?);
    }
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.unbound.hostoverride.{list,set,delete}
// ═══════════════════════════════════════════════════════════════════════════

/// List every Unbound host override configured on an OPNsense appliance.
#[orca_tool(domain = "opnsense", verb = "unbound.hostoverride.list", role = "any")]
async fn opnsense_hostoverride_list(
    args: EndpointArgs,
    _ctx: &ToolCtx,
) -> Result<Vec<HostOverride>> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::list_host_overrides(&client, &cfg).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct HostOverrideArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Host part of the record (e.g. `gitea`).
    #[arg(long)]
    pub hostname: String,
    /// Domain part of the record (e.g. `example.com`).
    #[arg(long)]
    pub domain: String,
    /// The IP the name resolves to.
    #[arg(long)]
    pub server: String,
    /// Resource-record type (default `A`).
    #[arg(long, default_value = "A")]
    pub rr: String,
    /// Free-form description.
    #[arg(long, default_value = "")]
    pub description: String,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Point `hostname.domain` at `server`,
/// upserting the matching override in place, then reconfigure Unbound. An
/// unchanged override is left alone. Dry run by default.
#[orca_tool(
    domain = "opnsense",
    verb = "unbound.hostoverride.set",
    data_mutation = true
)]
async fn opnsense_hostoverride_set(
    args: HostOverrideArgs,
    ctx: &ToolCtx,
) -> Result<WritePlan<HostOverride>> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let desired = HostOverride {
        uuid: None,
        enabled: "1".to_string(),
        hostname: args.hostname.clone(),
        domain: args.domain.clone(),
        rr: args.rr.clone(),
        server: args.server.clone(),
        description: args.description.clone(),
    };
    let mut plan = crate::plan::host_override_set(&client, &cfg, desired, args.execute).await?;
    if !args.execute || plan.action == Action::Unchanged {
        return Ok(plan);
    }
    let record = crate::set_host_override(
        &client,
        &cfg,
        &args.hostname,
        &args.domain,
        &args.rr,
        &args.server,
        &args.description,
    )
    .await?;
    plan.desired = Some(record);
    plan.executed = true;
    crate::reconfigure(&client, &cfg, Module::Unbound).await?;
    Ok(plan)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct HostOverrideKeyArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Host part of the record (e.g. `gitea`).
    #[arg(long)]
    pub hostname: String,
    /// Domain part of the record (e.g. `example.com`).
    #[arg(long)]
    pub domain: String,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Delete the host override for
/// `(hostname, domain)`, then reconfigure Unbound. Dry run by default.
#[orca_tool(
    domain = "opnsense",
    verb = "unbound.hostoverride.delete",
    data_mutation = true
)]
async fn opnsense_hostoverride_delete(
    args: HostOverrideKeyArgs,
    ctx: &ToolCtx,
) -> Result<WritePlan<HostOverride>> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    hostoverride_delete(&client, &cfg, &args).await
}

async fn hostoverride_delete(
    client: &reqwest::Client,
    cfg: &Config,
    args: &HostOverrideKeyArgs,
) -> Result<WritePlan<HostOverride>> {
    let mut plan =
        crate::plan::host_override_delete(client, cfg, &args.hostname, &args.domain, args.execute)
            .await?;
    if !args.execute || plan.action == Action::Absent {
        return Ok(plan);
    }
    crate::delete_host_override(client, cfg, &args.hostname, &args.domain).await?;
    plan.executed = true;
    crate::reconfigure(client, cfg, Module::Unbound).await?;
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.unbound.dot.{list,set,delete}
// ═══════════════════════════════════════════════════════════════════════════

/// List every Unbound DNS-over-TLS upstream on an OPNsense appliance.
#[orca_tool(domain = "opnsense", verb = "unbound.dot.list", role = "any")]
async fn opnsense_dot_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<DotUpstream>> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::list_dot(&client, &cfg).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct DotArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Upstream resolver IP.
    #[arg(long)]
    pub server: String,
    /// Upstream port (853 for DoT).
    #[arg(long, default_value = "853")]
    pub port: String,
    /// Zone to forward (empty = forward everything).
    #[arg(long, default_value = "")]
    pub domain: String,
    /// TLS certificate name to validate (empty = opportunistic).
    #[arg(long, default_value = "")]
    pub verify: String,
    /// Free-form description.
    #[arg(long, default_value = "")]
    pub description: String,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Upsert a DoT upstream keyed on
/// `(server, domain)`, then reconfigure Unbound. An unchanged upstream is left
/// alone. Dry run by default.
#[orca_tool(domain = "opnsense", verb = "unbound.dot.set", data_mutation = true)]
async fn opnsense_dot_set(args: DotArgs, ctx: &ToolCtx) -> Result<WritePlan<DotUpstream>> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let desired = DotUpstream {
        uuid: None,
        enabled: "1".to_string(),
        domain: args.domain.clone(),
        server: args.server.clone(),
        port: args.port.clone(),
        verify: args.verify.clone(),
        description: args.description.clone(),
    };
    let mut plan = crate::plan::dot_set(&client, &cfg, desired, args.execute).await?;
    if !args.execute || plan.action == Action::Unchanged {
        return Ok(plan);
    }
    let record = crate::set_dot(
        &client,
        &cfg,
        &args.server,
        &args.port,
        &args.domain,
        &args.verify,
        &args.description,
    )
    .await?;
    plan.desired = Some(record);
    plan.executed = true;
    crate::reconfigure(&client, &cfg, Module::Unbound).await?;
    Ok(plan)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct DotKeyArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Upstream resolver IP.
    #[arg(long)]
    pub server: String,
    /// Zone the upstream forwards (empty = forward everything).
    #[arg(long, default_value = "")]
    pub domain: String,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Delete the DoT upstream for
/// `(server, domain)`, then reconfigure Unbound. Dry run by default.
#[orca_tool(domain = "opnsense", verb = "unbound.dot.delete", data_mutation = true)]
async fn opnsense_dot_delete(args: DotKeyArgs, ctx: &ToolCtx) -> Result<WritePlan<DotUpstream>> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    dot_delete(&client, &cfg, &args).await
}

async fn dot_delete(
    client: &reqwest::Client,
    cfg: &Config,
    args: &DotKeyArgs,
) -> Result<WritePlan<DotUpstream>> {
    let mut plan =
        crate::plan::dot_delete(client, cfg, &args.server, &args.domain, args.execute).await?;
    if !args.execute || plan.action == Action::Absent {
        return Ok(plan);
    }
    crate::delete_dot(client, cfg, &args.server, &args.domain).await?;
    plan.executed = true;
    crate::reconfigure(client, cfg, Module::Unbound).await?;
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.dhcp.reservation.{list,set,delete}
// ═══════════════════════════════════════════════════════════════════════════

/// List every Kea DHCPv4 reservation on an OPNsense appliance.
#[orca_tool(domain = "opnsense", verb = "dhcp.reservation.list", role = "any")]
async fn opnsense_reservation_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<Reservation>> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::list_reservations(&client, &cfg).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ReservationArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// UUID of the Kea subnet (from the subnet list) this reservation belongs to.
    #[arg(long)]
    pub subnet: String,
    /// The fixed IP to reserve.
    #[arg(long)]
    pub ip_address: String,
    /// The MAC address to reserve it for.
    #[arg(long)]
    pub hw_address: String,
    /// Optional hostname handed out with the lease.
    #[arg(long, default_value = "")]
    pub hostname: String,
    /// Free-form description.
    #[arg(long, default_value = "")]
    pub description: String,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Upsert a MAC->IP reservation keyed on the
/// MAC, then reconfigure Kea DHCP. An unchanged reservation is left alone. Dry
/// run by default.
#[orca_tool(
    domain = "opnsense",
    verb = "dhcp.reservation.set",
    data_mutation = true
)]
async fn opnsense_reservation_set(
    args: ReservationArgs,
    ctx: &ToolCtx,
) -> Result<WritePlan<Reservation>> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let desired = Reservation {
        uuid: None,
        subnet: args.subnet.clone(),
        ip_address: args.ip_address.clone(),
        hw_address: args.hw_address.clone(),
        hostname: args.hostname.clone(),
        description: args.description.clone(),
    };
    let mut plan = crate::plan::reservation_set(&client, &cfg, desired, args.execute).await?;
    if !args.execute || plan.action == Action::Unchanged {
        return Ok(plan);
    }
    let record = crate::set_reservation(
        &client,
        &cfg,
        &args.subnet,
        &args.ip_address,
        &args.hw_address,
        &args.hostname,
        &args.description,
    )
    .await?;
    plan.desired = Some(record);
    plan.executed = true;
    crate::reconfigure(&client, &cfg, Module::Dhcp).await?;
    Ok(plan)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ReservationKeyArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// The MAC address whose reservation to delete.
    #[arg(long)]
    pub hw_address: String,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Delete the reservation for a MAC, then
/// reconfigure Kea DHCP. Dry run by default.
#[orca_tool(
    domain = "opnsense",
    verb = "dhcp.reservation.delete",
    data_mutation = true
)]
async fn opnsense_reservation_delete(
    args: ReservationKeyArgs,
    ctx: &ToolCtx,
) -> Result<WritePlan<Reservation>> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    reservation_delete(&client, &cfg, &args).await
}

async fn reservation_delete(
    client: &reqwest::Client,
    cfg: &Config,
    args: &ReservationKeyArgs,
) -> Result<WritePlan<Reservation>> {
    let mut plan =
        crate::plan::reservation_delete(client, cfg, &args.hw_address, args.execute).await?;
    if !args.execute || plan.action == Action::Absent {
        return Ok(plan);
    }
    crate::delete_reservation(client, cfg, &args.hw_address).await?;
    plan.executed = true;
    crate::reconfigure(client, cfg, Module::Dhcp).await?;
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.forwarded_port
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct PiaForwardedPortArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Firewall alias holding the PIA forwarded port. Omit to discover the
    /// alias `PIAWireguard.py` maintains.
    #[arg(long)]
    #[serde(default)]
    pub alias: Option<String>,
}

/// Return the port the PIA firewall alias currently holds, as written by the PIA
/// WireGuard script. NOT verified against PIA: the value can be stale (the script
/// may not have run or may have failed); empty aliases error.
#[orca_tool(domain = "opnsense", verb = "pia.forwarded_port", role = "any")]
async fn opnsense_pia_forwarded_port(
    args: PiaForwardedPortArgs,
    _ctx: &ToolCtx,
) -> Result<PiaForwardedPort> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::pia_forwarded_port(&client, &cfg, args.alias.as_deref()).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.insight.diagnose
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct InsightDiagnoseArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Only crash lines from the last N seconds count as evidence.
    #[arg(long, default_value_t = 86_400)]
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
}

fn default_window_secs() -> u64 {
    86_400
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Detect the Insight aggregator crash loop caused by a corrupt NetFlow
/// database. Read-only; reports a verdict, the crash lines, and the remedy.
#[orca_tool(domain = "opnsense", verb = "insight.diagnose", role = "any")]
async fn opnsense_insight_diagnose(
    args: InsightDiagnoseArgs,
    _ctx: &ToolCtx,
) -> Result<crate::insight::InsightDiagnosis> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let log = crate::insight::LogSource::system_since(unix_now().saturating_sub(args.window_secs));
    Ok(crate::insight::diagnose(&client, &cfg, &log).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.tunnel.status
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct TunnelStatusArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// WireGuard instance name or interface (`wg4`). Omit to pick the single
    /// instance whose name contains `pia`.
    #[arg(long)]
    #[serde(default)]
    pub instance: Option<String>,
    /// A peer whose last handshake is older than this is stale.
    #[arg(long, default_value_t = crate::wireguard::DEFAULT_STALE_AFTER_SECS)]
    #[serde(default = "default_stale_after")]
    pub stale_after_secs: u64,
}

fn default_stale_after() -> u64 {
    crate::wireguard::DEFAULT_STALE_AFTER_SECS
}

/// Handshake-age health of the PIA WireGuard tunnel and each of its peers.
#[orca_tool(domain = "opnsense", verb = "pia.tunnel.status", role = "any")]
async fn opnsense_pia_tunnel_status(
    args: TunnelStatusArgs,
    _ctx: &ToolCtx,
) -> Result<crate::wireguard::TunnelHealth> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::wireguard::tunnel_health(
        &client,
        &cfg,
        args.instance.as_deref(),
        args.stale_after_secs,
    )
    .await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.status
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct PiaStatusArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub tunnel: TunnelStatusArgs,
    /// Forwarded-port alias. Omit to discover it.
    #[arg(long)]
    #[serde(default)]
    pub alias: Option<String>,
    /// PIA gateway name. Omit to pick the single enabled gateway named `*pia*`.
    #[arg(long)]
    #[serde(default)]
    pub gateway: Option<String>,
    /// The live PIA forwarded port (from `pia.port.acquire`), to compare with
    /// the alias.
    #[arg(long)]
    #[serde(default)]
    pub live_port: Option<u16>,
}

/// End-to-end PIA VPN status: tunnel handshake, forwarded-port alias, PIA
/// gateways, kill-switch rule pair and inbound port-forward. Read-only.
#[orca_tool(domain = "opnsense", verb = "pia.status", role = "any")]
async fn opnsense_pia_status(args: PiaStatusArgs, _ctx: &ToolCtx) -> Result<crate::pia::PiaStatus> {
    let cfg = resolve_config(&args.tunnel.name).await?;
    let client = cfg.build_client()?;
    let sel = crate::pia::PiaSelectors {
        instance: args.tunnel.instance,
        alias: args.alias,
        gateway: args.gateway,
        stale_after_secs: args.tunnel.stale_after_secs,
    };
    Ok(crate::pia::status_live(&client, &cfg, &sel, args.live_port).await)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.port.sync
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct PortSyncArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Forwarded-port alias. Omit to discover it.
    #[arg(long)]
    #[serde(default)]
    pub alias: Option<String>,
    /// The live PIA forwarded port to publish.
    #[arg(long)]
    pub port: u16,
    /// Apply the change. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Publish the PIA forwarded port to its port
/// alias and reconfigure aliases (which reloads the filter). Dry run by default.
#[orca_tool(domain = "opnsense", verb = "pia.port.sync", data_mutation = true)]
async fn opnsense_pia_port_sync(args: PortSyncArgs, ctx: &ToolCtx) -> Result<crate::pia::PortSync> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::pia::sync_port(
        &client,
        &cfg,
        args.alias.as_deref(),
        args.port,
        args.execute,
    )
    .await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.gateway.sync
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct GatewaySyncArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub tunnel: TunnelStatusArgs,
    /// PIA gateway name. Omit to pick the single enabled gateway named `*pia*`.
    #[arg(long)]
    #[serde(default)]
    pub gateway: Option<String>,
    /// The connected server's `server_vip`.
    #[arg(long)]
    pub address: String,
    /// Seconds to wait after reconfiguring before the health gate.
    #[arg(long, default_value_t = 30)]
    #[serde(default = "default_settle_secs")]
    pub settle_secs: u64,
    #[command(flatten)]
    #[serde(flatten)]
    pub flush: FlushArgs,
    /// Apply the change. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

fn default_settle_secs() -> u64 {
    30
}

/// [MUTATES STATE with --execute] Re-point the PIA gateway's far-gateway
/// address and reconfigure routes. If the tunnel or the gateway was healthy
/// before and is not after `--settle-secs`, or the reconfigure fails, the old
/// address is restored and the verb returns an error saying so. Dry run by
/// default.
#[orca_tool(domain = "opnsense", verb = "pia.gateway.sync", data_mutation = true)]
async fn opnsense_pia_gateway_sync(
    args: GatewaySyncArgs,
    ctx: &ToolCtx,
) -> Result<crate::pia::GatewaySync> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.tunnel.name).await?;
    let client = cfg.build_client()?;
    let sel = crate::pia::PiaSelectors {
        instance: args.tunnel.instance,
        alias: None,
        gateway: args.gateway,
        stale_after_secs: args.tunnel.stale_after_secs,
    };
    let hosts = crate::states::parse_hosts(&args.flush.flush_hosts)?;
    let mut plan = crate::pia::sync_gateway(
        &client,
        &cfg,
        &sel,
        &args.address,
        std::time::Duration::from_secs(args.settle_secs.min(600)),
        args.execute,
    )
    .await?;
    if !plan.in_sync {
        plan.steps.extend(crate::states::steps(&hosts));
        if plan.executed {
            plan.states_flushed = crate::states::flush(&client, &cfg, &hosts).await;
        }
    }
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.failover
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct FailoverArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub tunnel: TunnelStatusArgs,
    /// Peer names in failover order (repeatable). Omit to use every peer on the
    /// instance, sorted by name.
    #[arg(long = "peer")]
    #[serde(default)]
    pub peers: Vec<String>,
    /// Seconds to wait after switching before reading tunnel health again.
    #[arg(long, default_value_t = 30)]
    #[serde(default = "default_settle_secs")]
    pub settle_secs: u64,
    #[command(flatten)]
    #[serde(flatten)]
    pub flush: FlushArgs,
    /// Apply the switch. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] When the PIA tunnel has no fresh handshake,
/// enable the next pre-provisioned peer, disable the current one, and
/// reconfigure WireGuard. Dry run by default; never switches a healthy tunnel.
#[orca_tool(domain = "opnsense", verb = "pia.failover", data_mutation = true)]
async fn opnsense_pia_failover(
    args: FailoverArgs,
    ctx: &ToolCtx,
) -> Result<crate::failover::FailoverPlan> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.tunnel.name).await?;
    let client = cfg.build_client()?;
    let hosts = crate::states::parse_hosts(&args.flush.flush_hosts)?;
    let mut plan = crate::failover::failover(
        &client,
        &cfg,
        args.tunnel.instance.as_deref(),
        &args.peers,
        args.tunnel.stale_after_secs,
        std::time::Duration::from_secs(args.settle_secs.min(600)),
        args.execute,
    )
    .await?;
    if plan.switch_to.is_some() {
        plan.steps.extend(crate::states::steps(&hosts));
        if plan.executed {
            plan.states_flushed = crate::states::flush(&client, &cfg, &hosts).await;
        }
    }
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.regions
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RegionsArgs {
    /// Include regions without port forwarding.
    #[arg(long)]
    #[serde(default)]
    pub all: bool,
}

/// List online PIA regions with WireGuard servers (port-forward capable only,
/// unless `--all`), from PIA's public server list.
#[orca_tool(domain = "opnsense", verb = "pia.regions", role = "any")]
async fn opnsense_pia_regions(
    args: RegionsArgs,
    _ctx: &ToolCtx,
) -> Result<Vec<crate::pia_servers::PiaRegion>> {
    let client = plugin_toolkit::api_client::ApiClientBuilder::new()
        .build()
        .map_err(|e| anyhow!("client build: {e}"))?;
    Ok(crate::pia_servers::fetch(&client, !args.all).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.rank
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RankArgs {
    /// Registered opnsense endpoint name (the probes run on it).
    #[arg(long)]
    pub name: String,
    /// Region ids to probe (repeatable). Omit for every port-forward region.
    #[arg(long = "region")]
    #[serde(default)]
    pub regions: Vec<String>,
    /// Ping window per target, in seconds.
    #[arg(long, default_value_t = 5)]
    #[serde(default = "default_probe_secs")]
    pub probe_secs: u64,
    /// Allowed country codes (repeatable, e.g. CA, MX). Omit for any country.
    #[arg(long = "country")]
    #[serde(default)]
    pub countries: Vec<String>,
}

fn default_probe_secs() -> u64 {
    crate::rank::Thresholds::default().probe_secs
}

/// Rank PIA port-forward regions by expected throughput (1/RTT, scaled by
/// loss), measured with ping jobs on the firewall. Changes no configuration;
/// the transient ping jobs are removed afterwards.
// Creates (and removes) transient ping jobs on the firewall.
#[orca_tool(domain = "opnsense", verb = "pia.rank", role = "admin")]
async fn opnsense_pia_rank(args: RankArgs, ctx: &ToolCtx) -> Result<Vec<crate::rank::Ranked>> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let public = plugin_toolkit::api_client::ApiClientBuilder::new()
        .build()
        .map_err(|e| anyhow!("client build: {e}"))?;
    let policy = crate::pia_servers::CountryPolicy::new(&args.countries)?;
    let mut regions = crate::pia_servers::fetch(&public, true).await?;
    regions.retain(|r| policy.permits(&r.country));
    let th = crate::rank::Thresholds {
        probe_secs: args.probe_secs,
        ..Default::default()
    };
    Ok(crate::rank::rank(&client, &cfg, &regions, &args.regions, &th).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.optimize
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct OptimizeArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// WireGuard instance name or interface. Omit to pick the `*pia*` instance.
    #[arg(long)]
    #[serde(default)]
    pub instance: Option<String>,
    /// Candidate peer names (repeatable). Omit for every peer on the instance.
    #[arg(long = "peer")]
    #[serde(default)]
    pub peers: Vec<String>,
    /// Switch when the active server scores below this fraction of the best.
    #[arg(long, default_value_t = 0.5)]
    #[serde(default = "default_ratio")]
    pub switch_ratio: f64,
    /// Consecutive below-ratio rounds required to switch.
    #[arg(long, default_value_t = 3)]
    #[serde(default = "default_consecutive")]
    pub consecutive: u32,
    /// Ping window per round, in seconds.
    #[arg(long, default_value_t = 5)]
    #[serde(default = "default_probe_secs")]
    pub probe_secs: u64,
    /// Pause between rounds, in seconds.
    #[arg(long, default_value_t = 60)]
    #[serde(default = "default_interval_secs")]
    pub interval_secs: u64,
    /// Minimum seconds between switches on this instance; the last switch
    /// is recorded on the orca host.
    #[arg(long, default_value_t = DEFAULT_MIN_DWELL_SECS)]
    #[serde(default = "default_min_dwell_secs")]
    pub min_dwell_secs: u64,
    /// Allowed country codes (repeatable, e.g. CA, MX). Candidate peers whose
    /// server is elsewhere, or missing from PIA's list, are left out.
    #[arg(long = "country")]
    #[serde(default)]
    pub countries: Vec<String>,
    /// Seconds to wait after switching before the handshake check that may
    /// revert the switch.
    #[arg(long, default_value_t = 30)]
    #[serde(default = "default_settle_secs")]
    pub settle_secs: u64,
    #[command(flatten)]
    #[serde(flatten)]
    pub flush: FlushArgs,
    /// Apply the switch. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

const DEFAULT_MIN_DWELL_SECS: u64 = 1800;

fn default_min_dwell_secs() -> u64 {
    DEFAULT_MIN_DWELL_SECS
}

fn default_ratio() -> f64 {
    crate::rank::Thresholds::default().switch_ratio
}
fn default_consecutive() -> u32 {
    crate::rank::Thresholds::default().consecutive
}
fn default_interval_secs() -> u64 {
    crate::rank::Thresholds::default().interval_secs
}

/// [MUTATES STATE with --execute] Probe the active PIA server and the other
/// provisioned peers from the firewall; switch to the best peer only after the
/// active one scores below `switch_ratio` of the same best peer for
/// `consecutive` rounds, and revert if the tunnel is stale afterwards. Dry run
/// by default.
#[orca_tool(domain = "opnsense", verb = "pia.optimize", data_mutation = true)]
async fn opnsense_pia_optimize(
    args: OptimizeArgs,
    ctx: &ToolCtx,
) -> Result<crate::optimize::OptimizePlan> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let th = crate::rank::Thresholds {
        switch_ratio: args.switch_ratio,
        consecutive: args.consecutive,
        probe_secs: args.probe_secs,
        interval_secs: args.interval_secs,
        ..Default::default()
    };
    let hosts = crate::states::parse_hosts(&args.flush.flush_hosts)?;
    let dwell_path = crate::dwell::state_path();
    let now = crate::dwell::now_secs();
    let last_age = |inst: &str| {
        dwell_path
            .as_deref()
            .and_then(|p| crate::dwell::age_secs(p, &args.name, inst, now))
    };
    let policy = crate::pia_servers::CountryPolicy::new(&args.countries)?;
    let allowed = if policy.is_open() {
        None
    } else {
        let public = plugin_toolkit::api_client::ApiClientBuilder::new()
            .build()
            .map_err(|e| anyhow!("client build: {e}"))?;
        policy.allowed_ips(&crate::pia_servers::fetch(&public, false).await?)
    };
    let mut plan = crate::optimize::optimize(
        &client,
        &cfg,
        crate::optimize::Selection {
            instance: args.instance.as_deref(),
            peers: &args.peers,
            allowed_ips: allowed.as_deref(),
            since_last_switch: Some(&last_age),
            min_dwell_secs: args.min_dwell_secs,
        },
        &th,
        std::time::Duration::from_secs(args.settle_secs.min(600)),
        args.execute,
    )
    .await?;
    // A revert is a route change too, so states are flushed either way.
    if plan.switch_to.is_some() {
        plan.steps.extend(crate::states::steps(&hosts));
        if plan.executed {
            plan.states_flushed = crate::states::flush(&client, &cfg, &hosts).await;
        }
    }
    if plan.executed
        && let Some(p) = &dwell_path
        && let Err(e) =
            crate::dwell::record(p, &args.name, &plan.instance, crate::dwell::now_secs())
    {
        plan.reason
            .push_str(&format!("; switch time not recorded: {e}"));
    }
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.insight.repair
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct InsightRepairArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub diagnose: InsightDiagnoseArgs,
    /// `restart` (default): targeted per-database check and repair by the
    /// aggregator's startup; `flush`: delete every NetFlow database.
    #[arg(long, value_enum, default_value_t = crate::insight::RepairMode::Restart)]
    #[serde(default)]
    pub mode: crate::insight::RepairMode,
    /// Seconds to wait after the restart before reading its results.
    #[arg(long, default_value_t = 30)]
    #[serde(default = "default_settle_secs")]
    pub settle_secs: u64,
    /// Apply the repair. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
    /// Repair even when the diagnosis is not `corrupt`.
    #[arg(long)]
    #[serde(default)]
    pub force: bool,
}

/// [MUTATES STATE with --execute] Repair a corrupt Insight database. Default
/// `--mode restart` restarts the aggregator, whose startup integrity check
/// rebuilds malformed databases and quarantines unreadable ones, and reports
/// what it did per database; `--mode flush` deletes all Insight history.
/// Dry run by default; acts only on a `corrupt` diagnosis unless `--force`.
#[orca_tool(domain = "opnsense", verb = "insight.repair", data_mutation = true)]
async fn opnsense_insight_repair(
    args: InsightRepairArgs,
    ctx: &ToolCtx,
) -> Result<crate::insight::InsightRepair> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.diagnose.name).await?;
    let client = cfg.build_client()?;
    let log = crate::insight::LogSource::system_since(
        unix_now().saturating_sub(args.diagnose.window_secs),
    );
    Ok(crate::insight::repair(
        &client,
        &cfg,
        &log,
        args.mode,
        std::time::Duration::from_secs(args.settle_secs.min(600)),
        args.execute,
        args.force,
    )
    .await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.host.varlog
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct VarLogArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Usage percent that warns.
    #[arg(long, default_value_t = crate::host::DEFAULT_WARN_PCT)]
    #[serde(default = "default_warn_pct")]
    pub warn_pct: u8,
    /// Usage percent that is critical.
    #[arg(long, default_value_t = crate::host::DEFAULT_CRIT_PCT)]
    #[serde(default = "default_crit_pct")]
    pub crit_pct: u8,
}

fn default_warn_pct() -> u8 {
    crate::host::DEFAULT_WARN_PCT
}
fn default_crit_pct() -> u8 {
    crate::host::DEFAULT_CRIT_PCT
}

/// Headroom of the filesystem holding `/var/log` (a tmpfs with "Use RAM
/// disks"); a full one breaks logging system-wide. Read-only.
#[orca_tool(domain = "opnsense", verb = "host.varlog", role = "any")]
async fn opnsense_host_varlog(
    args: VarLogArgs,
    _ctx: &ToolCtx,
) -> Result<crate::host::VarLogCheck> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::host::varlog(&client, &cfg, args.warn_pct, args.crit_pct).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.insight.bloat
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct InsightBloatArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Distinct addresses in one interface's flow cache that count as high.
    #[arg(long, default_value_t = crate::insight::DEFAULT_MAX_CACHE_ADDRESSES)]
    #[serde(default = "default_max_cache_addresses")]
    pub max_addresses: u64,
}

fn default_max_cache_addresses() -> u64 {
    crate::insight::DEFAULT_MAX_CACHE_ADDRESSES
}

/// NetFlow database growth risk: headroom of the filesystem holding
/// `/var/netflow` and flow-cache address cardinality per interface.
/// Per-database sizes are not exposed by the API. Read-only.
#[orca_tool(domain = "opnsense", verb = "insight.bloat", role = "any")]
async fn opnsense_insight_bloat(
    args: InsightBloatArgs,
    _ctx: &ToolCtx,
) -> Result<crate::insight::BloatCheck> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::insight::bloat(
        &client,
        &cfg,
        args.max_addresses,
        crate::host::DEFAULT_WARN_PCT,
        crate::host::DEFAULT_CRIT_PCT,
    )
    .await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.region.check
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RegionCheckArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// WireGuard instance name or interface. Omit to pick the `*pia*` instance.
    #[arg(long)]
    #[serde(default)]
    pub instance: Option<String>,
    /// Region id the tunnel should be on (e.g. `ca` for Montreal).
    #[arg(long)]
    #[serde(default)]
    pub expect_region: Option<String>,
}

/// Map each enabled PIA peer's server to its region in PIA's server list and
/// check it is online, port-forward capable and (optionally) the expected
/// region. Read-only.
#[orca_tool(domain = "opnsense", verb = "pia.region.check", role = "any")]
async fn opnsense_pia_region_check(
    args: RegionCheckArgs,
    _ctx: &ToolCtx,
) -> Result<Vec<crate::pia_servers::RegionCheck>> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let public = plugin_toolkit::api_client::ApiClientBuilder::new()
        .build()
        .map_err(|e| anyhow!("client build: {e}"))?;
    let regions = crate::pia_servers::fetch(&public, false).await?;
    Ok(crate::pia::region_checks(
        &client,
        &cfg,
        &regions,
        args.instance.as_deref(),
        args.expect_region.as_deref(),
    )
    .await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.port.acquire
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct PortAcquireArgs {
    /// Registered opnsense endpoint name. PIA credentials are read from the
    /// secrets `opnsense.<name>.pia_username` / `opnsense.<name>.pia_password`.
    #[arg(long)]
    pub name: String,
    /// Forwarded-port alias. Omit to discover it.
    #[arg(long)]
    #[serde(default)]
    pub alias: Option<String>,
    /// PIA gateway name. Omit to pick the single enabled gateway named `*pia*`.
    #[arg(long)]
    #[serde(default)]
    pub gateway: Option<String>,
    /// Required: PIA's port-forward API presents a private-CA certificate the
    /// http capability cannot pin, so it is called without TLS verification.
    #[arg(long)]
    #[serde(default)]
    pub allow_unverified_pia_tls: bool,
    /// Bind the port and write the alias. Without it the verb only reserves
    /// the port at PIA and reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Acquire the PIA forwarded port
/// (token, getSignature, bindPort against the connected server's tunnel
/// gateway) and publish it to the port alias. Must run from an orca host that
/// is routed out the PIA tunnel. Dry run by default.
#[orca_tool(domain = "opnsense", verb = "pia.port.acquire", data_mutation = true)]
async fn opnsense_pia_port_acquire(
    args: PortAcquireArgs,
    ctx: &ToolCtx,
) -> Result<crate::pia_pf::PfAcquire> {
    require_admin(ctx)?;
    if !args.allow_unverified_pia_tls {
        bail!(
            "PIA's port-forward API uses a private CA that cannot be pinned here; \
             pass --allow-unverified-pia-tls to call it without TLS verification"
        );
    }
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let creds = crate::pia_pf::PiaCreds {
        username: plugin_toolkit::secrets::resolve_scoped(
            "opnsense",
            &args.name,
            "pia_username",
            None,
        )?,
        password: plugin_toolkit::secrets::resolve_scoped(
            "opnsense",
            &args.name,
            "pia_password",
            None,
        )?,
    };
    let public = plugin_toolkit::api_client::ApiClientBuilder::new()
        .build()
        .map_err(|e| anyhow!("client build: {e}"))?;
    let pf = plugin_toolkit::api_client::ApiClientBuilder::new()
        .insecure(true)
        .build()
        .map_err(|e| anyhow!("client build: {e}"))?;
    let sel = crate::pia::PiaSelectors {
        alias: args.alias,
        gateway: args.gateway,
        ..Default::default()
    };
    Ok(crate::pia_pf::acquire(&client, &cfg, &public, &pf, &creds, &sel, args.execute).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.rules.ensure
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct RulesEnsureArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// PIA gateway name. Omit to pick the single enabled gateway named `*pia*`.
    #[arg(long)]
    #[serde(default)]
    pub gateway: Option<String>,
    /// Source alias/network of the policy-routed hosts (e.g. `vpn_hosts`).
    #[arg(long)]
    pub source: String,
    /// Interface those hosts sit on (e.g. `lan`).
    #[arg(long)]
    pub interface: String,
    /// Create the pass-via-PIA rule when no MVC one exists (it may be a
    /// legacy rule the API cannot see).
    #[arg(long)]
    #[serde(default)]
    pub create_pass: bool,
    /// Position of a created pass rule; the block goes right after it.
    #[arg(long)]
    #[serde(default)]
    pub sequence: Option<u32>,
    /// WireGuard interface identifier for the inbound forward (e.g. `opt4`).
    /// Omit to skip the forward.
    #[arg(long)]
    #[serde(default)]
    pub wg_interface: Option<String>,
    /// Port alias carrying the PIA forwarded port.
    #[arg(long, default_value = "")]
    #[serde(default)]
    pub port_alias: String,
    /// Host the forwarded port goes to.
    #[arg(long, default_value = "")]
    #[serde(default)]
    pub target: String,
    /// Listen port on that host.
    #[arg(long, default_value_t = 0)]
    #[serde(default)]
    pub local_port: u16,
    /// Create the rules. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Ensure the PIA kill switch (pass via the PIA
/// gateway, quick block right below) and the inbound forward of the PIA port
/// exist as MVC rules; added rules are verified and deleted again if they do
/// not check out. Dry run by default.
#[orca_tool(domain = "opnsense", verb = "pia.rules.ensure", data_mutation = true)]
async fn opnsense_pia_rules_ensure(
    args: RulesEnsureArgs,
    ctx: &ToolCtx,
) -> Result<crate::rules::RulesPlan> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let spec = crate::rules::RulesSpec {
        gateway: args.gateway,
        source: args.source,
        interface: args.interface,
        create_pass: args.create_pass,
        sequence: args.sequence,
        wg_interface: args.wg_interface,
        port_alias: args.port_alias,
        target: args.target,
        local_port: args.local_port,
    };
    Ok(crate::rules::ensure(&client, &cfg, &spec, args.execute).await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.gateways.converge
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct ConvergeArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub tunnel: TunnelStatusArgs,
    /// The live PIA gateway. Needed whenever more than one is enabled.
    #[arg(long)]
    #[serde(default)]
    pub gateway: Option<String>,
    /// Seconds to wait after reconfiguring before the health gate.
    #[arg(long, default_value_t = 30)]
    #[serde(default = "default_settle_secs")]
    pub settle_secs: u64,
    /// Apply. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

/// [MUTATES STATE with --execute] Disable enabled-but-down PIA gateways other
/// than the live one in one routes reconfigure; re-enable them all if the
/// live gateway or tunnel regresses. Never deletes. Dry run by default.
#[orca_tool(
    domain = "opnsense",
    verb = "pia.gateways.converge",
    data_mutation = true
)]
async fn opnsense_pia_gateways_converge(
    args: ConvergeArgs,
    ctx: &ToolCtx,
) -> Result<crate::converge::ConvergePlan> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.tunnel.name).await?;
    let client = cfg.build_client()?;
    let sel = crate::pia::PiaSelectors {
        instance: args.tunnel.instance,
        alias: None,
        gateway: args.gateway,
        stale_after_secs: args.tunnel.stale_after_secs,
    };
    Ok(crate::converge::converge(
        &client,
        &cfg,
        &sel,
        std::time::Duration::from_secs(args.settle_secs.min(600)),
        args.execute,
    )
    .await?)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.states.flush
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct FlushArgs {
    /// Host routed through the tunnel whose pf states are killed after a
    /// gateway or peer change (repeatable, IP addresses).
    #[arg(long = "flush-host")]
    #[serde(default)]
    pub flush_hosts: Vec<String>,
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct StatesFlushArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    #[command(flatten)]
    #[serde(flatten)]
    pub flush: FlushArgs,
    /// Kill the states. Without it the verb only reports the plan.
    #[arg(long)]
    #[serde(default)]
    pub execute: bool,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct StatesFlushPlan {
    pub steps: Vec<String>,
    pub dry_run: bool,
    pub results: Vec<crate::states::FlushResult>,
}

/// [MUTATES STATE with --execute] Kill pf states involving each
/// `--flush-host` (`pfctl -k`), so routed hosts pick up the current gateway.
/// pia.gateway.sync, pia.failover and pia.optimize do this themselves after a
/// change when given `--flush-host`. Dry run by default.
#[orca_tool(domain = "opnsense", verb = "pia.states.flush", data_mutation = true)]
async fn opnsense_pia_states_flush(
    args: StatesFlushArgs,
    ctx: &ToolCtx,
) -> Result<StatesFlushPlan> {
    require_admin(ctx)?;
    let hosts = crate::states::parse_hosts(&args.flush.flush_hosts)?;
    if hosts.is_empty() {
        return Err(anyhow!("at least one --flush-host is required"));
    }
    let mut plan = StatesFlushPlan {
        steps: crate::states::steps(&hosts),
        dry_run: !args.execute,
        results: Vec::new(),
    };
    if args.execute {
        let cfg = resolve_config(&args.name).await?;
        let client = cfg.build_client()?;
        plan.results = crate::states::flush(&client, &cfg, &hosts).await;
    }
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.pia.guards
// ═══════════════════════════════════════════════════════════════════════════

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct GuardsArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub tunnel: TunnelStatusArgs,
    /// The live PIA gateway. Omit to pick the single enabled `*pia*` gateway.
    #[arg(long)]
    #[serde(default)]
    pub gateway: Option<String>,
}

/// Check the PIA routing guards: enabled rules route via the live PIA
/// gateway (not a stale or missing one), the tunnel MTU is at most 1420, no
/// PIA gateway points at a missing interface, and names match the live
/// region. MSS is reported as unverifiable over REST. Read-only.
#[orca_tool(domain = "opnsense", verb = "pia.guards", role = "any")]
async fn opnsense_pia_guards(args: GuardsArgs, _ctx: &ToolCtx) -> Result<crate::guards::Guards> {
    let cfg = resolve_config(&args.tunnel.name).await?;
    let client = cfg.build_client()?;
    let sel = crate::pia::PiaSelectors {
        instance: args.tunnel.instance,
        alias: None,
        gateway: args.gateway,
        stale_after_secs: args.tunnel.stale_after_secs,
    };
    Ok(crate::guards::check(&client, &cfg, &sel).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::contract::CallerIdentity;
    use plugin_toolkit::contract::config::{Config as OrcaConfig, Model, Ports};
    use std::sync::Arc;

    fn ctx(role: Option<&str>) -> ToolCtx {
        let cfg = OrcaConfig {
            anthropic_api_key: None,
            lmstudio_url: String::new(),
            ollama_url: String::new(),
            default_model: Model::parse("test"),
            app_dir: "/nonexistent".into(),
            memory_root: "/nonexistent".into(),
            db_path: "/nonexistent".into(),
            ports: Ports {
                http: 0,
                https: 0,
                mesh: 0,
            },
        };
        let c = ToolCtx::new(Arc::new(cfg));
        match role {
            Some(r) => c.with_auth(CallerIdentity {
                user_id: "u".into(),
                username: "u".into(),
                role: r.into(),
                can_mutate: true,
            }),
            None => c,
        }
    }

    fn refused<T: std::fmt::Debug>(r: Result<T>) {
        let e = r.unwrap_err().to_string();
        assert!(e.contains("admin") && e.contains("dry run"), "{e}");
    }

    /// Every mutating verb refuses non-admin callers before reading anything,
    /// dry run included (no endpoint is registered, so reaching the lookup
    /// would fail differently).
    #[test]
    fn mutating_verbs_refuse_non_admins_even_for_a_dry_run() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for role in [Some("read"), None] {
            let c = ctx(role);
            let n = || "fw".to_string();
            rt.block_on(async {
                refused(
                    opnsense_reconfigure(
                        ReconfigureArgs {
                            name: n(),
                            module: Module::Unbound,
                            execute: false,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_hostoverride_set(
                        HostOverrideArgs {
                            name: n(),
                            hostname: "h".into(),
                            domain: "d".into(),
                            server: "10.0.0.5".into(),
                            rr: "A".into(),
                            description: String::new(),
                            execute: false,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_hostoverride_delete(
                        HostOverrideKeyArgs {
                            name: n(),
                            hostname: "h".into(),
                            domain: "d".into(),
                            execute: false,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_dot_set(
                        DotArgs {
                            name: n(),
                            server: "9.9.9.9".into(),
                            port: "853".into(),
                            domain: String::new(),
                            verify: String::new(),
                            description: String::new(),
                            execute: false,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_dot_delete(
                        DotKeyArgs {
                            name: n(),
                            server: "9.9.9.9".into(),
                            domain: String::new(),
                            execute: false,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_reservation_set(
                        ReservationArgs {
                            name: n(),
                            subnet: "s".into(),
                            ip_address: "10.0.0.7".into(),
                            hw_address: "aa:bb:cc:dd:ee:ff".into(),
                            hostname: String::new(),
                            description: String::new(),
                            execute: false,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_reservation_delete(
                        ReservationKeyArgs {
                            name: n(),
                            hw_address: "aa:bb:cc:dd:ee:ff".into(),
                            execute: false,
                        },
                        &c,
                    )
                    .await,
                );
            });
        }
    }

    /// Run `f` against a sink that answers every GET with an empty search and
    /// panics on any write.
    fn get_only<T>(
        f: impl FnOnce(
            reqwest::Client,
            Config,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = T>>>,
    ) -> T {
        use plugin_toolkit::abi::{HttpRequest, HttpResponse};
        let sink = Box::new(|cap: &str, op: &str| {
            assert_eq!(cap, "http.request");
            let req: HttpRequest = plugin_toolkit::serde_json::from_str(op).unwrap();
            assert_eq!(
                req.method, "GET",
                "absent delete must not write: {}",
                req.url
            );
            Ok::<String, String>(
                plugin_toolkit::serde_json::to_string(&HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: br#"{"rows":[]}"#.to_vec(),
                })
                .unwrap(),
            )
        });
        let cfg = Config::new("https://10.0.0.1", "k", "s").insecure(true);
        plugin_toolkit::capsink::with_cap_sink(sink, || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let client = cfg.build_client().unwrap();
            rt.block_on(f(client, cfg))
        })
    }

    fn absent_noop<T>(plan: Result<WritePlan<T>>) {
        let plan = plan.unwrap();
        assert_eq!(plan.action, Action::Absent);
        assert!(!plan.executed);
    }

    #[test]
    fn hostoverride_delete_execute_on_absent_is_a_noop() {
        absent_noop(get_only(|c, cfg| {
            Box::pin(async move {
                let args = HostOverrideKeyArgs {
                    name: "fw".into(),
                    hostname: "h".into(),
                    domain: "d".into(),
                    execute: true,
                };
                hostoverride_delete(&c, &cfg, &args).await
            })
        }));
    }

    #[test]
    fn dot_delete_execute_on_absent_is_a_noop() {
        absent_noop(get_only(|c, cfg| {
            Box::pin(async move {
                let args = DotKeyArgs {
                    name: "fw".into(),
                    server: "9.9.9.9".into(),
                    domain: String::new(),
                    execute: true,
                };
                dot_delete(&c, &cfg, &args).await
            })
        }));
    }

    #[test]
    fn reservation_delete_execute_on_absent_is_a_noop() {
        absent_noop(get_only(|c, cfg| {
            Box::pin(async move {
                let args = ReservationKeyArgs {
                    name: "fw".into(),
                    hw_address: "aa:bb:cc:dd:ee:ff".into(),
                    execute: true,
                };
                reservation_delete(&c, &cfg, &args).await
            })
        }));
    }
}
