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
//!   - `opnsense.wireguard.handshakes`          per-peer handshake age, flagging stale tunnels
//!   - `opnsense.netflow.health`                NetFlow capture/collection + flowd service state
//!   - `opnsense.netflow.repair`                re-enable collection and restart stopped flowd services
//!   - `opnsense.vpn.health`                    per-tunnel handshake, gateway monitor, and the LAN hosts each tunnel carries
//!   - `opnsense.vpn.heal`                      reconfigure/bounce a stale tunnel, then fall back to the PIAWireguard cron job
//!   - `opnsense.privileges`                    probe each tool's endpoint and report missing OPNsense privileges
//!   - `opnsense.nat.forward.list`              list destination NAT port forwards
//!   - `opnsense.nat.forward.set`               upsert a port forward by description; undoes the write on a failed apply/health check
//!   - `opnsense.nat.forward.delete`            delete a port forward by description; undoes the write on a failed apply/health check
//!   - `opnsense.interface_list`                every interface and VLAN: device, identifier, VLAN tag/parent, IPv4, up/down
//!   - `opnsense.alias_list`                    list firewall aliases
//!   - `opnsense.alias_set`                     upsert/rename a firewall alias by name; undoes the write on a failed reconfigure/health check
//!   - `opnsense.filter_rule_list`              list MVC filter rules
//!   - `opnsense.filter_rule_set`               edit a filter rule by uuid under an OPNsense savepoint that auto-reverts on failure
//!
//! Every mutating verb needs the admin role (also for its dry run) and is
//! execute-gated: it applies unless the caller passes `dryRun`. A `set` or
//! `delete` that changes something is followed by a `reconfigure` of the
//! owning module so the change takes effect. Imports flow through `plugin_toolkit::prelude::*`.

use plugin_toolkit::prelude::*;
use plugin_toolkit::reqwest;

use crate::authz::require_admin;
use crate::firewall::{
    Alias, AliasSpec, AliasType, AliasWritePlan, FilterRuleChange, FilterRuleWritePlan,
    FirewallRule, InterfaceReport,
};
use crate::nat::{FilterRule, NatProtocol, NatWritePlan, PortForward, WriteOptions};
use crate::plan::{Action, ReconfigurePlan, WritePlan};
use crate::vpn::{VpnHealReport, VpnHealth};
use crate::{
    Config, DotUpstream, HostOverride, Module, NetflowHealth, NetflowRepair, PiaForwardedPort,
    PrivilegeReport, Reservation, ServiceState, WireguardHandshakeReport,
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
    #[secret]
    pub api_key: String,
    #[secret]
    pub api_secret: String,
    pub insecure: bool,
    pub enabled: bool,
    pub management_ports: Option<String>,
}

// ── HTTP client helper ─────────────────────────────────────────────────────

/// Resolve a registered endpoint into a ready [`Config`]: the first reachable
/// base URL (`resolve_reachable` over the endpoint's `routes` fallback list)
/// plus the API key and secret from the secrets store.
pub(crate) async fn resolve_config(name: &str) -> Result<Config> {
    let row = endpoint_db::require(name)?;
    let api_key = plugin_toolkit::secrets::resolve_scoped("opnsense", name, "api_key")?;
    let api_secret = plugin_toolkit::secrets::resolve_scoped("opnsense", name, "api_secret")?;
    let base_url = route::resolve_reachable(name, &row.routes, row.insecure).await?;
    Ok(Config {
        base_url,
        api_key,
        api_secret,
        insecure: row.insecure,
    })
}

fn endpoint_management_ports(name: &str) -> Result<Vec<u16>> {
    let row = endpoint_db::require(name)?;
    Ok(crate::nat::parse_management_ports(
        row.management_ports.as_deref(),
    )?)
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

#[orca_tool(
    id = "01a267d5-2d48-72ac-a0c0-79a007f2e0d1",
    domain = "opnsense",
    verb = "status",
    role = "any",
    description = "Read an OPNsense appliance's Unbound resolver run state."
)]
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
}

#[orca_tool(
    id = "01a267d5-2d48-7aff-9eeb-96c848dd656c",
    description = "[MUTATES STATE] Apply staged settings for a module so they take effect. `dryRun` previews.",
    domain = "opnsense",
    verb = "reconfigure",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn opnsense_reconfigure(args: ReconfigureArgs, ctx: &ToolCtx) -> Result<ReconfigurePlan> {
    require_admin(ctx)?;
    let mut plan = crate::plan::reconfigure_plan(args.module);
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    plan.result = Some(crate::reconfigure(&client, &cfg, args.module).await?);
    Ok(plan)
}

// ═══════════════════════════════════════════════════════════════════════════
// opnsense.unbound.hostoverride.{list,set,delete}
// ═══════════════════════════════════════════════════════════════════════════

#[orca_tool(
    id = "01a267d5-2d48-7fed-9c1a-4a815d39cf50",
    domain = "opnsense",
    verb = "unbound.hostoverride.list",
    role = "any",
    description = "List every Unbound host override configured on an OPNsense appliance."
)]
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
}

#[orca_tool(
    id = "01a267d5-2d48-77f7-809c-595dbb2afcb5",
    description = "[MUTATES STATE] Point `hostname.domain` at `server`, upserting the matching override in place, then reconfigure Unbound. An unchanged override is left alone. `dryRun` previews.",
    domain = "opnsense",
    verb = "unbound.hostoverride.set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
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
    let mut plan = crate::plan::host_override_set(&client, &cfg, desired).await?;
    if plan.action == Action::Unchanged {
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
}

#[orca_tool(
    id = "01a267d5-2d48-7790-93a0-4e90c7ca20db",
    description = "[MUTATES STATE] Delete the host override for `(hostname, domain)`, then reconfigure Unbound. `dryRun` previews.",
    domain = "opnsense",
    verb = "unbound.hostoverride.delete",
    role = "admin",
    data_mutation = true,
    execute_gated = true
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
        crate::plan::host_override_delete(client, cfg, &args.hostname, &args.domain).await?;
    if plan.action == Action::Absent {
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

#[orca_tool(
    id = "01a267d5-2d48-770b-82d3-6a59cc70162b",
    domain = "opnsense",
    verb = "unbound.dot.list",
    role = "any",
    description = "List every Unbound DNS-over-TLS upstream on an OPNsense appliance."
)]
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
}

#[orca_tool(
    id = "01a267d5-2d48-77b6-b575-a29e2cd93874",
    description = "[MUTATES STATE] Upsert a DoT upstream keyed on `(server, domain)`, then reconfigure Unbound. An unchanged upstream is left alone. `dryRun` previews.",
    domain = "opnsense",
    verb = "unbound.dot.set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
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
    let mut plan = crate::plan::dot_set(&client, &cfg, desired).await?;
    if plan.action == Action::Unchanged {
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
}

#[orca_tool(
    id = "01a267d5-2d48-7544-a820-a7f90d933886",
    description = "[MUTATES STATE] Delete the DoT upstream for `(server, domain)`, then reconfigure Unbound. `dryRun` previews.",
    domain = "opnsense",
    verb = "unbound.dot.delete",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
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
    let mut plan = crate::plan::dot_delete(client, cfg, &args.server, &args.domain).await?;
    if plan.action == Action::Absent {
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

#[orca_tool(
    id = "01a267d5-2d48-73dd-a9ce-f17a1e4ff0d1",
    domain = "opnsense",
    verb = "dhcp.reservation.list",
    role = "any",
    description = "List every Kea DHCPv4 reservation on an OPNsense appliance."
)]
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
}

#[orca_tool(
    id = "01a267d5-2d48-7d41-beff-d808d1274c96",
    description = "[MUTATES STATE] Upsert a MAC->IP reservation keyed on the MAC, then reconfigure Kea DHCP. An unchanged reservation is left alone. `dryRun` previews.",
    domain = "opnsense",
    verb = "dhcp.reservation.set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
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
    let mut plan = crate::plan::reservation_set(&client, &cfg, desired).await?;
    if plan.action == Action::Unchanged {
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
}

#[orca_tool(
    id = "01a267d5-2d48-7598-984b-ed22ab31a76f",
    description = "[MUTATES STATE] Delete the reservation for a MAC, then reconfigure Kea DHCP. `dryRun` previews.",
    domain = "opnsense",
    verb = "dhcp.reservation.delete",
    role = "admin",
    data_mutation = true,
    execute_gated = true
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
    let mut plan = crate::plan::reservation_delete(client, cfg, &args.hw_address).await?;
    if plan.action == Action::Absent {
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

#[orca_tool(
    id = "01a267d5-2d48-75a0-b732-c2d68a2ef3e9",
    domain = "opnsense",
    verb = "pia.forwarded_port",
    role = "any",
    description = "Return the port the PIA firewall alias currently holds, as written by the PIA WireGuard script. NOT verified against PIA: the value can be stale (the script may not have run or may have failed); empty aliases error."
)]
async fn opnsense_pia_forwarded_port(
    args: PiaForwardedPortArgs,
    _ctx: &ToolCtx,
) -> Result<PiaForwardedPort> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::pia_forwarded_port(&client, &cfg, args.alias.as_deref()).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct WireguardHandshakesArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Seconds since the last handshake after which a peer counts as stale.
    #[arg(long, default_value_t = 180)]
    #[serde(default = "default_stale_after_secs")]
    pub stale_after_secs: u64,
}

fn default_stale_after_secs() -> u64 {
    180
}

#[orca_tool(
    id = "01a267d5-2d48-7563-aed2-c9267f01d817",
    domain = "opnsense",
    verb = "wireguard.handshakes",
    role = "any",
    description = "Report each WireGuard peer's last-handshake age and flag stale tunnels."
)]
async fn opnsense_wireguard_handshakes(
    args: WireguardHandshakesArgs,
    _ctx: &ToolCtx,
) -> Result<WireguardHandshakeReport> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::wireguard_handshakes(&client, &cfg, args.stale_after_secs, unix_now()).await?)
}

#[orca_tool(
    id = "01a267d5-2d48-74ab-8bfb-ed56599e8ad6",
    domain = "opnsense",
    verb = "netflow.health",
    role = "any",
    description = "Report NetFlow capture and local collection state plus flowd/flowd_aggregate liveness."
)]
async fn opnsense_netflow_health(args: EndpointArgs, _ctx: &ToolCtx) -> Result<NetflowHealth> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::read_netflow_health(&client, &cfg).await?)
}

#[orca_tool(
    id = "01a267d5-2d48-7490-b24f-aa412107da25",
    description = "[MUTATES STATE] Re-enable NetFlow local collection when disabled and restart stopped flowd/flowd_aggregate services. `dryRun` previews.",
    domain = "opnsense",
    verb = "netflow.repair",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn opnsense_netflow_repair(args: EndpointArgs, ctx: &ToolCtx) -> Result<NetflowRepair> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::repair_netflow(&client, &cfg).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct VpnHealthArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Seconds since the last handshake after which a tunnel counts as stale.
    #[arg(long, default_value_t = 180)]
    #[serde(default = "default_stale_after_secs")]
    pub stale_after_secs: u64,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

#[orca_tool(
    id = "01a267d5-2d48-7cec-847e-81a600e155ba",
    domain = "opnsense",
    verb = "vpn.health",
    role = "any",
    description = "Report each WireGuard tunnel's handshake age and staleness, the gateways on it with their monitor state, and the policy rules (and hosts) routed through it. Denied or missing endpoints become findings naming the privilege."
)]
async fn opnsense_vpn_health(args: VpnHealthArgs, _ctx: &ToolCtx) -> Result<VpnHealth> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::vpn::read_vpn_health(&client, &cfg, args.stale_after_secs, unix_now()).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct VpnHealArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// WireGuard device (`wg4`) or instance name. Omit to heal every stale tunnel.
    #[arg(long)]
    #[serde(default)]
    pub tunnel: Option<String>,
    /// Seconds since the last handshake after which a tunnel counts as stale.
    #[arg(long, default_value_t = 180)]
    #[serde(default = "default_stale_after_secs")]
    pub stale_after_secs: u64,
    /// Seconds to wait after each fix before re-reading the handshake.
    #[arg(long, default_value_t = 15)]
    #[serde(default = "default_settle_secs")]
    pub settle_secs: u64,
}

fn default_settle_secs() -> u64 {
    15
}

#[orca_tool(
    id = "01a267d5-2d48-7b7c-9650-7a88346ba6d4",
    description = "[MUTATES STATE] Heal stale WireGuard tunnels: reconfigure WireGuard once per run, then disable/re-enable only that instance, re-checking the handshake after each; then enable a disabled PIAWireguard cron job, or report that only a shell can fix it. Reconfigure spans all instances but restarts only one whose config changed or whose interface is missing, so a bounce restarts only the bounced instance. Never writes gateways or routes, and refuses to bounce a tunnel unless gateways and rules were readable and its gateway is neither default/upstream nor possibly in a gateway group. `dryRun` previews.",
    domain = "opnsense",
    verb = "vpn.heal",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn opnsense_vpn_heal(args: VpnHealArgs, ctx: &ToolCtx) -> Result<VpnHealReport> {
    require_admin(ctx)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let opts = crate::vpn::HealOptions {
        tunnel: args.tunnel.as_deref(),
        stale_after_secs: args.stale_after_secs,
        settle: std::time::Duration::from_secs(args.settle_secs),
        now: &unix_now,
    };
    Ok(crate::vpn::heal_vpn(&client, &cfg, &opts).await?)
}

#[orca_tool(
    id = "01a267d5-2d48-76a9-a7d6-112f3235a3e2",
    domain = "opnsense",
    verb = "privileges",
    role = "any",
    description = "Probe each tool's read endpoint and report which OPNsense privileges the API key lacks (a 403 on the probe), with the UI steps that grant them."
)]
async fn opnsense_privileges(args: EndpointArgs, _ctx: &ToolCtx) -> Result<PrivilegeReport> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let mut report = crate::check_privileges(&client, &cfg).await?;
    report.action_required = crate::grant_steps(&args.name, &report.missing);
    Ok(report)
}

#[orca_tool(
    id = "01a267d5-2d48-7d34-ab94-e757b4476294",
    domain = "opnsense",
    verb = "nat.forward.list",
    role = "any",
    description = "List the user-defined destination NAT (port-forward) rules."
)]
async fn opnsense_nat_forward_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<PortForward>> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::nat::list_port_forwards(&client, &cfg).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct NatForwardArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Rule description; the upsert key. Stored with an `orca:` prefix.
    #[arg(long)]
    pub description: String,
    /// Interface id the rule listens on. Only `wan` counts as WAN; `opt*` and
    /// every other interface are treated as non-WAN.
    #[arg(long, default_value = "wan")]
    #[serde(default = "default_interface")]
    pub interface: String,
    /// IP protocol; only `inet` is supported.
    #[arg(long, default_value = "inet")]
    #[serde(default = "default_ip_protocol")]
    pub ip_protocol: String,
    #[arg(long, value_enum)]
    pub protocol: NatProtocol,
    /// Destination: `wanip` (interface address), an alias, IPv4, IPv4/CIDR, or `any`.
    #[arg(long, default_value = "wanip")]
    #[serde(default = "default_destination")]
    pub destination: String,
    /// Destination port `N` or range `N-M`.
    #[arg(long)]
    pub destination_port: String,
    /// Internal IPv4 address to forward to.
    #[arg(long)]
    pub target: String,
    /// Internal port to forward to.
    #[arg(long)]
    pub target_port: String,
    /// Associated filter rule: `pass`, `rule` (register linked rule), or `manual`.
    #[arg(long, value_enum, default_value = "pass")]
    #[serde(default = "default_filter_rule")]
    pub filter_rule: FilterRule,
    /// Create the rule disabled.
    #[arg(long)]
    #[serde(default)]
    pub disabled: bool,
    /// Take over an existing rule that lacks the `orca:` description prefix.
    #[arg(long)]
    #[serde(default)]
    pub adopt: bool,
    /// Permit a change on a non-WAN interface (anything but `wan`, including
    /// `opt*`). NAT changes have no automatic rollback, so this is always
    /// required off `wan`.
    #[arg(long)]
    #[serde(default)]
    pub allow_unprotected: bool,
}

fn default_interface() -> String {
    "wan".into()
}

fn default_ip_protocol() -> String {
    "inet".into()
}

fn default_destination() -> String {
    "wanip".into()
}

fn default_filter_rule() -> FilterRule {
    FilterRule::Pass
}

#[orca_tool(
    id = "01a267d5-2d48-7fb0-a1fb-3b2bb0f7cef1",
    description = "[MUTATES STATE] Upsert an orca-owned (`orca:`-prefixed) port-forward keyed by description. An existing rule is snapshotted (`get_rule`) before it is changed; if apply or the post-apply health check fails, orca undoes the write (delete the created rule, or restore the snapshot) and re-applies, reporting whether that worked (`compensated`). The health check only proves the OPNsense API still answers orca, not that the forward works from WAN. OPNsense has no rollback for NAT, so `rollback_protected` is always false. An unchanged rule is left alone. Only an exact `wan` is WAN: if the current or desired interface is anything else (`opt*` and multi-interface rules included) `allow_unprotected` is required, and management ports (22/80/443 plus the endpoint's `management_ports`) may only forward to a literal host that is not a firewall address. `dryRun` previews.",
    domain = "opnsense",
    verb = "nat.forward.set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn opnsense_nat_forward_set(args: NatForwardArgs, ctx: &ToolCtx) -> Result<NatWritePlan> {
    require_admin(ctx)?;
    let desired = PortForward {
        uuid: None,
        enabled: !args.disabled,
        interface: args.interface,
        ip_protocol: args.ip_protocol,
        protocol: Some(args.protocol),
        destination: args.destination,
        destination_port: args.destination_port,
        target: args.target,
        target_port: args.target_port,
        description: args.description,
        filter_rule: args.filter_rule,
    };
    let management_ports = endpoint_management_ports(&args.name)?;
    crate::nat::validate(&desired)?;
    crate::nat::guard_management(&desired, &management_ports)?;
    let opts = WriteOptions {
        adopt: args.adopt,
        allow_unprotected: args.allow_unprotected,
        management_ports,
    };
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::nat::set_port_forward(&client, &cfg, desired, opts).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct NatForwardKeyArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Description of the rule to delete.
    #[arg(long)]
    pub description: String,
    /// Take over an existing rule that lacks the `orca:` description prefix.
    #[arg(long)]
    #[serde(default)]
    pub adopt: bool,
    /// Permit a change on a non-WAN interface (anything but `wan`, including
    /// `opt*`). NAT changes have no automatic rollback, so this is always
    /// required off `wan`.
    #[arg(long)]
    #[serde(default)]
    pub allow_unprotected: bool,
}

#[orca_tool(
    id = "01a267d5-2d48-770f-8d77-6bc746ed49da",
    description = "[MUTATES STATE] Delete the orca-owned port-forward with this description, snapshotting it first and re-adding the snapshot (under a new uuid) if apply or the API health check fails. A rule on any interface but exactly `wan` (`opt*` and multi-interface included) needs `allow_unprotected`. An absent rule is a no-op. `dryRun` previews.",
    domain = "opnsense",
    verb = "nat.forward.delete",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn opnsense_nat_forward_delete(
    args: NatForwardKeyArgs,
    ctx: &ToolCtx,
) -> Result<NatWritePlan> {
    require_admin(ctx)?;
    crate::nat::validate_description(&args.description)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    let opts = WriteOptions {
        adopt: args.adopt,
        allow_unprotected: args.allow_unprotected,
        management_ports: Vec::new(),
    };
    Ok(crate::nat::delete_port_forward(&client, &cfg, &args.description, opts).await?)
}

#[orca_tool(
    id = "01a267d5-2d48-7e3a-8d1f-63fd22fe0621",
    domain = "opnsense",
    verb = "interface_list",
    role = "any",
    description = "List every interface, VLANs included: device, identifier (lan/wan/optN), description, VLAN tag and parent, IPv4 CIDRs, and up/down. Unassigned VLANs are listed without an identifier. A denied or missing read becomes a finding naming the privilege."
)]
async fn opnsense_interface_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<InterfaceReport> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::firewall::read_interfaces(&client, &cfg).await?)
}

#[orca_tool(
    id = "01a267d5-2d48-7a60-8f42-571e445ef3e9",
    domain = "opnsense",
    verb = "alias_list",
    role = "any",
    description = "List the firewall aliases: name, type, content entries, description, enabled."
)]
async fn opnsense_alias_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<Alias>> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::firewall::list_aliases(&client, &cfg).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct AliasSetArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Alias name; the upsert key.
    #[arg(long)]
    pub alias: String,
    /// New name for an existing alias.
    #[arg(long)]
    #[serde(default)]
    pub rename_to: Option<String>,
    #[arg(long, value_enum)]
    pub kind: AliasType,
    /// Hosts, networks, ports or other entries, per the alias type (repeatable).
    #[arg(long)]
    #[serde(default)]
    pub content: Vec<String>,
    #[arg(long, default_value = "")]
    #[serde(default)]
    pub description: String,
    /// Store the alias disabled.
    #[arg(long)]
    #[serde(default)]
    pub disabled: bool,
}

#[orca_tool(
    id = "01a267d5-2d48-7ac9-9f30-d5bb2afc4071",
    description = "[MUTATES STATE] Upsert a firewall alias by name (type, content, description, enabled), optionally renaming it with `rename_to`, then reconfigure aliases. A rename is refused, naming the rules, while any filter rule references the old name in its source/destination net or port. An existing alias is snapshotted (`getItem`) before it is changed; if reconfigure or the post-reconfigure health check fails, orca undoes the write (delete the created alias, or restore the snapshot) and reconfigures again, reporting `compensated`. Aliases have no OPNsense rollback, so `rollback_protected` is false. An unchanged alias is left alone. `dryRun` previews.",
    domain = "opnsense",
    verb = "alias_set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn opnsense_alias_set(args: AliasSetArgs, ctx: &ToolCtx) -> Result<AliasWritePlan> {
    require_admin(ctx)?;
    let spec = AliasSpec {
        name: args.alias,
        rename_to: args.rename_to,
        kind: args.kind,
        content: args.content,
        description: args.description,
        enabled: !args.disabled,
    };
    crate::firewall::validate_alias(&spec)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::firewall::set_alias(&client, &cfg, spec).await?)
}

#[orca_tool(
    id = "01a267d5-2d48-7445-a42b-7d7d481a895a",
    domain = "opnsense",
    verb = "filter_rule_list",
    role = "any",
    description = "List the MVC firewall filter rules (firewall/filter): uuid, enabled, sequence, action, interface, direction, protocol, source/destination net and port, gateway, description."
)]
async fn opnsense_filter_rule_list(
    args: EndpointArgs,
    _ctx: &ToolCtx,
) -> Result<Vec<FirewallRule>> {
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::firewall::list_filter_rules(&client, &cfg).await?)
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
pub struct FilterRuleSetArgs {
    /// Registered opnsense endpoint name.
    #[arg(long)]
    pub name: String,
    /// Uuid of the filter rule to edit.
    #[arg(long)]
    pub rule: String,
    #[arg(long)]
    #[serde(default)]
    pub description: Option<String>,
    /// Source: `any`, an interface net, an alias, IPv4 or IPv4/CIDR; comma-separated.
    #[arg(long)]
    #[serde(default)]
    pub source_net: Option<String>,
    /// Gateway name for policy routing; empty string for default routing.
    #[arg(long)]
    #[serde(default)]
    pub gateway: Option<String>,
    #[arg(long)]
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[orca_tool(
    id = "01a267d5-2d48-7ab0-9d50-48fd88dc1dc5",
    description = "[MUTATES STATE] Edit an MVC filter rule by uuid: description, source_net, gateway, enabled (omitted fields keep their value). orca snapshots the rule, takes a filter savepoint, writes, and applies against that savepoint so OPNsense reverts on its own after 60s unless confirmed. After the API health check passes orca confirms (`cancelRollback`); if apply or the check fails it reverts to the savepoint at once, falling back to restoring the snapshot, and reports `compensated`. `rollback_protected` is true. An unchanged rule is left alone. `dryRun` previews.",
    domain = "opnsense",
    verb = "filter_rule_set",
    role = "admin",
    data_mutation = true,
    execute_gated = true
)]
async fn opnsense_filter_rule_set(
    args: FilterRuleSetArgs,
    ctx: &ToolCtx,
) -> Result<FilterRuleWritePlan> {
    require_admin(ctx)?;
    let change = FilterRuleChange {
        uuid: args.rule,
        description: args.description,
        source_net: args.source_net,
        gateway: args.gateway,
        enabled: args.enabled,
    };
    crate::firewall::validate_filter_change(&change)?;
    let cfg = resolve_config(&args.name).await?;
    let client = cfg.build_client()?;
    Ok(crate::firewall::set_filter_rule(&client, &cfg, change).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::contract::CallerIdentity;
    use plugin_toolkit::contract::config::Config as OrcaConfig;
    use std::sync::Arc;

    fn ctx(role: Option<&str>) -> ToolCtx {
        let cfg = OrcaConfig::under(std::path::Path::new("/nonexistent"));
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
        assert!(
            e.contains("permission denied (ref ") && !e.contains("admin"),
            "{e}"
        );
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
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_vpn_heal(
                        VpnHealArgs {
                            name: n(),
                            tunnel: None,
                            stale_after_secs: 180,
                            settle_secs: 0,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_alias_set(
                        AliasSetArgs {
                            name: n(),
                            alias: "cams".into(),
                            rename_to: None,
                            kind: AliasType::Host,
                            content: vec!["10.0.0.5".into()],
                            description: String::new(),
                            disabled: false,
                        },
                        &c,
                    )
                    .await,
                );
                refused(
                    opnsense_filter_rule_set(
                        FilterRuleSetArgs {
                            name: n(),
                            rule: "bbbb-2222".into(),
                            description: None,
                            source_net: None,
                            gateway: None,
                            enabled: Some(false),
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
    fn hostoverride_delete_on_absent_is_a_noop() {
        absent_noop(get_only(|c, cfg| {
            Box::pin(async move {
                let args = HostOverrideKeyArgs {
                    name: "fw".into(),
                    hostname: "h".into(),
                    domain: "d".into(),
                };
                hostoverride_delete(&c, &cfg, &args).await
            })
        }));
    }

    #[test]
    fn dot_delete_on_absent_is_a_noop() {
        absent_noop(get_only(|c, cfg| {
            Box::pin(async move {
                let args = DotKeyArgs {
                    name: "fw".into(),
                    server: "9.9.9.9".into(),
                    domain: String::new(),
                };
                dot_delete(&c, &cfg, &args).await
            })
        }));
    }

    #[test]
    fn reservation_delete_on_absent_is_a_noop() {
        absent_noop(get_only(|c, cfg| {
            Box::pin(async move {
                let args = ReservationKeyArgs {
                    name: "fw".into(),
                    hw_address: "aa:bb:cc:dd:ee:ff".into(),
                };
                reservation_delete(&c, &cfg, &args).await
            })
        }));
    }
}
