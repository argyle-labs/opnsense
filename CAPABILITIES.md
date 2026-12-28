# opnsense — ServiceBackend contract

Pure-Rust plugin (**no bash/compose/provision scripts**) driven by the single
generic `service.*` surface — no per-plugin tools. Runtimes: **vm**.

## Per-plugin code (the only work this repo owns)
- [x] `provider` / `runtimes` / `default_port` / `capabilities` / `data_paths` — declarative descriptor
- [ ] `workload_spec(runtime)` — *what* to run; `deploy_target` renders it to a container / LXC / VM
- [ ] `configure` — apply opnsense config via its upstream API
  - [ ] **PIA WireGuard + VPN failover** — region change, forwarded-port wiring,
    handshake-based watchdog failover, kill-switch. Full design + field gotchas:
    [`docs/pia-vpn-failover.md`](docs/pia-vpn-failover.md)
- [ ] `status` — health + rich diagnostics returned in the typed `ServiceStatus.info`
  - [ ] **diagnose + repair registry** — per-check detection + remediation (VPN
    tunnel/region/PF/kill-switch/leak, gateway hygiene, Insight/NetFlow, host
    RAM-disk), each repair backup-first + health-gated + auto-rollback. Full
    registry: [`docs/diagnostics.md`](docs/diagnostics.md)

> Declarative descriptor is implemented and the plugin **registers + loads live**
> in orca today (`service.list` shows it). `workload_spec`/`configure`/`status`
> are being filled in per plugin.

## Typed `opnsense.*` verbs
- `interface_list` — interfaces and VLANs (device, identifier, VLAN tag/parent, IPv4, up/down)
- `alias_list` / `alias_set` — firewall aliases; rename refused while filter rules reference the old name
- `filter_rule_list` / `filter_rule_set` — MVC filter rules by uuid, applied under a savepoint that auto-reverts on failure

## Provided generically by orca (NO code here)
- `deploy` — `service.deploy` → `deploy_target.launch(WorkloadSpec)`
- `backup` / `restore` — pluggable `BackupMethod` (tar; **PBS** for Proxmox guests)
- single `service.*` tool surface, exposed over CLI / REST / MCP
