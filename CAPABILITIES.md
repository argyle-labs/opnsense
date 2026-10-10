# opnsense — ServiceBackend contract

Pure-Rust plugin (**no bash/compose/provision scripts**) driven by the single
generic `service.*` surface — no per-plugin tools. Runtimes: **vm**.

## Per-plugin code (the only work this repo owns)
- [x] `provider` / `runtimes` / `default_port` / `capabilities` / `data_paths` — declarative descriptor
- [ ] `workload_spec(runtime)` — *what* to run; `deploy_target` renders it to a container / LXC / VM
- [ ] `configure` — apply opnsense config via its upstream API
  - [ ] **PIA WireGuard + VPN failover** — partial, and only as `opnsense.pia.*`
    tool verbs (dry run unless `--execute`); the generic `configure` hook does
    not drive any of it. Done: tunnel/status reads, forwarded-port alias sync,
    gateway far-VIP sync, handshake failover and throughput-ranked switching
    between already-provisioned peers. Not done: PIA region/server
    provisioning (token, `addKey`), and `skiprulewhengwdown` (no endpoint).
    Design + field gotchas: [`docs/pia-vpn-failover.md`](docs/pia-vpn-failover.md)
- [x] `status` — `service.status` rolls up the Insight and PIA checks into
  `healthy` + `detail` findings (`ServiceInfo` has no opnsense variant yet)
  - [x] **Insight/NetFlow** — `opnsense.insight.diagnose` / `.repair`
  - [ ] remaining registry entries without an implementation: `vpn.region.correct`,
    `vpn.monitor.antipattern`, `insight.db_bloat`, `host.varlog_ramdisk`. Full
    registry: [`docs/diagnostics.md`](docs/diagnostics.md)

> Declarative descriptor is implemented and the plugin **registers + loads live**
> in orca today (`service.list` shows it). `workload_spec` and the generic
> `configure` hook are still unimplemented.

## Provided generically by orca (NO code here)
- `deploy` — `service.deploy` → `deploy_target.launch(WorkloadSpec)`
- `backup` / `restore` — pluggable `BackupMethod` (tar; **PBS** for Proxmox guests)
- single `service.*` tool surface, exposed over CLI / REST / MCP
