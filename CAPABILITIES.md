# opnsense — ServiceBackend contract

Pure-Rust plugin (**no bash/compose/provision scripts**) driven by the single
generic `service.*` surface — no per-plugin tools. Runtimes: **vm**.

## Per-plugin code (the only work this repo owns)
- [x] `provider` / `runtimes` / `default_port` / `capabilities` / `data_paths` — declarative descriptor
- [ ] `workload_spec(runtime)` — *what* to run; `deploy_target` renders it to a container / LXC / VM
- [ ] `configure` — apply opnsense config via its upstream API
  - [ ] **PIA WireGuard + VPN failover** — partial, and only as `opnsense.pia.*`
    tool verbs (dry run unless `--execute`); the generic `configure` hook does
    not drive any of it. Done: tunnel/status reads, forwarded-port
    acquisition (`pia.port.acquire`) and alias sync, gateway far-VIP sync,
    stale-gateway convergence (`pia.gateways.converge`), kill-switch + rdr
    creation for MVC rules (`pia.rules.ensure`), handshake failover,
    throughput-ranked switching between already-provisioned peers with a
    country policy and minimum dwell, pf state flush after a change
    (`--flush-host`, `pia.states.flush`) and the routing guards
    (`pia.guards`). Not done: PIA region/server provisioning (token,
    `addKey`); `skiprulewhengwdown` and the interface MSS (no REST
    endpoint; reported, not set); legacy (non-MVC) rules are invisible to
    the API.
    Design + field gotchas: [`docs/pia-vpn-failover.md`](docs/pia-vpn-failover.md)
- [x] `status` — `service.status` rolls up the Insight and PIA checks into
  `healthy` + `detail` findings (`ServiceInfo` has no opnsense variant yet)
  - [x] **Insight/NetFlow** — `opnsense.insight.diagnose` / `.repair` / `.bloat`
  - [x] **VPN region + monitor hygiene** — `opnsense.pia.region.check`,
    monitor antipatterns in `opnsense.pia.status`
  - [x] **Host** — `opnsense.host.varlog` (`/var/log` RAM-disk headroom)
  - Every registry entry has a detection; see
    [`docs/diagnostics.md`](docs/diagnostics.md) for what is detect-only and
    what REST cannot expose

> Declarative descriptor is implemented and the plugin **registers + loads live**
> in orca today (`service.list` shows it). `workload_spec` and the generic
> `configure` hook are still unimplemented.

## Provided generically by orca (NO code here)
- `deploy` — `service.deploy` → `deploy_target.launch(WorkloadSpec)`
- `backup` / `restore` — pluggable `BackupMethod` (tar; **PBS** for Proxmox guests)
- single `service.*` tool surface, exposed over CLI / REST / MCP
