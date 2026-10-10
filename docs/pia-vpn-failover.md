# PIA WireGuard + VPN failover (plugin implementation notes)

Durable design notes for what the `opnsense` plugin must own for the PIA
WireGuard tunnel that carries a policy-routed LAN host's traffic. Today this is
hand-maintained on the firewall over root SSH via the third-party
[FingerlessGloves `PIAWireguard.py`](https://github.com/FingerlessGlov3s/OPNsensePIAWireguard)
script plus ad-hoc `pia-watchdog`/`pia-refresh` shell scripts. The plugin
should replace all of it with typed `configure`/`status` logic driven by the
OPNsense API.

> **Status:** implemented over the OPNsense REST API as `opnsense.pia.*`:
> `tunnel.status` and `status` (read-only), plus `port.sync`, `gateway.sync`
> and `failover` (dry run unless `--execute`). Calls that need PIA's own API
> (token, `addKey`, `getSignature`/`bindPort`) are not reachable through
> OPNsense; their results are inputs (`--port`, `--address`) and failover
> switches between peers already registered with PIA. `skiprulewhengwdown`
> has no endpoint and is reported for manual verification.
>
> Server selection by throughput: `pia.regions` lists port-forward regions,
> `pia.rank` scores them from the firewall (`1000 / rtt_ms * (1 - loss)`
> via diagnostics ping jobs), and `pia.optimize` switches to a faster
> provisioned peer after the active one scores below `--switch-ratio`
> (default 0.5) of the best for `--consecutive` (default 3) rounds.

## Goal

A single always-configured PIA WireGuard tunnel that:
1. Routes a defined set of hosts (policy-based routing) out PIA, never leaking.
2. Uses a **fast, port-forward-capable** region (e.g. PIA
   Montreal — region id `ca`; NL `nl_amsterdam` as the fallback region).
3. Keeps its **forwarded port** wired end-to-end to the download client.
4. **Self-heals**: detects a dead/degraded tunnel and reprovisions (rotate
   server within region, then flip region) — **Option B, handshake-based**.

## Why NOT an OPNsense gateway group (the obvious approach) — it's broken

OPNsense **WireGuard gateways in a failover/LB gateway group do not work** —
traffic routes out the default gateway instead of the group. Closed WONT-FIX:
[opnsense/core#6981](https://github.com/opnsense/core/issues/6981); related WG
gateway-monitoring bugs [#8987–#8990](https://github.com/opnsense/core/issues/8990).
Works with OpenVPN, not WireGuard. **Do not build failover on gateway groups.**

## Why NOT dpinger ICMP monitoring of the tunnel

- **PIA servers do not answer ICMP on the tunnel VIP** (`server_vip`, e.g.
  `10.20.128.1`). A short burst may get lucky; sustained pings = 100% loss →
  dpinger marks the gateway permanently down. Verified in the field.
- A **public** monitor IP (e.g. `9.9.9.9`) routes out the **WAN**, not the
  tunnel (`route get 9.9.9.9` → WAN iface), so it validates internet, not the
  VPN. OPNsense is supposed to auto-add a `/32` monitor route via the gateway
  but for WireGuard **far-gateways this insertion is unreliable**, and enabling
  it disturbed the WAN gateway's monitor in testing.
- Net: the original firewall admin had deliberately set
  `<monitor_disable>1</monitor_disable>` — for good reason.

## Option B — handshake-based watchdog failover (the chosen design)

WireGuard's honest health signal is **latest-handshake age**, not ICMP.

1. **Health check**: every 60–120s read `wg show <iface> latest-handshakes`.
   Stale (> ~180s) ⇒ tunnel dead.  **Monitor the REAL interface** — the live
   tunnel is `wg4`, not `wg0/wg1/wg2` (the shipped `pia-watchdog` watched the
   wrong interfaces and was therefore a no-op).
2. **Remediate** on stale handshake:
   - re-register the PIA session / rotate to a fresh server in the current
     region (PIA token → addKey handshake → write new peer endpoint/pubkey +
     assigned tunnel IP);
   - after N consecutive in-region failures, **flip region** to the fallback
     (`ca` → `nl_amsterdam`) and reprovision there.
3. **Kill switch (mandatory, leak safety)** — firewall rule ordering, NOT
   gateway monitoring:
   - Pass rule: PIA-routed source hosts → gateway = PIA WG gateway.
   - **Block rule directly below** with no gateway → when the tunnel is down the
     pass rule can't match and the block rule drops the traffic. Prevents the
     WAN leak that a policy-routed host must never have.
4. Reprovision-speed failover (~1–3 min) is acceptable for this workload; it
   avoids the WG gateway-group bug and keeps a single forwarded port.

Upgrade path (only if seconds-fast failover is ever needed): two always-on
tunnels with **firewall-rule-tier** failover (pass-via-A, then pass-via-B, then
block) driven by the watchdog force-*down*ing a gateway on stale handshake —
still avoids gateway groups. Downside: two PIA connections + two forwarded
ports (client binds one → inbound degrades on failover, downloads continue).

## Port forwarding — wire it end to end (was fully broken)

PIA gives a **different forwarded port per server**, re-acquired after every
region/server change. It must reach the download client or inbound peer
connectivity is dead (slow transfers). The plugin must:

1. After (re)connect, run PIA's port-forward `getSignature` → `bindPort` against
   the connected server, bound to the tunnel interface.
2. Publish the port to a firewall **alias** (field-observed name
   `pia_vancouver_port`) AND create/maintain an **inbound NAT port-forward**
   mapping `WAN:<pia_port>` → `<policy_host>:<listen_port>`. In the field the
   ONLY inbound forwards were Plex (`:32400`); there was **no** policy-route
   forward at all.
3. Keep the download client's **listen port** in sync with the PIA forwarded
   port (or NAT `pia_port → fixed client port`, e.g. `6881`).

### Alias-update gotchas (OPNsense 26.1)

- `PIAWireguard.json` had `opnsenseURL: http://127.0.0.1` → OPNsense **301**
  redirects to https → every alias write silently failed → the port alias sat
  **empty**. Use `https://` and accept the self-signed cert.
- Even over https the FingerlessGloves `setItem alias` call fails on 26.1
  ("GET Request Failed non-200, Unexpected error") — its `requests` session
  verifies TLS against the self-signed cert. The plugin should call the current
  `/api/firewall/alias*` + `/api/firewall/alias_util/*` endpoints directly with
  cert handling, then `alias/reconfigure`.

## Region selection reference

Valid region ids come from
`https://serverlist.piaservers.net/vpninfo/servers/v6` (filter
`port_forward: true` for port forwarding). Notable ids: `ca` = **CA Montreal**
(NOT `ca_montreal`), `ca_toronto`, `ca_vancouver`, `nl_amsterdam` = Netherlands.
Throughput is latency-bound from the US → prefer nearest PF-capable region.

## What the plugin implements (verbs)

| Need | Verb | Notes |
|---|---|---|
| Status fields | `pia.status` (`--live-port`) | `server_ip`, `rdr_present`, `alias_matches_live`, `varlog`; `last_remediation` is "not tracked" (stateless plugin) |
| Forwarded port | `pia.port.acquire`, `pia.port.sync` | PIA's private CA needs `--allow-unverified-pia-tls` |
| Stale gateways | `pia.gateways.converge` | disables (never deletes), one reconfigure, health-gated rollback; renames are report-only |
| Kill switch + rdr | `pia.rules.ensure` | MVC rules only; legacy pairs need `--create-pass --sequence`; verified after apply, deleted on failure |
| State flush | `--flush-host` on gateway.sync / failover / optimize; `pia.states.flush` | `diagnostics/firewall/killStates {"filter": ip}` |
| Region policy | `--country` on rank / optimize | fail closed: unknown servers are excluded |
| Anti-flap | `--min-dwell-secs` on optimize (default 1800) | last switch kept in `$ORCA_HOME/plugins/opnsense/dwell.json` |
| Guards | `pia.guards` | route-to, MTU <= 1420, orphaned gateways, naming |

Not reachable over REST, so reported rather than fixed:
`skiprulewhengwdown` (no MVC model), interface MSS, legacy rules, and a
filter savepoint (rules.ensure verifies and deletes instead).

## Cleanup the plugin should reconcile

Field state is a half-finished Sweden→Vancouver→Montreal migration:
- Stale enabled gateways `GW_PIA_SWEDEN` (opt3) + `GW_PIA_USWEST` (opt5) — the
  live tunnel is `GW_PIA_VANCOUVER` (opt4/wg4), now pointed at Montreal.
- Rules/aliases still named `*sweden*` (source alias `vpn_hosts` actually
  contains just the policy-routed host); the far-gateway `<gateway>` VIP was a stale
  Vancouver value. The plugin should converge naming/state to the live region
  and prune dead gateways.

## `status` should surface

tunnel handshake age, current region/server + `server_ip`, PIA forwarded port,
whether the inbound NAT + alias match the live port, kill-switch rule presence,
and last watchdog remediation.
