<p align="center">
  <img src="assets/icon-256.png" width="120" alt="opnsense" />
</p>

# opnsense

OPNsense is an open-source FreeBSD-based firewall and routing platform.

A first-party [orca](https://github.com/argyle-labs/orca) plugin (appliance integration).

This plugin **connects orca to an existing opnsense install** — opnsense is a full OS, not a container, so there's nothing for orca to deploy. Stand it up on bare metal or in a VM (below), then point orca at its API endpoint.

This repo is **self-contained** — the steps below stand up, back up, and restore opnsense **by hand, without orca**.

---

## Run it without orca

OPNsense installs as a standalone OS from the amd64 installer image (<https://opnsense.org/download/>). It is **not** a container — pick bare metal or a VM. Minimum: 2 GB RAM, ~16 GB disk, and **two network interfaces** (WAN + LAN).

### Bare metal

1. Download the `vga` (USB) amd64 image from <https://opnsense.org/download/> (select architecture `amd64`, type `vga`), decompress it, and write it to a USB stick:
   ```sh
   # macOS/Linux — replace /dev/diskN with your USB device
   bunzip2 OPNsense-*-vga-amd64.img.bz2
   dd if=OPNsense-*-vga-amd64.img of=/dev/diskN bs=1m
   ```
2. Boot the target machine from the USB stick, log in as `installer` / `opnsense`, and run the guided installer (install to disk, set root password).
3. On first boot, assign interfaces (WAN = uplink NIC, LAN = internal NIC), then browse to `https://192.168.1.1` (default LAN) as `root`.

### VM (Proxmox / ESXi / Hyper-V)

Create a VM with **two virtual NICs** (one on the WAN bridge, one on the LAN bridge), ~16 GB disk, 2 GB+ RAM, and boot the installer ISO. The full worked Proxmox walkthrough — VM creation, interface assignment, VLANs, DHCP/DNS, WireGuard, firewall rules — is in [opnsense-setup.md](docs/opnsense-setup.md).

```sh
# On a Proxmox host — download the installer ISO to local storage
cd /var/lib/vz/template/iso
wget https://mirror.ams1.nl.leaseweb.net/opnsense/releases/mirror/OPNsense-<version>-dvd-amd64.iso.bz2
bunzip2 OPNsense-<version>-dvd-amd64.iso.bz2
```

### Dependencies

Two network interfaces (WAN + LAN). Everything else — DHCP, DNS (Unbound), VPN, IDS — ships in the base system or as in-GUI plugins.

### Ports & data

| | |
|---|---|
| Web GUI | `443/tcp` (HTTPS; `80` redirects) |
| SSH | `22/tcp` (opt-in) |
| State | the single `config.xml` (all rules, interfaces, VPN, DHCP, DNS) |
| Upstream | <https://opnsense.org/> |
| Operator notes | [opnsense-setup.md](docs/opnsense-setup.md) |

### Backup & restore

All opnsense state lives in **one file**, `config.xml`.

- **Backup (GUI):** *System → Configuration → Backups → Download configuration*. Optionally enable scheduled cloud backup (Google Drive / Nextcloud) on the same page.
- **Backup (automated):** the repo documents a nightly cron that copies the live `config.xml` to an NFS share — see [Part 11: NFS Config Backup](docs/opnsense-setup.md#part-11-nfs-config-backup).
- **Restore:** on a fresh install, *System → Configuration → Backups → Restore configuration*, upload the saved `config.xml`, and reboot. Rules, interfaces, VPN tunnels, DHCP leases, and DNS all come back.

> With orca this is **`service.backup` / `service.restore`** — the plugin pulls/pushes `config.xml` through the opnsense API, so backup/restore is one command regardless of where opnsense runs.

## With orca

orca drives this plugin through its generic surface — rich, opnsense-specific data comes back in the typed `service.status` payload, never bespoke tools.

```sh
orca service.status opnsense      # firewall/interface/VPN health (typed payload)
orca service.backup opnsense      # pull config.xml
orca service.configure opnsense   # apply config via the opnsense API
```

### API privileges

OPNsense checks every API call against the privileges of the user that owns the API key, and answers `403 Forbidden` when one is missing. Grant these in *System → Access → Groups* (or *Users*) → *Assigned Privileges* for the API key's user or its group:

| Tool | Endpoint(s) | Privilege |
|---|---|---|
| `opnsense.status` | `GET unbound/service/status` | Services: Unbound |
| `opnsense.unbound.hostoverride.*` | `unbound/settings/*_host_override`, `unbound/service/reconfigure` | Services: Unbound (or Services: Unbound DNS: Edit Host and Domain Override) |
| `opnsense.unbound.dot.*` | `unbound/settings/*_dot`, `unbound/service/reconfigure` | Services: Unbound |
| `opnsense.dhcp.reservation.*` | `kea/dhcpv4/*_reservation`, `kea/service/reconfigure` | Services: DHCP: Kea(v4) |
| `opnsense.wireguard.handshakes` | `GET wireguard/service/show` | VPN: WireGuard: Status |
| `opnsense.netflow.health` / `.repair` | `diagnostics/netflow/*` + `core/service/search` / `restart` | Diagnostics: Netflow configuration + Status: Services |
| `opnsense.vpn.health` | `GET wireguard/service/show`, `wireguard/server/search_server`, `routing/settings/search_gateway`, `routes/gateway/status`, `firewall/filter/search_rule`, `firewall/alias/searchItem` | VPN: WireGuard: Status + VPN: WireGuard: Configuration + System: Gateways + Firewall: Rules [new] + Firewall: Aliases |
| `opnsense.vpn.heal` | the `vpn.health` reads, `POST wireguard/service/reconfigure`, `wireguard/server/toggle_server/<uuid>/<0\|1>`, `GET cron/settings/search_jobs`, `POST cron/settings/toggle_job/<uuid>/1`, `cron/service/reconfigure` | the `vpn.health` privileges + System: Settings: Cron |
| `opnsense.pia.forwarded_port` | `GET firewall/alias/searchItem`, `getAliasUUID`, `getItem` | Firewall: Aliases |
| `opnsense.interface_list` | `GET interfaces/overview/interfacesInfo`, `interfaces/vlan_settings/searchItem` | Status: Interfaces + Interfaces: VLAN |
| `opnsense.alias_list` / `.alias_set` | `firewall/alias/searchItem`, `getItem`, `addItem`, `setItem`, `reconfigure` (+ `firewall/filter/search_rule` on renames) | Firewall: Aliases (+ Firewall: Rules [new] on renames) |
| `opnsense.filter_rule_list` / `.filter_rule_set` | `firewall/filter/search_rule`, `get_rule`, `set_rule`, `savepoint`, `apply/<revision>`, `cancelRollback/<revision>`, `revert/<revision>` | Firewall: Rules [new] |
| `opnsense.nat.forward.*` | `firewall/d_nat/*` (+ `diagnostics/interface/get_interface_config` on writes) | Firewall: NAT: Destination NAT (+ unknown for `get_interface_config`: no core ACL entry; `opnsense.privileges` probes it) |

Privilege names come from the opnsense/core master ACL files: [Unbound](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Unbound/ACL/ACL.xml), [Kea](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Kea/ACL/ACL.xml), [Wireguard](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Wireguard/ACL/ACL.xml), [Diagnostics](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Diagnostics/ACL/ACL.xml), [Core](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Core/ACL/ACL.xml), [Firewall](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Firewall/ACL/ACL.xml), [Cron](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Cron/ACL/ACL.xml).

`orca opnsense.privileges --name <endpoint>` probes each tool's read endpoint and lists the privileges that came back 403, with `actionRequired`: the UI path that grants each one. orca keeps it as a pending action item (`orca action list`, and the Actions page in the web UI); marking it done re-runs the probe. A 403 from any tool names the endpoint and the privilege it needs. Setting up the API user with every privilege: [docs/opnsense-setup.md](docs/opnsense-setup.md#part-14-orca-api-user).

### VPN tunnel health

`opnsense.vpn.health` reports, per WireGuard device, its `role` and the freshest peer handshake. A device with a gateway is `outbound` (an egress tunnel policy routing depends on) and is stale when its handshake is older than the threshold. A device with no gateway is `inbound` (a road-warrior server whose peers may idle): its handshake age is reported, but it is never stale and never counts against `healthy`. With System: Gateways unreadable the role is `unknown`. The report also lists the gateways on that device with their dpinger monitor state, and the enabled pass rules whose gateway is one of them, with each rule's source expanded through firewall aliases. A stale tunnel lists the hosts it strands. A gateway with monitoring disabled, no monitor IP, or dpinger status `none` is a finding naming the Monitor IP / Disable Gateway Monitoring setting. A 403 or 404 on any read becomes a finding naming the endpoint and privilege.

`opnsense.vpn.heal` (admin, `dryRun` previews) works on stale outbound tunnels only. An explicit `tunnel` naming an inbound instance, or any tunnel while gateways are unreadable, is refused. It goes least invasive first, re-reading the handshake after each step: reconfigure WireGuard (once per run, shared by every target), then disable and re-enable that one instance (refused unless System: Gateways and the firewall rules were readable, and refused when its gateway is default/upstream or a rule routes via a name that is not a plain gateway, since gateway-group membership is not in the API; re-enabled if anything fails mid-bounce), then enable a disabled PIAWireguard cron job, but only for a tunnel PIAWireguard plausibly manages (its instance or gateway name contains `pia`, or a PIA cron job names the instance or device); for any other tunnel that step is skipped with the reason. The OPNsense API cannot run a configd action on demand, so when the PIA cron job is missing or already enabled, `needs_shell` says to run `/conf/PIAWireguard.py` from the firewall shell. `wireguard/service/reconfigure` runs configd `wireguard configure` across all instances, but it restarts only an instance whose rendered config changed or whose interface is missing, so the bounce's two reconfigures (after the disable and after the enable) restart only the bounced instance and leave other tunnels, including one carrying the default route, running. Gateways and routes are never written.

### NAT port forwards

`opnsense.nat.forward.{list,set,delete}` manage destination NAT rules through `firewall/d_nat` (OPNsense 26.1+). `set` is an upsert keyed by description; orca stores and only touches rules prefixed `orca:` (pass `adopt` to take over an existing rule). Writes are admin-only and support `dryRun`.

Safety:

- OPNsense has no rollback for NAT (its savepoint/rollback timer restores filter rules only), so orca compensates itself and `rollback_protected` is always `false`. Before changing or deleting a rule it snapshots it with `get_rule`. If apply or the post-apply health check fails, orca undoes the write — deletes a created rule, restores an updated rule from the snapshot, or re-adds a deleted one — re-applies, and reports whether that worked. The undo needs the API reachable; if the change cut orca off, it fails and says so. Errors carry `compensated: true|false`.
- The health check only proves the OPNsense API still answers orca. It does not test that the forward works from the WAN side; there is no TCP probe in the plugin toolkit yet, so verify external reachability separately.
- Undoing a delete re-adds the rule from the snapshot, which gives it a **new uuid** (reported in the error). `associated-rule-id` is a deprecated field OPNsense always clears, so it is dropped. The rule's filter behaviour comes from its `pass` setting (Pass / Register rule / Manual), which is restored from the snapshot.
- `firewall/d_nat/apply` applies the whole NAT configuration, including any other changes staged in the GUI; the compensation re-apply does too.
- If `add_rule` saves but returns no uuid, orca finds the staged rule by its `orca:` description and deletes it before applying (reported as `compensated: true`); if it can't, the error names the description and says `compensated: false`.
- Only an exact `wan` counts as WAN. If the current or desired interface is anything else (`opt*` and multi-interface rules included), `allow_unprotected` is required.
- On non-WAN interfaces, forwards touching 22/80/443 (plus the endpoint's `management_ports`, comma-separated) are refused unless the destination is a literal host address that is not a firewall interface address.

### Interfaces, aliases and filter rules

- `opnsense.interface_list` returns every interface with its device (`vtnet1`, `vlan0.20`), identifier (`lan`, `wan`, `optN`), description, VLAN tag and parent device, IPv4 CIDRs, and up/down. VLANs that are not assigned to an interface are listed with no identifier. A 403 or 404 on either read becomes a finding naming the endpoint and privilege.
- `opnsense.alias_list` lists firewall aliases (name, type, content entries, description, enabled). `opnsense.alias_set` upserts an alias by name: type, content (repeat `--content`), description, `--disabled`, and `--rename-to` to rename an existing alias. Filter rules reference aliases by name, so a rename is refused while any MVC filter rule names the old alias in its source/destination net or port; the error lists those rules (uuid and description). An existing alias is snapshotted before the write; if `firewall/alias/reconfigure` or the health check fails, orca deletes the created alias or restores the snapshot and reconfigures again. Aliases have no OPNsense rollback, so `rollback_protected` is `false`.
- `opnsense.filter_rule_list` lists MVC filter rules (`firewall/filter`). `opnsense.filter_rule_set` edits one by uuid: `description`, `source_net`, `gateway` (empty for default routing), `enabled`; omitted fields keep their value. orca snapshots the rule, takes a `firewall/filter/savepoint`, writes, and applies against that revision, so OPNsense reverts by itself after 60 seconds unless the change is confirmed. When the API health check passes orca confirms with `cancelRollback`; when apply or the check fails it calls `revert/<revision>` at once, falling back to restoring the snapshot. `rollback_protected` is `true`.

Both writes are admin-only and support `dryRun`.

## Layout

- `src/` — the plugin (pure Rust): the `ServiceBackend` descriptor + `configure` / `status`.
- `docs/` — standalone operator notes (full Proxmox-VM setup walkthrough).
- [CAPABILITIES.md](CAPABILITIES.md) — the service-backend contract checklist.
- `assets/` — plugin icon.
