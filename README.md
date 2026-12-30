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

The plugin registers no operations of its own. orca reaches it only through core seams:

| Seam | What opnsense provides |
|---|---|
| `service` | `service.status`: the Unbound resolver run state of a registered endpoint. |
| `tunnel` | `tunnel.list`: every WireGuard device on each enabled endpoint, with its peers and last handshakes. `tunnel.port_alias_set`: sets an existing firewall **port** alias to an exact port list (the PIA forwarded-port alias). It never creates an alias, refuses a non-port alias or one present on several endpoints, and undoes the write if the alias reconfigure or the API health check fails. `tunnel.apply` is refused. |

Endpoints are registered through the generated endpoint registry (`#[endpoint_resource]`): name, routes, API key and secret, `insecure`, `enabled`, `management_ports`.

### Capabilities awaiting a core seam

The plugin keeps these as plain Rust functions with no operation registered. Each lands when its seam exists in orca core:

| Capability | Seam it needs |
|---|---|
| Unbound host overrides and DoT upstreams | `dns` (Record and Upstream verbs) via a `RouteRealizer` |
| Kea DHCP reservations | `network` (Reservation verbs) via a `RouteRealizer` |
| NAT port forwards, firewall aliases, filter rules, interfaces | `network` (Forward, Rule, Interface verbs) |
| VPN tunnel health and heal, NetFlow health and repair | `health` (Probe and Remediate) |
| API privilege probe | `instance` (Verify) |

The route realizer contract is safety-bound: it only ever touches entries the route owns, and nothing it does may take the gateway down. The existing write paths already follow this: NAT writes only touch `orca:`-prefixed rules, filter-rule edits run under an OPNsense savepoint that auto-reverts, and VPN heal never writes gateways or routes.

### API privileges

OPNsense checks every API call against the privileges of the user that owns the API key, and answers `403 Forbidden` when one is missing. Grant these in *System → Access → Groups* (or *Users*) → *Assigned Privileges* for the API key's user or its group:

| Seam | Endpoint(s) | Privilege |
|---|---|---|
| `service.status` | `GET unbound/service/status` | Services: Unbound |
| `tunnel.list` | `GET wireguard/service/show` | VPN: WireGuard: Status |
| `tunnel.port_alias_set` | `firewall/alias/searchItem`, `getItem`, `setItem`, `reconfigure` | Firewall: Aliases |

Privilege names come from the opnsense/core master ACL files: [Unbound](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Unbound/ACL/ACL.xml), [Wireguard](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Wireguard/ACL/ACL.xml), [Firewall](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Firewall/ACL/ACL.xml). Setting up the API user: [docs/opnsense-setup.md](docs/opnsense-setup.md#part-14-orca-api-user).

## Layout

- `src/` — the plugin (pure Rust): the `service` and `tunnel` seam implementations and the OPNsense API functions behind them.
- `docs/` — standalone operator notes (full Proxmox-VM setup walkthrough).
- [CAPABILITIES.md](CAPABILITIES.md) — the service-backend contract checklist.
- `assets/` — plugin icon.
