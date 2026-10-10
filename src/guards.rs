//! #16 correctness guards, read-only: route-to targets, tunnel MTU,
//! orphaned gateways and naming.

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::Value;
use serde::{Deserialize, Serialize};

use crate::pia::{PiaSelectors, choose_gateway, field_str, naming_mismatches, pia_gateways};
use crate::wireguard::tunnel_health;
use crate::{Config, OpnsenseError, SearchResult, get_json, truthy};

/// WireGuard over PIA needs the tunnel MTU at or below this.
pub const MAX_TUNNEL_MTU: u32 = 1420;

/// Not checkable over the REST API.
pub const MSS_UNSUPPORTED: &str = "MSS clamp: the interface MSS setting is not exposed by the \
     OPNsense REST API; check Interfaces > [PIA] > MSS (1380 for MTU 1420) by hand";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Guards {
    pub live_gateway: String,
    pub tunnel_interface: String,
    pub tunnel_mtu: Option<u32>,
    /// Broken guards; empty when all checkable guards hold.
    pub problems: Vec<String>,
    /// Worth a look but not wrong (naming).
    pub advisories: Vec<String>,
    /// Guards the REST API cannot check.
    pub unverified: Vec<String>,
    pub ok: bool,
}

struct Iface {
    identifier: String,
    device: String,
    mtu: Option<u32>,
}

async fn interfaces(client: &reqwest::Client, cfg: &Config) -> Result<Vec<Iface>, OpnsenseError> {
    let rows: SearchResult<Value> =
        get_json(client, &cfg.api_url("interfaces/overview/interfacesInfo")).await?;
    Ok(rows
        .rows
        .iter()
        .map(|r| Iface {
            identifier: field_str(r, "identifier"),
            device: field_str(r, "device"),
            mtu: field_str(r, "mtu").parse().ok(),
        })
        .collect())
}

/// Check the guards against the live PIA gateway (`sel.gateway`, else the
/// single enabled one) and tunnel (`sel.instance`).
pub async fn check(
    client: &reqwest::Client,
    cfg: &Config,
    sel: &PiaSelectors,
) -> Result<Guards, OpnsenseError> {
    let all: SearchResult<Value> =
        get_json(client, &cfg.api_url("routing/settings/searchGateway")).await?;
    let all_names: Vec<String> = all.rows.iter().map(|r| field_str(r, "name")).collect();
    let gws = pia_gateways(client, cfg).await?;
    let live = choose_gateway(&gws, sel.gateway.as_deref())?;
    let tunnel = tunnel_health(client, cfg, sel.instance.as_deref(), sel.stale_after_secs).await?;
    let ifaces = interfaces(client, cfg).await?;
    let rules: SearchResult<Value> =
        get_json(client, &cfg.api_url("firewall/filter/searchRule")).await?;

    let mut problems = Vec::new();
    for r in rules
        .rows
        .iter()
        .filter(|r| r.get("enabled").is_some_and(truthy))
    {
        let gw = field_str(r, "gateway");
        if gw.is_empty() {
            continue;
        }
        let label = match field_str(r, "description") {
            d if d.is_empty() => field_str(r, "uuid"),
            d => d,
        };
        if !all_names.contains(&gw) {
            problems.push(format!("rule {label} routes via missing gateway {gw}"));
        } else if gws.iter().any(|g| g.name == gw) && gw != live.name {
            problems.push(format!(
                "rule {label} routes via {gw}, not the live PIA gateway {}",
                live.name
            ));
        }
    }
    let tunnel_mtu = ifaces
        .iter()
        .find(|i| i.device == tunnel.interface)
        .and_then(|i| i.mtu);
    let mut unverified = vec![MSS_UNSUPPORTED.to_string()];
    match tunnel_mtu {
        Some(m) if m > MAX_TUNNEL_MTU => problems.push(format!(
            "{} MTU {m} is above {MAX_TUNNEL_MTU}",
            tunnel.interface
        )),
        Some(_) => {}
        None => unverified.push(format!("{} MTU not reported", tunnel.interface)),
    }
    for g in &gws {
        if !ifaces.iter().any(|i| i.identifier == g.interface) {
            problems.push(format!(
                "gateway {} is orphaned: interface {:?} does not exist",
                g.name, g.interface
            ));
        }
    }
    let advisories = naming_mismatches(&gws, &live)
        .into_iter()
        .map(|n| format!("{n} does not carry the live region's name"))
        .collect();
    Ok(Guards {
        live_gateway: live.name,
        tunnel_interface: tunnel.interface,
        tunnel_mtu,
        ok: problems.is_empty(),
        problems,
        advisories,
        unverified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pia::tests::GATEWAYS;
    use crate::testkit::run;
    use crate::wireguard::tests::SHOW;

    const IFACES_OK: &str = r#"{"rows":[
        {"identifier":"opt4","device":"wg4","mtu":"1420"},
        {"identifier":"opt3","device":"wg3","mtu":"1420"},
        {"identifier":"wan","device":"igb0","mtu":"1500"}]}"#;
    const IFACES_BAD: &str = r#"{"rows":[
        {"identifier":"opt4","device":"wg4","mtu":1500},
        {"identifier":"wan","device":"igb0","mtu":"1500"}]}"#;
    const RULES_OK: &str = r#"{"rows":[
        {"uuid":"r1","enabled":"1","gateway":"GW_PIA_VANCOUVER","description":"vpn hosts"},
        {"uuid":"r2","enabled":"1","gateway":""}]}"#;
    const RULES_BAD: &str = r#"{"rows":[
        {"uuid":"r1","enabled":"1","gateway":"GW_PIA_SWEDEN","description":"vpn hosts"},
        {"uuid":"r2","enabled":"1","gateway":"GW_GONE"},
        {"uuid":"r3","enabled":"0","gateway":"GW_GONE"}]}"#;

    fn go(ifaces: &'static str, rules: &'static str) -> Guards {
        let routes = [
            ("GET", "/api/routing/settings/searchGateway", 200, GATEWAYS),
            ("GET", "/api/wireguard/service/show", 200, SHOW),
            (
                "GET",
                "/api/interfaces/overview/interfacesInfo",
                200,
                ifaces,
            ),
            ("GET", "/api/firewall/filter/searchRule", 200, rules),
        ];
        let sel = PiaSelectors {
            stale_after_secs: 180,
            ..Default::default()
        };
        run(&routes, |c, cfg| async move { check(&c, &cfg, &sel).await })
            .0
            .unwrap()
    }

    #[test]
    fn clean_setup_passes_with_mss_unverified() {
        let g = go(IFACES_OK, RULES_OK);
        assert!(g.ok, "{:?}", g.problems);
        assert_eq!(g.tunnel_mtu, Some(1420));
        assert_eq!(g.unverified, [MSS_UNSUPPORTED]);
    }

    #[test]
    fn flags_stale_route_to_missing_gateway_mtu_and_orphans() {
        let g = go(IFACES_BAD, RULES_BAD);
        assert!(!g.ok);
        let p = g.problems.join("\n");
        assert!(
            p.contains("vpn hosts routes via GW_PIA_SWEDEN, not the live"),
            "{p}"
        );
        assert!(p.contains("r2 routes via missing gateway GW_GONE"), "{p}");
        assert!(!p.contains("r3"), "disabled rules are ignored: {p}");
        assert!(p.contains("wg4 MTU 1500 is above 1420"), "{p}");
        assert!(p.contains("GW_PIA_SWEDEN is orphaned"), "{p}");
    }
}
