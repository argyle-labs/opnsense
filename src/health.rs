//! `service.status` roll-up of the diagnostics registry checks.

use plugin_toolkit::reqwest;

use crate::host::{DEFAULT_CRIT_PCT, DEFAULT_WARN_PCT, Level, VarLogCheck, varlog};
use crate::insight::{InsightDiagnosis, InsightVerdict, LogSource, diagnose};
use crate::pia::{Check, KillSwitchState, PiaSelectors, PiaStatus, status as pia_status};
use crate::wireguard::{DEFAULT_STALE_AFTER_SECS, tunnel_health};
use crate::{Config, OpnsenseError};

/// Overall health, one finding per failing check, and checks that could not
/// be verified (which do not fail health).
#[derive(Debug, Clone, PartialEq)]
pub struct Rollup {
    pub healthy: bool,
    pub findings: Vec<String>,
    pub unverified: Vec<String>,
    /// Hygiene issues that do not affect traffic.
    pub advisories: Vec<String>,
}

/// Every check result the roll-up summarises.
pub(crate) struct Inputs {
    pub insight: Check<InsightDiagnosis>,
    /// `None` when the box has no PIA WireGuard instance.
    pub pia: Option<PiaStatus>,
    pub varlog: Check<VarLogCheck>,
    pub bloat: Check<crate::insight::BloatCheck>,
    /// `None` when the box has no PIA WireGuard instance.
    pub regions: Option<Check<Vec<crate::pia_servers::RegionCheck>>>,
}

pub(crate) fn summarize(i: &Inputs) -> Rollup {
    let (insight, pia) = (&i.insight, i.pia.as_ref());
    let mut findings = Vec::new();
    let mut unverified = Vec::new();
    let mut advisories = Vec::new();
    match &i.varlog {
        Check::Ok { value } if value.level != Level::Ok => findings.push(format!(
            "host /var/log {}% full ({:?}){}; {}",
            value.mount.as_ref().map(|m| m.used_pct).unwrap_or(0),
            value.level,
            if value.ram_disk { " on a RAM disk" } else { "" },
            value.remedy.as_deref().unwrap_or("")
        )),
        Check::Error { message } => unverified.push(format!("host /var/log: {message}")),
        Check::Ok { .. } => {}
    }
    match &i.bloat {
        Check::Ok { value } if value.at_risk => findings.push(format!(
            "insight database growth risk (fs {:?}, high-cardinality: {}); {}",
            value.fs_level,
            if value.high_cardinality.is_empty() {
                "none".to_string()
            } else {
                value.high_cardinality.join(", ")
            },
            value.remedy.as_deref().unwrap_or("")
        )),
        Check::Error { message } => unverified.push(format!("insight database growth: {message}")),
        Check::Ok { .. } => {}
    }
    match insight {
        Check::Ok { value } => match value.verdict {
            InsightVerdict::Corrupt | InsightVerdict::Down => findings.push(format!(
                "insight: {:?}; {}",
                value.verdict,
                value.remedy.as_deref().unwrap_or("")
            )),
            InsightVerdict::Disabled | InsightVerdict::Healthy => {}
        },
        Check::Error { message } => findings.push(format!("insight: unreadable: {message}")),
    }
    if let Some(p) = pia {
        match &p.tunnel {
            Check::Ok { value } if !value.healthy => findings.push(format!(
                "pia: no handshake within {}s on {}",
                value.stale_after_secs, value.interface
            )),
            Check::Error { message } => findings.push(format!("pia tunnel: {message}")),
            Check::Ok { .. } => {}
        }
        if let Check::Error { message } = &p.forwarded_port {
            findings.push(format!("pia port alias: {message}"));
        }
        match &p.kill_switch {
            Check::Ok { value } if value.state == KillSwitchState::Missing => {
                findings.push(format!(
                    "pia kill switch missing: {}",
                    value.note.as_deref().unwrap_or("")
                ))
            }
            Check::Ok { value } if value.state == KillSwitchState::Unknown => {
                unverified.push(format!(
                    "pia kill switch {}",
                    value.note.as_deref().unwrap_or("unknown")
                ))
            }
            Check::Error { message } => findings.push(format!("pia kill switch: {message}")),
            Check::Ok { .. } => {}
        }
        match &p.inbound_forwards {
            Check::Ok { value } if !value.iter().any(|f| f.matches_forwarded_port) => {
                findings.push("pia: no inbound port-forward carries the forwarded port".into())
            }
            Check::Error { message } => findings.push(format!("pia inbound NAT: {message}")),
            Check::Ok { .. } => {}
        }
        advisories.extend(
            p.monitor_antipatterns
                .iter()
                .map(|m| format!("pia gateway {} {}", m.gateway, m.problem)),
        );
        match &i.regions {
            Some(Check::Ok { value }) => findings.extend(value.iter().flat_map(|c| {
                c.problems
                    .iter()
                    .map(move |p| format!("pia region ({}): {p}", c.peer))
            })),
            Some(Check::Error { message }) => unverified.push(format!("pia region: {message}")),
            None => {}
        }
        if !p.stale_gateways.is_empty() {
            findings.push(format!(
                "pia: stale gateways enabled but down: {}",
                p.stale_gateways.join(", ")
            ));
        }
    }
    Rollup {
        healthy: findings.is_empty(),
        findings,
        unverified,
        advisories,
    }
}

/// Run Insight and (when a `*pia*` WireGuard instance exists) PIA checks.
pub async fn rollup(client: &reqwest::Client, cfg: &Config, log: &LogSource) -> Rollup {
    let insight: Check<InsightDiagnosis> = diagnose(client, cfg, log).await.into();
    let pia = match tunnel_health(client, cfg, None, DEFAULT_STALE_AFTER_SECS).await {
        Err(OpnsenseError::NotFound { .. }) => None,
        _ => Some(
            pia_status(
                client,
                cfg,
                &PiaSelectors {
                    stale_after_secs: DEFAULT_STALE_AFTER_SECS,
                    ..Default::default()
                },
            )
            .await,
        ),
    };
    let varlog = varlog(client, cfg, DEFAULT_WARN_PCT, DEFAULT_CRIT_PCT)
        .await
        .into();
    let bloat = crate::insight::bloat(
        client,
        cfg,
        crate::insight::DEFAULT_MAX_CACHE_ADDRESSES,
        DEFAULT_WARN_PCT,
        DEFAULT_CRIT_PCT,
    )
    .await
    .into();
    let regions = match &pia {
        None => None,
        Some(_) => Some(region_checks_public(client, cfg).await.into()),
    };
    summarize(&Inputs {
        insight,
        pia,
        varlog,
        bloat,
        regions,
    })
}

/// How long `service.status` reuses a fetched PIA server list.
pub const SERVER_LIST_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// A value fetched at most once per TTL.
pub(crate) struct TtlCache<T> {
    slot: std::sync::Mutex<Option<(std::time::Instant, T)>>,
}

impl<T: Clone> TtlCache<T> {
    pub(crate) const fn new() -> Self {
        Self {
            slot: std::sync::Mutex::new(None),
        }
    }

    pub(crate) fn get(&self, now: std::time::Instant, ttl: std::time::Duration) -> Option<T> {
        let slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        slot.as_ref()
            .filter(|(at, _)| now.duration_since(*at) < ttl)
            .map(|(_, v)| v.clone())
    }

    pub(crate) fn put(&self, now: std::time::Instant, v: T) {
        *self.slot.lock().unwrap_or_else(|p| p.into_inner()) = Some((now, v));
    }
}

static SERVER_LIST: TtlCache<Vec<crate::pia_servers::PiaRegion>> = TtlCache::new();

/// Region checks against PIA's public server list (fetched from orca, cached
/// for [`SERVER_LIST_TTL`]).
async fn region_checks_public(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<crate::pia_servers::RegionCheck>, OpnsenseError> {
    let now = std::time::Instant::now();
    let regions = match SERVER_LIST.get(now, SERVER_LIST_TTL) {
        Some(r) => r,
        None => {
            let public = plugin_toolkit::api_client::ApiClientBuilder::new()
                .build()
                .map_err(|e| OpnsenseError::Transport(format!("client build: {e}")))?;
            let r = crate::pia_servers::fetch(&public, false).await?;
            SERVER_LIST.put(now, r.clone());
            r
        }
    };
    crate::pia::region_checks(client, cfg, &regions, None, None).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Route, run};

    const ENABLED: &str = r#"{"netflow":1,"local":1}"#;
    const RUNNING: &str = r#"{"rows":[{"name":"flowd_aggregate","running":1}]}"#;
    const NO_LOG: &str = r#"{"rows":[]}"#;
    const NO_WG: &str = r#"{"rows":[]}"#;

    fn base<'a>(show: &'a str, services: &'a str) -> Vec<Route<'a>> {
        vec![
            ("GET", "/api/diagnostics/netflow/isEnabled", 200, ENABLED),
            ("GET", "/api/core/service/search", 200, services),
            ("POST", "/api/diagnostics/log/core/system", 200, NO_LOG),
            ("GET", "/api/wireguard/service/show", 200, show),
            ("GET", "/api/diagnostics/system/systemDisk", 200, OK_DISK),
            ("GET", "/api/diagnostics/netflow/cacheStats", 200, "{}"),
            (
                "GET",
                "/vpninfo/servers/v6",
                200,
                crate::pia_servers::tests::LIST,
            ),
            (
                "GET",
                "/api/wireguard/client/searchClient",
                200,
                PIA_CLIENTS,
            ),
        ]
    }

    const PIA_CLIENTS: &str = r#"{"rows":[{"uuid":"a","name":"pia-ca","enabled":"1","serveraddress":"198.51.100.1","servers":"PIA"}]}"#;

    #[test]
    fn ttl_cache_expires() {
        let c: TtlCache<u8> = TtlCache::new();
        let t0 = std::time::Instant::now();
        let ttl = std::time::Duration::from_secs(300);
        assert_eq!(c.get(t0, ttl), None);
        c.put(t0, 7);
        assert_eq!(
            c.get(t0 + std::time::Duration::from_secs(299), ttl),
            Some(7)
        );
        assert_eq!(c.get(t0 + ttl, ttl), None);
    }

    #[test]
    fn a_non_port_forward_region_is_a_finding() {
        let mut routes = base(crate::wireguard::tests::SHOW, RUNNING);
        let east = r#"{"rows":[{"uuid":"a","name":"pia-east","enabled":"1","serveraddress":"198.51.100.9","servers":"PIA"}]}"#;
        routes.insert(0, ("GET", "/api/wireguard/client/searchClient", 200, east));
        routes.extend(
            crate::pia::tests::status_routes(crate::pia::tests::RULES)
                .into_iter()
                .skip(1),
        );
        let search = r#"{"rows":[{"uuid":"1111-2222","name":"pia_vancouver_port","type":"port","description":"","enabled":"1"}]}"#;
        routes.push(("GET", "/api/firewall/alias/searchItem", 200, search));
        let r = go(&routes);
        assert!(!r.healthy);
        assert!(
            r.findings
                .iter()
                .any(|f| f.starts_with("pia region (pia-east): region us_east")),
            "{r:?}"
        );
    }

    #[test]
    fn insight_growth_risk_is_a_finding() {
        let mut routes = base(NO_WG, RUNNING);
        let hot = r#"{"n":{"if":"igb0","SrcIPaddresses":9000,"DstIPaddresses":1}}"#;
        routes.insert(0, ("GET", "/api/diagnostics/netflow/cacheStats", 200, hot));
        let r = go(&routes);
        assert!(!r.healthy);
        assert!(r.findings[0].contains("high-cardinality: igb0"), "{r:?}");
    }

    const OK_DISK: &str =
        r#"{"devices":[{"device":"tmpfs","type":"tmpfs","mountpoint":"/var/log","used_pct":20}]}"#;

    #[test]
    fn a_full_varlog_ram_disk_is_a_finding() {
        let mut routes = base(NO_WG, RUNNING);
        routes.insert(
            0,
            (
                "GET",
                "/api/diagnostics/system/systemDisk",
                200,
                crate::host::tests::DISK,
            ),
        );
        let r = go(&routes);
        assert!(!r.healthy);
        assert!(
            r.findings[0].starts_with("host /var/log 97% full (Critical) on a RAM disk"),
            "{r:?}"
        );
    }

    fn go(routes: &[Route<'_>]) -> Rollup {
        run(routes, |c, cfg| async move {
            rollup(&c, &cfg, &LogSource::system_since(0)).await
        })
        .0
    }

    #[test]
    fn healthy_box_without_pia_skips_pia_checks() {
        let r = go(&base(NO_WG, RUNNING));
        assert!(r.healthy, "{r:?}");
    }

    #[test]
    fn insight_down_is_a_finding() {
        let r = go(&base(
            NO_WG,
            r#"{"rows":[{"name":"flowd_aggregate","running":0}]}"#,
        ));
        assert!(!r.healthy);
        assert!(r.findings[0].starts_with("insight: Down"), "{r:?}");
    }

    #[test]
    fn full_pia_stack_rolls_up_healthy() {
        let mut routes = base(crate::wireguard::tests::SHOW, RUNNING);
        routes.extend(
            crate::pia::tests::status_routes(crate::pia::tests::RULES)
                .into_iter()
                .skip(1),
        );
        // Discovery path for the alias (no --alias in the roll-up).
        let search = r#"{"rows":[{"uuid":"1111-2222","name":"pia_vancouver_port","type":"port","description":"","enabled":"1"}]}"#;
        routes.push(("GET", "/api/firewall/alias/searchItem", 200, search));
        let r = go(&routes);
        assert!(r.healthy, "{r:?}");
        assert!(r.advisories[0].contains("monitors the PIA VIP"), "{r:?}");
    }

    #[test]
    fn stale_gateways_are_a_finding() {
        let gws = r#"{"rows":[
            {"uuid":"g1","name":"GW_PIA_VANCOUVER","gateway":"10.20.128.1","disabled":false,"status":"Online"},
            {"uuid":"g2","name":"GW_PIA_SWEDEN","gateway":"10.9.128.1","disabled":false,"status":"Offline"}]}"#;
        let mut routes = base(crate::wireguard::tests::SHOW, RUNNING);
        let mut st = crate::pia::tests::status_routes(crate::pia::tests::RULES);
        st[3] = ("GET", "/api/routing/settings/searchGateway", 200, gws);
        routes.extend(st.into_iter().skip(1));
        let search = r#"{"rows":[{"uuid":"1111-2222","name":"pia_vancouver_port","type":"port","description":"","enabled":"1"}]}"#;
        routes.push(("GET", "/api/firewall/alias/searchItem", 200, search));
        // Two enabled PIA gateways: the kill-switch check needs --gateway, so it errors too.
        let r = go(&routes);
        assert!(!r.healthy);
        assert!(
            r.findings
                .iter()
                .any(|f| f == "pia: stale gateways enabled but down: GW_PIA_SWEDEN"),
            "{r:?}"
        );
    }

    #[test]
    fn pia_failures_are_listed() {
        let stale = r#"{"rows":[
            {"if":"wg4","type":"interface","ifname":"PIA"},
            {"if":"wg4","type":"peer","ifname":"PIA","name":"p","latest-handshake-age":999}]}"#;
        let mut routes = base(stale, RUNNING);
        routes.extend(
            crate::pia::tests::status_routes(r#"{"rows":[]}"#)
                .into_iter()
                .skip(1),
        );
        routes.push((
            "GET",
            "/api/firewall/alias/searchItem",
            200,
            r#"{"rows":[]}"#,
        ));
        let r = go(&routes);
        assert!(!r.healthy);
        let all = r.findings.join("\n");
        assert!(all.contains("no handshake within 180s on wg4"), "{all}");
        assert!(all.contains("pia port alias"), "{all}");
        assert!(r.unverified[0].contains("unknown (legacy rules)"), "{r:?}");
        assert!(all.contains("no inbound port-forward"), "{all}");
    }
}
