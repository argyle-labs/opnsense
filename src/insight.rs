//! Insight (NetFlow aggregator) health: detect the corrupt-database crash loop.
//!
//! `flowd_aggregate.py` logs `flowd aggregate died with message <traceback>` to
//! syslog when it crashes; a malformed SQLite file under `/var/netflow` makes it
//! die on every start, so Insight stops updating while the service looks
//! configured.

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::{Config, OpnsenseError, SearchResult, get_json, post_json, query_escape, truthy};

/// The rc service name OPNsense registers for the Insight aggregator.
pub const AGGREGATOR_SERVICE: &str = "flowd_aggregate";

/// Prefix of the crash line `flowd_aggregate.py` writes to syslog.
const CRASH_PHRASE: &str = "flowd aggregate died";

/// Crash messages that mean an on-disk database is unreadable.
const CORRUPTION_SIGNATURES: &[&str] = &[
    "database disk image is malformed",
    "file is not a database",
    "sqlite3.DatabaseError",
];

/// A busy database is transient, not corrupt.
const NOT_CORRUPTION: &str = "database is locked";

/// Overall Insight verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InsightVerdict {
    /// Local flow collection is off; there is no aggregator to check.
    Disabled,
    Healthy,
    /// Enabled but not running, with no corruption evidence.
    Down,
    /// Not running, and it crashed on an unreadable database inside the window.
    Corrupt,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InsightDiagnosis {
    pub verdict: InsightVerdict,
    pub netflow_enabled: bool,
    pub local_collection: bool,
    /// `None` when the service list has no aggregator row.
    pub aggregator_running: Option<bool>,
    /// Matching crash lines from the system log, newest first as returned.
    pub evidence: Vec<String>,
    /// What to run next, if anything.
    pub remedy: Option<String>,
}

/// Which log the crash lines are searched in (`/api/diagnostics/log/<module>/<scope>`).
#[derive(Debug, Clone)]
pub struct LogSource {
    pub module: String,
    pub scope: String,
    /// Only lines at or after this unix time are considered.
    pub valid_from: u64,
    pub max_rows: u32,
}

impl LogSource {
    /// `core/system`, the catch-all log `flowd_aggregate.py` syslogs into.
    pub fn system_since(valid_from: u64) -> Self {
        Self {
            module: "core".into(),
            scope: "system".into(),
            valid_from,
            max_rows: 50,
        }
    }
}

#[derive(Debug, Deserialize)]
struct LogRow {
    #[serde(default)]
    line: String,
}

#[derive(Debug, Deserialize)]
struct ServiceRow {
    #[serde(default)]
    name: String,
    #[serde(default)]
    running: Value,
}

/// Read-only Insight health check over the REST API:
/// `GET diagnostics/netflow/isEnabled`, `GET core/service/search`, and a
/// crash-line search of the system log.
pub async fn diagnose(
    client: &reqwest::Client,
    cfg: &Config,
    log: &LogSource,
) -> Result<InsightDiagnosis, OpnsenseError> {
    let enabled: Value = get_json(client, &cfg.api_url("diagnostics/netflow/isEnabled")).await?;
    let netflow_enabled = enabled.get("netflow").is_some_and(truthy);
    let local_collection = enabled.get("local").is_some_and(truthy);

    let services: SearchResult<ServiceRow> =
        get_json(client, &cfg.api_url("core/service/search")).await?;
    let aggregator_running = services
        .rows
        .iter()
        .find(|r| r.name == AGGREGATOR_SERVICE)
        .map(|r| truthy(&r.running));

    // Only `searchPhrase`/`validFrom` are read from the query string server-side;
    // paging is read from the POST body.
    let url = cfg.api_url(&format!(
        "diagnostics/log/{}/{}?searchPhrase={}&validFrom={}",
        log.module,
        log.scope,
        query_escape(CRASH_PHRASE),
        log.valid_from
    ));
    let body = json!({
        "current": 1,
        "rowCount": log.max_rows,
        "searchPhrase": CRASH_PHRASE,
        "validFrom": log.valid_from.to_string(),
    });
    let rows: SearchResult<LogRow> =
        plugin_toolkit::serde_json::from_value(post_json(client, &url, &body).await?)
            .map_err(|e| OpnsenseError::Malformed(format!("log search: {e}")))?;
    let evidence: Vec<String> = rows
        .rows
        .into_iter()
        .map(|r| r.line)
        .filter(|l| {
            !l.contains(NOT_CORRUPTION) && CORRUPTION_SIGNATURES.iter().any(|sig| l.contains(sig))
        })
        .collect();

    let verdict = if !local_collection {
        InsightVerdict::Disabled
    } else if aggregator_running == Some(true) {
        // A running aggregator has opened its databases since any older crash.
        InsightVerdict::Healthy
    } else if !evidence.is_empty() {
        InsightVerdict::Corrupt
    } else {
        InsightVerdict::Down
    };
    let remedy = match verdict {
        InsightVerdict::Corrupt => Some(
            "flush the NetFlow databases and restart the aggregator (opnsense.insight.repair)"
                .to_string(),
        ),
        InsightVerdict::Down => Some(format!("start the {AGGREGATOR_SERVICE} service")),
        InsightVerdict::Disabled | InsightVerdict::Healthy => None,
    };
    Ok(InsightDiagnosis {
        verdict,
        netflow_enabled,
        local_collection,
        aggregator_running,
        evidence,
        remedy,
    })
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct InsightRepair {
    pub diagnosis: InsightDiagnosis,
    /// False when the verdict is `disabled`, or not `corrupt` without `force`.
    pub warranted: bool,
    pub dry_run: bool,
    pub executed: bool,
    /// Aggregator state read back after the repair.
    pub running_after: Option<bool>,
    pub steps: Vec<String>,
    /// Set when a step failed after the databases were already flushed.
    pub error: Option<String>,
}

/// Repair a corrupt Insight database. Dry run unless `execute`; without
/// `force` it only acts on a `corrupt` verdict.
///
/// `diagnostics/netflow/reset` runs configd `netflow flush`: stop flowd and
/// the aggregator, delete `/var/netflow/*.sqlite` and `flowd.log*`, start
/// both. The aggregator is then restarted through the service API so its
/// pidfile is rewritten. All collected Insight history is lost.
pub async fn repair(
    client: &reqwest::Client,
    cfg: &Config,
    log: &LogSource,
    execute: bool,
    force: bool,
) -> Result<InsightRepair, OpnsenseError> {
    let diagnosis = diagnose(client, cfg, log).await?;
    // Without local collection there is no aggregator to restart.
    let warranted = diagnosis.verdict != InsightVerdict::Disabled
        && (force || diagnosis.verdict == InsightVerdict::Corrupt);
    let mut out = InsightRepair {
        diagnosis,
        warranted,
        dry_run: !execute,
        executed: false,
        running_after: None,
        error: None,
        steps: if warranted {
            vec![
                "POST diagnostics/netflow/reset (flush NetFlow databases; Insight history is lost)"
                    .to_string(),
                format!("POST core/service/restart/{AGGREGATOR_SERVICE}"),
            ]
        } else {
            Vec::new()
        },
    };
    if !execute || !warranted {
        return Ok(out);
    }
    let reset = post_json(
        client,
        &cfg.api_url("diagnostics/netflow/reset"),
        &json!({}),
    )
    .await?;
    let status = reset.get("status").and_then(Value::as_str).unwrap_or("");
    if status.is_empty() || status == "failed" {
        return Err(OpnsenseError::Rejected {
            result: status.to_string(),
            body: reset.to_string(),
        });
    }
    // The flush is done: from here the plan is reported as executed, with any
    // later failure attached rather than returned as a bare error.
    out.executed = true;
    let restart = post_json(
        client,
        &cfg.api_url(&format!("core/service/restart/{AGGREGATOR_SERVICE}")),
        &json!({}),
    )
    .await;
    match restart {
        Ok(v) if v.get("result").and_then(Value::as_str) == Some("ok") => {}
        Ok(v) => out.error = Some(format!("aggregator restart rejected: {v}")),
        Err(e) => out.error = Some(format!("aggregator restart: {e}")),
    }
    match get_json::<SearchResult<ServiceRow>>(client, &cfg.api_url("core/service/search")).await {
        Ok(services) => {
            out.running_after = services
                .rows
                .iter()
                .find(|r| r.name == AGGREGATOR_SERVICE)
                .map(|r| truthy(&r.running));
        }
        Err(e) if out.error.is_none() => out.error = Some(format!("read-back: {e}")),
        Err(_) => {}
    }
    Ok(out)
}

/// Distinct source or destination addresses in one interface's flow cache at
/// which the per-address aggregates are expected to grow fast.
pub const DEFAULT_MAX_CACHE_ADDRESSES: u64 = 5_000;

/// No endpoint lists `/var/netflow/*.sqlite` sizes; this check uses the signals
/// that are exposed instead.
pub const DB_SIZES_UNSUPPORTED: &str =
    "per-database sizes under /var/netflow are not exposed by the REST API";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CacheNode {
    pub interface: String,
    pub src_addresses: u64,
    pub dst_addresses: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BloatCheck {
    /// The filesystem holding `/var/netflow`.
    pub netflow_fs: Option<crate::host::Mount>,
    pub fs_level: crate::host::Level,
    pub cache: Vec<CacheNode>,
    /// Interfaces whose flow cache exceeds the address threshold.
    pub high_cardinality: Vec<String>,
    pub at_risk: bool,
    pub sizes: String,
    pub remedy: Option<String>,
}

pub(crate) fn bloat_of(
    mounts: &[crate::host::Mount],
    stats: &Value,
    max_addresses: u64,
    warn: u8,
    crit: u8,
) -> BloatCheck {
    use crate::wireguard::as_u64;
    let netflow_fs = crate::host::mount_for(mounts, "/var/netflow").cloned();
    let fs_level = netflow_fs
        .as_ref()
        .map(|m| crate::host::level(m.used_pct, warn, crit))
        .unwrap_or(crate::host::Level::Ok);
    let mut cache: Vec<CacheNode> = stats
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(node, v)| CacheNode {
                    interface: v
                        .get("if")
                        .and_then(Value::as_str)
                        .unwrap_or(node)
                        .to_string(),
                    src_addresses: v.get("SrcIPaddresses").and_then(as_u64).unwrap_or(0),
                    dst_addresses: v.get("DstIPaddresses").and_then(as_u64).unwrap_or(0),
                })
                .collect()
        })
        .unwrap_or_default();
    cache.sort_by(|a, b| a.interface.cmp(&b.interface));
    let high_cardinality: Vec<String> = cache
        .iter()
        .filter(|c| c.src_addresses.max(c.dst_addresses) >= max_addresses)
        .map(|c| c.interface.clone())
        .collect();
    let at_risk = fs_level != crate::host::Level::Ok || !high_cardinality.is_empty();
    let remedy = at_risk.then(|| {
        "narrow NetFlow capture (exclude the high-volume interface/path), cap retention, \
         or disable Insight if unused"
            .to_string()
    });
    BloatCheck {
        netflow_fs,
        fs_level,
        cache,
        high_cardinality,
        at_risk,
        sizes: DB_SIZES_UNSUPPORTED.to_string(),
        remedy,
    }
}

/// `insight.db_bloat`: filesystem headroom under `/var/netflow`
/// (`diagnostics/system/systemDisk`) and flow-cache address cardinality
/// (`diagnostics/netflow/cacheStats`), the precursor of oversized 5-minute
/// databases. Read-only.
pub async fn bloat(
    client: &reqwest::Client,
    cfg: &Config,
    max_addresses: u64,
    warn: u8,
    crit: u8,
) -> Result<BloatCheck, OpnsenseError> {
    let mounts = crate::host::mounts(client, cfg).await?;
    let stats: Value = get_json(client, &cfg.api_url("diagnostics/netflow/cacheStats")).await?;
    Ok(bloat_of(&mounts, &stats, max_addresses, warn, crit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};

    const ENABLED: &str = r#"{"netflow":1,"local":1}"#;
    const RUNNING: &str = r#"{"rows":[{"id":"flowd","name":"flowd","running":1},{"id":"flowd_aggregate","name":"flowd_aggregate","running":1}]}"#;
    const STOPPED: &str = r#"{"rows":[{"name":"flowd_aggregate","running":0}]}"#;
    const NO_LOG: &str = r#"{"rows":[],"total":0}"#;
    const MALFORMED: &str = r#"{"rows":[
        {"line":"flowd aggregate died with message Traceback ... sqlite3.DatabaseError: database disk image is malformed"},
        {"line":"flowd aggregate died with message Traceback ... KeyboardInterrupt"}
    ]}"#;

    fn diag(enabled: &str, services: &str, log: &str) -> (InsightDiagnosis, Vec<Seen>) {
        let routes: [Route; 3] = [
            ("GET", "/api/diagnostics/netflow/isEnabled", 200, enabled),
            ("GET", "/api/core/service/search", 200, services),
            ("POST", "/api/diagnostics/log/core/system", 200, log),
        ];
        let (out, seen) = run(&routes, |c, cfg| async move {
            diagnose(&c, &cfg, &LogSource::system_since(1_700_000_000)).await
        });
        (out.unwrap(), seen)
    }

    #[test]
    fn healthy_when_running_without_crash_lines() {
        let (d, _) = diag(ENABLED, RUNNING, NO_LOG);
        assert_eq!(d.verdict, InsightVerdict::Healthy);
        assert_eq!(d.aggregator_running, Some(true));
        assert!(d.remedy.is_none());
    }

    #[test]
    fn corrupt_on_malformed_database_crash_while_stopped() {
        let (d, _) = diag(ENABLED, STOPPED, MALFORMED);
        assert_eq!(d.verdict, InsightVerdict::Corrupt);
        assert_eq!(
            d.evidence.len(),
            1,
            "non-corruption crashes are not evidence"
        );
        assert!(d.evidence[0].contains("malformed"));
        assert!(d.remedy.unwrap().contains("opnsense.insight.repair"));
    }

    #[test]
    fn running_aggregator_with_old_crash_lines_is_healthy() {
        let (d, _) = diag(ENABLED, RUNNING, MALFORMED);
        assert_eq!(d.verdict, InsightVerdict::Healthy);
        assert_eq!(d.evidence.len(), 1, "evidence is still reported");
        assert!(d.remedy.is_none());
    }

    #[test]
    fn locked_database_is_not_corruption() {
        let locked = r#"{"rows":[{"line":"flowd aggregate died with message sqlite3.OperationalError: database is locked"},
            {"line":"flowd aggregate died with message sqlite3.DatabaseError: database is locked"}]}"#;
        let (d, _) = diag(ENABLED, STOPPED, locked);
        assert!(d.evidence.is_empty());
        assert_eq!(d.verdict, InsightVerdict::Down);
    }

    #[test]
    fn down_when_stopped_without_evidence() {
        let (d, _) = diag(ENABLED, STOPPED, NO_LOG);
        assert_eq!(d.verdict, InsightVerdict::Down);
        assert_eq!(d.aggregator_running, Some(false));
    }

    #[test]
    fn disabled_when_local_collection_off() {
        let (d, _) = diag(r#"{"netflow":1,"local":0}"#, r#"{"rows":[]}"#, MALFORMED);
        assert_eq!(d.verdict, InsightVerdict::Disabled);
        assert_eq!(d.aggregator_running, None);
    }

    #[test]
    fn diagnose_is_read_only_and_scopes_the_log_search() {
        let (_, seen) = diag(ENABLED, RUNNING, NO_LOG);
        assert_eq!(seen.len(), 3);
        let search = &seen[2];
        assert_eq!(search.method, "POST", "the log API only searches on POST");
        assert!(
            search
                .url
                .contains("searchPhrase=flowd%20aggregate%20died&validFrom=1700000000"),
            "{}",
            search.url
        );
        assert!(search.body.contains(r#""rowCount":50"#), "{}", search.body);
        assert!(seen[..2].iter().all(|s| s.method == "GET"));
    }

    fn repair_run(
        log: &str,
        reset: &str,
        execute: bool,
        force: bool,
    ) -> (Result<InsightRepair, OpnsenseError>, Vec<Seen>) {
        let routes: Vec<Route> = vec![
            ("GET", "/api/diagnostics/netflow/isEnabled", 200, ENABLED),
            ("GET", "/api/core/service/search", 200, STOPPED),
            ("GET", "/api/core/service/search", 200, RUNNING),
            ("POST", "/api/diagnostics/log/core/system", 200, log),
            ("POST", "/api/diagnostics/netflow/reset", 200, reset),
            (
                "POST",
                "/api/core/service/restart/flowd_aggregate",
                200,
                r#"{"result":"ok"}"#,
            ),
        ];
        run(&routes, |c, cfg| async move {
            repair(&c, &cfg, &LogSource::system_since(0), execute, force).await
        })
    }

    const FLUSHED: &str = r#"{"status":"flush all local netflow data\n"}"#;

    #[test]
    fn repair_is_dry_run_by_default() {
        let (r, seen) = repair_run(MALFORMED, FLUSHED, false, false);
        let r = r.unwrap();
        assert!(r.warranted && r.dry_run && !r.executed);
        assert_eq!(r.steps.len(), 2);
        assert!(
            !seen
                .iter()
                .any(|s| s.path().contains("reset") || s.path().contains("restart"))
        );
    }

    #[test]
    fn repair_execute_flushes_then_restarts_and_reads_back() {
        let (r, seen) = repair_run(MALFORMED, FLUSHED, true, false);
        let r = r.unwrap();
        assert!(r.executed);
        assert_eq!(r.running_after, Some(true));
        let posts: Vec<&str> = seen
            .iter()
            .filter(|s| s.method == "POST" && !s.path().contains("/log/"))
            .map(|s| s.path())
            .collect();
        assert_eq!(posts.len(), 2);
        assert!(posts[0].ends_with("/diagnostics/netflow/reset"));
        assert!(posts[1].ends_with("/core/service/restart/flowd_aggregate"));
    }

    #[test]
    fn repair_refuses_without_corruption_unless_forced() {
        let (r, seen) = repair_run(NO_LOG, FLUSHED, true, false);
        let r = r.unwrap();
        assert!(!r.warranted && !r.executed && r.steps.is_empty());
        assert_eq!(r.diagnosis.verdict, InsightVerdict::Down);
        assert!(!seen.iter().any(|s| s.path().contains("reset")));
        let (r, _) = repair_run(NO_LOG, FLUSHED, true, true);
        assert!(r.unwrap().executed);
    }

    #[test]
    fn repair_surfaces_a_failed_flush() {
        let (r, seen) = repair_run(MALFORMED, r#"{"status":"failed"}"#, true, false);
        assert!(matches!(r, Err(OpnsenseError::Rejected { .. })));
        assert!(!seen.iter().any(|s| s.path().contains("restart")));
    }

    #[test]
    fn repair_refuses_disabled_even_with_force() {
        let routes: Vec<Route> = vec![
            (
                "GET",
                "/api/diagnostics/netflow/isEnabled",
                200,
                r#"{"netflow":1,"local":0}"#,
            ),
            ("GET", "/api/core/service/search", 200, r#"{"rows":[]}"#),
            ("POST", "/api/diagnostics/log/core/system", 200, MALFORMED),
        ];
        let (r, seen) = run(&routes, |c, cfg| async move {
            repair(&c, &cfg, &LogSource::system_since(0), true, true).await
        });
        let r = r.unwrap();
        assert!(!r.warranted && !r.executed);
        assert!(!seen.iter().any(|s| s.path().contains("reset")));
    }

    #[test]
    fn restart_failure_after_flush_reports_executed_with_error() {
        let routes: Vec<Route> = vec![
            ("GET", "/api/diagnostics/netflow/isEnabled", 200, ENABLED),
            ("GET", "/api/core/service/search", 200, STOPPED),
            ("POST", "/api/diagnostics/log/core/system", 200, MALFORMED),
            (
                "POST",
                "/api/diagnostics/netflow/reset",
                200,
                r#"{"status":"flushed"}"#,
            ),
            (
                "POST",
                "/api/core/service/restart/flowd_aggregate",
                500,
                "boom",
            ),
        ];
        let (r, _) = run(&routes, |c, cfg| async move {
            repair(&c, &cfg, &LogSource::system_since(0), true, false).await
        });
        let r = r.unwrap();
        assert!(r.executed);
        assert!(r.error.as_deref().unwrap().contains("restart"), "{r:?}");
        assert_eq!(r.running_after, Some(false));
    }

    const CACHE: &str = r#"{
        "netflow_igb0":{"if":"igb0","Pkts":100,"SrcIPaddresses":12000,"DstIPaddresses":40},
        "netflow_igb1":{"if":"igb1","Pkts":9,"SrcIPaddresses":"30","DstIPaddresses":"25"}}"#;

    fn bloat_run(disk: &str, cache: &str) -> BloatCheck {
        let routes: Vec<Route> = vec![
            ("GET", "/api/diagnostics/system/systemDisk", 200, disk),
            ("GET", "/api/diagnostics/netflow/cacheStats", 200, cache),
        ];
        run(&routes, |c, cfg| async move {
            bloat(&c, &cfg, DEFAULT_MAX_CACHE_ADDRESSES, 80, 95).await
        })
        .0
        .unwrap()
    }

    const ROOT_40: &str =
        r#"{"devices":[{"device":"r","type":"ufs","mountpoint":"/","used_pct":40}]}"#;

    #[test]
    fn high_cardinality_interface_is_a_bloat_risk() {
        let b = bloat_run(ROOT_40, CACHE);
        assert!(b.at_risk);
        assert_eq!(b.high_cardinality, ["igb0"]);
        assert_eq!(b.cache[1].src_addresses, 30, "string counters parse");
        assert_eq!(b.netflow_fs.unwrap().mountpoint, "/");
        assert!(b.sizes.contains("not exposed"));
    }

    #[test]
    fn a_full_netflow_filesystem_is_a_bloat_risk() {
        let disk = r#"{"devices":[{"device":"r","type":"ufs","mountpoint":"/","used_pct":40},
            {"device":"v","type":"zfs","mountpoint":"/var","used_pct":91}]}"#;
        let b = bloat_run(disk, "{}");
        assert_eq!(b.fs_level, crate::host::Level::Warn);
        assert!(b.at_risk && b.cache.is_empty());
    }

    #[test]
    fn quiet_box_is_not_at_risk() {
        let b = bloat_run(
            ROOT_40,
            r#"{"netflow_igb1":{"if":"igb1","SrcIPaddresses":3,"DstIPaddresses":4}}"#,
        );
        assert!(!b.at_risk && b.remedy.is_none());
    }

    #[test]
    fn api_errors_surface() {
        let routes: [Route; 1] = [("GET", "/api/diagnostics/netflow/isEnabled", 403, "denied")];
        let (out, _) = run(&routes, |c, cfg| async move {
            diagnose(&c, &cfg, &LogSource::system_since(0)).await
        });
        assert!(matches!(out, Err(OpnsenseError::Api { status: 403, .. })));
    }
}
