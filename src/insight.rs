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

    #[test]
    fn api_errors_surface() {
        let routes: [Route; 1] = [("GET", "/api/diagnostics/netflow/isEnabled", 403, "denied")];
        let (out, _) = run(&routes, |c, cfg| async move {
            diagnose(&c, &cfg, &LogSource::system_since(0)).await
        });
        assert!(matches!(out, Err(OpnsenseError::Api { status: 403, .. })));
    }
}
