//! Round-trip probes run ON the firewall through the diagnostics ping API.
//!
//! Each target gets a ping job (`diagnostics/ping/set` + `start`); after the
//! probe window the running stats are read from `searchJobs`, and every job
//! is stopped and removed, even when a step fails.

use std::time::Duration;

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::pia::field_str;
use crate::wireguard::as_u64;
use crate::{Config, OpnsenseError, SearchResult, get_json, post_json};

/// Prefix of the description stamped on probe jobs; the job's deadline (unix
/// seconds) follows, so a sweep never touches a concurrent run's live jobs.
pub const JOB_DESCRIPTION: &str = "orca opnsense probe";

/// Slack past a job's deadline before a sweep treats it as abandoned (covers
/// the stats read and cleanup that follow the window).
const SWEEP_GRACE_SECS: u64 = 60;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn job_description(deadline: u64) -> String {
    format!("{JOB_DESCRIPTION} until={deadline}")
}

/// The deadline of a tagged probe job; `None` for other jobs. A tagged job
/// without a readable deadline counts as expired.
fn job_deadline(description: &str) -> Option<u64> {
    let rest = description.strip_prefix(JOB_DESCRIPTION)?;
    Some(
        rest.trim()
            .strip_prefix("until=")
            .and_then(|d| d.parse().ok())
            .unwrap_or(0),
    )
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RttSample {
    pub target: String,
    pub sent: u64,
    pub received: u64,
    /// 0.0..=1.0
    pub loss: f64,
    /// `None` when no reply arrived.
    pub avg_ms: Option<f64>,
}

fn parse_sample(target: &str, row: &Value) -> RttSample {
    let sent = row.get("send").and_then(as_u64).unwrap_or(0);
    let received = row.get("received").and_then(as_u64).unwrap_or(0);
    let loss = if sent > 0 {
        (sent.saturating_sub(received)) as f64 / sent as f64
    } else {
        1.0
    };
    // A zero, negative or non-finite average is a parse artefact, not a reply.
    let avg_ms = match row.get("avg") {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|ms: &f64| ms.is_finite() && *ms > 0.0 && received > 0);
    RttSample {
        target: target.to_string(),
        sent,
        received,
        loss,
        avg_ms,
    }
}

/// Create a ping job for `target`. Any uuid the API returns is pushed to `ids`
/// before the result is checked, so a half-created job is still cleaned up.
async fn create_job(
    client: &reqwest::Client,
    cfg: &Config,
    target: &str,
    deadline: u64,
    ids: &mut Vec<String>,
) -> Result<(), OpnsenseError> {
    let v = post_json(
        client,
        &cfg.api_url("diagnostics/ping/set"),
        &json!({"ping": {"settings": {
            "hostname": target,
            "fam": "ip",
            "interval": "1",
            "description": job_description(deadline),
        }}}),
    )
    .await?;
    let id = field_str(&v, "uuid");
    if !id.is_empty() {
        ids.push(id.clone());
    }
    if field_str(&v, "result") != "ok" || id.is_empty() {
        return Err(OpnsenseError::Rejected {
            result: field_str(&v, "result"),
            body: v.to_string(),
        });
    }
    Ok(())
}

/// Stop and remove probe jobs left behind by an earlier run that was cut off
/// before its cleanup: tagged jobs whose deadline passed more than
/// [`SWEEP_GRACE_SECS`] ago. Jobs of a run still inside its window are kept.
async fn sweep_stale_jobs(
    client: &reqwest::Client,
    cfg: &Config,
    now: u64,
) -> Result<(), OpnsenseError> {
    let jobs: SearchResult<Value> =
        get_json(client, &cfg.api_url("diagnostics/ping/searchJobs")).await?;
    let stale: Vec<String> = jobs
        .rows
        .iter()
        .filter(|r| {
            job_deadline(&field_str(r, "description"))
                .is_some_and(|d| d.saturating_add(SWEEP_GRACE_SECS) < now)
        })
        .map(|r| field_str(r, "id"))
        .filter(|id| !id.is_empty())
        .collect();
    cleanup(client, cfg, &stale).await;
    Ok(())
}

async fn cleanup(client: &reqwest::Client, cfg: &Config, ids: &[String]) {
    for id in ids {
        // Best effort: a job that already exited rejects `stop`, and `remove`
        // must still run.
        for verb in ["stop", "remove"] {
            if let Err(e) = post_json(
                client,
                &cfg.api_url(&format!("diagnostics/ping/{verb}/{id}")),
                &json!({}),
            )
            .await
            {
                plugin_toolkit::tracing::warn!(job = %id, verb, error = %e, "ping job cleanup");
            }
        }
    }
}

async fn measure(
    client: &reqwest::Client,
    cfg: &Config,
    targets: &[String],
    ids: &mut Vec<String>,
    window: Duration,
) -> Result<Vec<RttSample>, OpnsenseError> {
    let deadline = unix_now() + window.as_secs();
    for t in targets {
        create_job(client, cfg, t, deadline, ids).await?;
    }
    for id in ids.iter() {
        post_json(
            client,
            &cfg.api_url(&format!("diagnostics/ping/start/{id}")),
            &json!({}),
        )
        .await?;
    }
    tokio::time::sleep(window).await;
    let jobs: SearchResult<Value> =
        get_json(client, &cfg.api_url("diagnostics/ping/searchJobs")).await?;
    Ok(targets
        .iter()
        .zip(ids.iter())
        .map(|(t, id)| {
            jobs.rows
                .iter()
                .find(|r| field_str(r, "id") == *id)
                .map(|r| parse_sample(t, r))
                .unwrap_or_else(|| parse_sample(t, &Value::Null))
        })
        .collect())
}

/// Ping every target from the firewall for `window`, concurrently, and return
/// one sample per target in input order. Leftover probe jobs from an earlier
/// interrupted run are removed first.
pub async fn rtt(
    client: &reqwest::Client,
    cfg: &Config,
    targets: &[String],
    window: Duration,
) -> Result<Vec<RttSample>, OpnsenseError> {
    for t in targets {
        t.parse::<std::net::IpAddr>().map_err(|_| {
            OpnsenseError::InvalidArgument(format!("probe target {t:?} is not an IP address"))
        })?;
    }
    sweep_stale_jobs(client, cfg, unix_now()).await?;
    let mut ids = Vec::new();
    let out = measure(client, cfg, targets, &mut ids, window).await;
    cleanup(client, cfg, &ids).await;
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};

    pub(crate) const JOBS: &str = r#"{"rows":[
        {"id":"j1","hostname":"198.51.100.1","status":"running","send":5,"received":5,"loss":"0.00 %","avg":20.0},
        {"id":"j2","hostname":"198.51.100.2","status":"running","send":"5","received":"4","loss":"20.00 %","avg":"80.5"}
    ]}"#;

    /// The first `searchJobs` answers the sweep, the second the stats read.
    fn routes(jobs: &str) -> Vec<Route<'_>> {
        vec![
            (
                "GET",
                "/api/diagnostics/ping/searchJobs",
                200,
                r#"{"rows":[]}"#,
            ),
            (
                "POST",
                "/api/diagnostics/ping/set",
                200,
                r#"{"result":"ok","uuid":"j1"}"#,
            ),
            (
                "POST",
                "/api/diagnostics/ping/set",
                200,
                r#"{"result":"ok","uuid":"j2"}"#,
            ),
            (
                "POST",
                "/api/diagnostics/ping/start/j1",
                200,
                r#"{"status":"ok"}"#,
            ),
            (
                "POST",
                "/api/diagnostics/ping/start/j2",
                200,
                r#"{"status":"ok"}"#,
            ),
            ("GET", "/api/diagnostics/ping/searchJobs", 200, jobs),
            (
                "POST",
                "/api/diagnostics/ping/stop/j1",
                200,
                r#"{"status":"ok"}"#,
            ),
            (
                "POST",
                "/api/diagnostics/ping/stop/j2",
                200,
                r#"{"status":"ok"}"#,
            ),
            (
                "POST",
                "/api/diagnostics/ping/remove/j1",
                200,
                r#"{"status":"ok"}"#,
            ),
            (
                "POST",
                "/api/diagnostics/ping/remove/j2",
                200,
                r#"{"status":"ok"}"#,
            ),
        ]
    }

    fn probe(
        routes: &[Route<'_>],
        targets: &[&str],
    ) -> (Result<Vec<RttSample>, OpnsenseError>, Vec<Seen>) {
        let targets: Vec<String> = targets.iter().map(|s| s.to_string()).collect();
        run(routes, |c, cfg| async move {
            rtt(&c, &cfg, &targets, Duration::ZERO).await
        })
    }

    #[test]
    fn probes_concurrently_and_cleans_up() {
        let (out, seen) = probe(&routes(JOBS), &["198.51.100.1", "198.51.100.2"]);
        let s = out.unwrap();
        assert_eq!(s[0].avg_ms, Some(20.0));
        assert_eq!(s[0].loss, 0.0);
        assert_eq!(s[1].avg_ms, Some(80.5));
        assert!((s[1].loss - 0.2).abs() < 1e-9);
        let paths: Vec<&str> = seen.iter().map(|r| r.path()).collect();
        assert!(paths[0].ends_with("searchJobs"), "sweep runs first");
        let stats_read = paths
            .iter()
            .rposition(|p| p.ends_with("searchJobs"))
            .unwrap();
        assert!(
            paths[..stats_read]
                .iter()
                .filter(|p| p.contains("/start/"))
                .count()
                == 2
        );
        assert!(paths.iter().filter(|p| p.contains("/remove/")).count() == 2);
        assert!(
            seen[1].body.contains(r#""hostname":"198.51.100.1""#),
            "{}",
            seen[1].body
        );
    }

    #[test]
    fn missing_or_silent_jobs_count_as_total_loss() {
        let jobs = r#"{"rows":[{"id":"j1","send":3,"received":0,"avg":null}]}"#;
        let (out, _) = probe(&routes(jobs), &["198.51.100.1", "198.51.100.2"]);
        let s = out.unwrap();
        assert_eq!((s[0].loss, s[0].avg_ms), (1.0, None));
        assert_eq!((s[1].sent, s[1].loss), (0, 1.0));
    }

    #[test]
    fn jobs_are_removed_when_start_fails() {
        let mut r = routes(JOBS);
        r[4] = ("POST", "/api/diagnostics/ping/start/j2", 500, "boom");
        let (out, seen) = probe(&r, &["198.51.100.1", "198.51.100.2"]);
        assert!(matches!(out, Err(OpnsenseError::Api { status: 500, .. })));
        assert_eq!(
            seen.iter()
                .filter(|s| s.path().contains("/remove/"))
                .count(),
            2
        );
    }

    #[test]
    fn leftover_tagged_jobs_are_swept_first() {
        let mut r = routes(JOBS);
        let leftover = r#"{"rows":[
            {"id":"old","description":"orca opnsense probe until=1000","status":"running"},
            {"id":"legacy","description":"orca opnsense probe","status":"running"},
            {"id":"live","description":"orca opnsense probe until=99999999999","status":"running"},
            {"id":"mine","description":"operator ping","status":"running"}]}"#;
        r[0] = ("GET", "/api/diagnostics/ping/searchJobs", 200, leftover);
        r.push(("POST", "/api/diagnostics/ping/stop/old", 200, "{}"));
        r.push(("POST", "/api/diagnostics/ping/remove/old", 200, "{}"));
        r.push(("POST", "/api/diagnostics/ping/stop/legacy", 200, "{}"));
        r.push(("POST", "/api/diagnostics/ping/remove/legacy", 200, "{}"));
        let (out, seen) = probe(&r, &["198.51.100.1", "198.51.100.2"]);
        out.unwrap();
        let paths: Vec<&str> = seen.iter().map(|s| s.path()).collect();
        let first_set = paths.iter().position(|p| p.ends_with("/ping/set")).unwrap();
        assert!(
            paths[..first_set]
                .iter()
                .any(|p| p.ends_with("/remove/old"))
        );
        assert!(
            paths[..first_set]
                .iter()
                .any(|p| p.ends_with("/remove/legacy")),
            "a tagged job without a deadline counts as expired"
        );
        assert!(
            !paths.iter().any(|p| p.contains("/mine")),
            "operator jobs are untouched"
        );
        assert!(
            !paths.iter().any(|p| p.contains("/live")),
            "a concurrent run's unexpired jobs are untouched"
        );
        assert!(
            seen[first_set].body.contains("orca opnsense probe until="),
            "new jobs carry their deadline: {}",
            seen[first_set].body
        );
    }

    #[test]
    fn job_deadlines_parse() {
        assert_eq!(job_deadline("orca opnsense probe until=42"), Some(42));
        assert_eq!(job_deadline("orca opnsense probe"), Some(0));
        assert_eq!(job_deadline("operator ping"), None);
    }

    #[test]
    fn jobs_are_removed_when_the_stats_read_fails() {
        let mut r = routes(JOBS);
        r[5] = ("GET", "/api/diagnostics/ping/searchJobs", 500, "boom");
        let (out, seen) = probe(&r, &["198.51.100.1", "198.51.100.2"]);
        assert!(matches!(out, Err(OpnsenseError::Api { status: 500, .. })));
        assert_eq!(
            seen.iter()
                .filter(|s| s.path().contains("/remove/"))
                .count(),
            2
        );
    }

    #[test]
    fn a_rejected_set_with_a_uuid_is_still_cleaned_up() {
        let mut r = routes(JOBS);
        r[2] = (
            "POST",
            "/api/diagnostics/ping/set",
            200,
            r#"{"result":"failed","uuid":"j2"}"#,
        );
        let (out, seen) = probe(&r, &["198.51.100.1", "198.51.100.2"]);
        assert!(matches!(out, Err(OpnsenseError::Rejected { .. })));
        let removed: Vec<&str> = seen
            .iter()
            .filter(|s| s.path().contains("/remove/"))
            .map(|s| s.path())
            .collect();
        assert_eq!(removed.len(), 2, "{removed:?}");
    }

    #[test]
    fn nonsensical_averages_count_as_no_reply() {
        for avg in ["0", "-3.5", "\"NaN\"", "\"inf\""] {
            let row: Value = plugin_toolkit::serde_json::from_str(&format!(
                r#"{{"send":5,"received":5,"avg":{avg}}}"#
            ))
            .unwrap();
            assert_eq!(parse_sample("t", &row).avg_ms, None, "{avg}");
        }
    }

    #[test]
    fn rejects_non_ip_targets_before_any_request() {
        let (out, seen) = probe(&[], &["evil; rm -rf /"]);
        assert!(matches!(out, Err(OpnsenseError::InvalidArgument(_))));
        assert!(seen.is_empty());
    }
}
