//! Throughput-driven PIA server selection between provisioned peers.
//!
//! Each round probes the active peer's server and every other candidate from
//! the firewall in one shared window. The active server is replaced only when,
//! in `consecutive` rounds in a row, it scores below `switch_ratio * best` AND
//! the same candidate is best every time. A silent active server is "unknown"
//! and kept, unless its tunnel has no fresh handshake. After a switch the
//! tunnel is re-checked and the switch reverted if it is stale.

use std::time::Duration;

use plugin_toolkit::reqwest;
use serde::{Deserialize, Serialize};

use crate::failover::{Peer, candidates, list_peers, switch_peers, switch_steps};
use crate::probe::rtt;
use crate::rank::{MAX_BATCH, Thresholds, score};
use crate::wireguard::{show, tunnel_health};
use crate::{Config, OpnsenseError};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Round {
    /// `None` when the active server did not reply.
    pub current_score: Option<f64>,
    /// Best other candidate this round, if any replied.
    pub best: Option<String>,
    pub best_score: f64,
    pub below_threshold: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OptimizePlan {
    pub instance: String,
    pub current: Peer,
    pub thresholds: Thresholds,
    pub rounds: Vec<Round>,
    pub switch_to: Option<String>,
    pub reason: String,
    pub dry_run: bool,
    pub executed: bool,
    /// The switch was undone because the tunnel was stale after `settle`.
    pub reverted: bool,
    /// Peers left out because their server is not in an allowed country
    /// (or not in PIA's list at all) under `--country`.
    #[serde(default)]
    pub excluded_by_policy: Vec<String>,
    pub steps: Vec<String>,
    /// pf states killed for `--flush-host` after the change.
    #[serde(default)]
    pub states_flushed: Vec<crate::states::FlushResult>,
}

fn server_ip(p: &Peer) -> Result<String, OpnsenseError> {
    p.serveraddress
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| {
            OpnsenseError::InvalidArgument(format!(
                "peer {} endpoint {:?} is not an IP address",
                p.name, p.serveraddress
            ))
        })
}

/// Seconds since the last switch on an instance, by instance name.
pub type LastSwitchAge<'a> = dyn Fn(&str) -> Option<u64> + Sync + 'a;

/// Which peers [`optimize`] considers.
#[derive(Clone, Copy, Default)]
pub struct Selection<'a> {
    /// WireGuard instance; `None` picks the `*pia*` one.
    pub instance: Option<&'a str>,
    /// Candidate peer names in preference order; empty means every peer.
    pub peers: &'a [String],
    /// Server IPs the country policy allows; `None` means no policy.
    pub allowed_ips: Option<&'a [String]>,
    /// Seconds since the last switch on the resolved instance, if known.
    pub since_last_switch: Option<&'a LastSwitchAge<'a>>,
    /// No switch is considered until this long after the last one.
    pub min_dwell_secs: u64,
}

/// Evaluate, and with `execute` apply, a throughput-driven switch. `settle` is
/// the wait between the switch and the handshake check that may revert it.
pub async fn optimize(
    client: &reqwest::Client,
    cfg: &Config,
    sel: Selection<'_>,
    th: &Thresholds,
    settle: Duration,
    execute: bool,
) -> Result<OptimizePlan, OpnsenseError> {
    th.validate()?;
    if th.switch_ratio >= 1.0 {
        return Err(OpnsenseError::InvalidArgument(
            "switch_ratio must be below 1 for a switch to be worth it".to_string(),
        ));
    }
    let rows = show(client, cfg).await?;
    // Only the selected instance name is used; the threshold is irrelevant.
    let instance = crate::wireguard::health_of(&rows, sel.instance, 0)?.instance;
    let peers = candidates(list_peers(client, cfg).await?, &instance, sel.peers)?;
    let current =
        peers
            .iter()
            .find(|p| p.enabled)
            .cloned()
            .ok_or_else(|| OpnsenseError::NotFound {
                kind: "enabled PIA peer",
                selector: instance.clone(),
            })?;
    let (others, excluded): (Vec<Peer>, Vec<Peer>) = peers
        .into_iter()
        .filter(|p| p.uuid != current.uuid)
        .partition(|p| {
            sel.allowed_ips
                .is_none_or(|a| server_ip(p).is_ok_and(|ip| a.contains(&ip)))
        });
    let mut ips = vec![server_ip(&current)?];
    for o in &others {
        ips.push(server_ip(o)?);
    }
    if ips.len() > MAX_BATCH {
        return Err(OpnsenseError::InvalidArgument(format!(
            "{} servers exceed the {MAX_BATCH} that can share one probe window; pass --peer",
            ips.len()
        )));
    }

    let mut plan = OptimizePlan {
        instance: instance.clone(),
        current: current.clone(),
        thresholds: th.clone(),
        rounds: Vec::new(),
        switch_to: None,
        reason: String::new(),
        dry_run: !execute,
        executed: false,
        reverted: false,
        steps: Vec::new(),
        states_flushed: Vec::new(),
        excluded_by_policy: excluded.iter().map(|p| p.name.clone()).collect(),
    };
    let age = sel.since_last_switch.and_then(|f| f(&instance));
    if let Some(age) = age.filter(|a| *a < sel.min_dwell_secs) {
        plan.reason = format!(
            "last switch {age}s ago, inside the {}s minimum dwell; keeping {}",
            sel.min_dwell_secs, current.name
        );
        return Ok(plan);
    }
    let mut target: Option<Peer> = None;
    for round in 0..th.consecutive {
        if round > 0 {
            tokio::time::sleep(Duration::from_secs(th.interval_secs)).await;
        }
        let samples = rtt(client, cfg, &ips, Duration::from_secs(th.probe_secs)).await?;
        let current_score = Some(score(&samples[0])).filter(|s| *s > 0.0);
        let best = others
            .iter()
            .zip(&samples[1..])
            .map(|(p, s)| (p, score(s)))
            .filter(|(_, s)| *s > 0.0)
            .max_by(|a, b| a.1.total_cmp(&b.1));
        let best_score = best.map(|(_, s)| s).unwrap_or(0.0);
        let below = match (current_score, best) {
            (_, None) => false,
            (Some(cur), Some(_)) => cur < th.switch_ratio * best_score,
            // A silent server may just drop ICMP; only a stale tunnel proves it bad.
            (None, Some(_)) => !tunnel_health(
                client,
                cfg,
                Some(&instance),
                crate::wireguard::DEFAULT_STALE_AFTER_SECS,
            )
            .await
            .is_ok_and(|t| t.healthy),
        };
        plan.rounds.push(Round {
            current_score,
            best: best.map(|(p, _)| p.name.clone()),
            best_score,
            below_threshold: below,
        });
        if !below {
            plan.reason = match (current_score, best) {
                (_, None) => format!(
                    "round {}: no candidate replied; keeping {}",
                    round + 1,
                    current.name
                ),
                (None, _) => format!(
                    "round {}: {} did not reply but its tunnel is healthy; keeping it",
                    round + 1,
                    current.name
                ),
                _ => format!(
                    "round {}: {} is within {:.0}% of the best candidate; keeping it",
                    round + 1,
                    current.name,
                    th.switch_ratio * 100.0
                ),
            };
            return Ok(plan);
        }
        let this_best = best.map(|(p, _)| p.clone());
        if round > 0 && target.as_ref().map(|p| &p.uuid) != this_best.as_ref().map(|p| &p.uuid) {
            plan.reason = format!(
                "round {}: best candidate changed; no stable target, keeping {}",
                round + 1,
                current.name
            );
            return Ok(plan);
        }
        target = this_best;
    }
    let Some(to) = target else {
        plan.reason = "no candidate replied".to_string();
        return Ok(plan);
    };
    plan.reason = format!(
        "{} scored below {:.0}% of {} for {} consecutive rounds",
        current.name,
        th.switch_ratio * 100.0,
        to.name,
        th.consecutive
    );
    plan.switch_to = Some(to.name.clone());
    let disable = std::slice::from_ref(&current);
    plan.steps = switch_steps(disable, &to);
    plan.steps.push(format!(
        "wait {}s, then revert to {} if the tunnel has no fresh handshake",
        settle.as_secs(),
        current.name
    ));
    if !execute {
        return Ok(plan);
    }
    switch_peers(client, cfg, disable, &to).await?;
    plan.executed = true;
    tokio::time::sleep(settle).await;
    let healthy = tunnel_health(
        client,
        cfg,
        Some(&instance),
        crate::wireguard::DEFAULT_STALE_AFTER_SECS,
    )
    .await
    .is_ok_and(|t| t.healthy);
    if !healthy {
        switch_peers(client, cfg, std::slice::from_ref(&to), &current)
            .await
            .map_err(|e| OpnsenseError::RollbackFailed {
                what: format!("pia peer on {instance}"),
                old: current.name.clone(),
                new: to.name.clone(),
                cause: format!("tunnel stale after switch; revert failed: {e}"),
            })?;
        plan.reverted = true;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};

    const SHOW: &str = r#"{"rows":[{"if":"wg4","type":"interface","ifname":"PIA"}]}"#;
    const FRESH: &str = r#"{"rows":[{"if":"wg4","type":"interface","ifname":"PIA"},
        {"if":"wg4","type":"peer","ifname":"PIA","name":"x","latest-handshake-age":10}]}"#;
    const STALE: &str = r#"{"rows":[{"if":"wg4","type":"interface","ifname":"PIA"},
        {"if":"wg4","type":"peer","ifname":"PIA","name":"x","latest-handshake-age":999}]}"#;
    const CLIENTS: &str = r#"{"rows":[
        {"uuid":"c-ca","name":"pia-ca","enabled":"1","serveraddress":"198.51.100.1","servers":"PIA"},
        {"uuid":"c-nl","name":"pia-nl","enabled":"0","serveraddress":"198.51.100.2","servers":"PIA"},
        {"uuid":"c-se","name":"pia-se","enabled":"0","serveraddress":"198.51.100.3","servers":"PIA"}]}"#;
    const GET_CLIENT: &str = r#"{"client":{"servers":{"s-pia":{"value":"PIA","selected":1}}}}"#;
    const NO_JOBS: &str = r#"{"rows":[]}"#;

    /// One probe round: avg ms for (current, nl, se); `None` = no reply.
    type Rtts = (Option<f64>, Option<f64>, Option<f64>);

    fn jobs((ca, nl, se): Rtts) -> String {
        let row = |id: &str, avg: Option<f64>| match avg {
            Some(a) => format!(r#"{{"id":"{id}","send":5,"received":5,"avg":{a}}}"#),
            None => format!(r#"{{"id":"{id}","send":5,"received":0}}"#),
        };
        format!(
            r#"{{"rows":[{},{},{}]}}"#,
            row("j1", ca),
            row("j2", nl),
            row("j3", se)
        )
    }

    struct Case<'a> {
        rounds: Vec<Rtts>,
        /// Answers for show reads after the first (tunnel checks), in order.
        shows: Vec<&'a str>,
        /// Answers for `setClient/c-ca`, in order (the revert is the second).
        ca_sets: Vec<(u16, &'a str)>,
        allowed: Option<Vec<String>>,
        /// (seconds since last switch, minimum dwell)
        dwell: Option<(u64, u64)>,
    }

    impl Case<'_> {
        fn new(rounds: Vec<Rtts>) -> Self {
            Self {
                rounds,
                shows: vec![FRESH],
                ca_sets: vec![(200, r#"{"result":"saved"}"#)],
                allowed: None,
                dwell: None,
            }
        }

        fn go(
            &self,
            th: Thresholds,
            execute: bool,
        ) -> (Result<OptimizePlan, OpnsenseError>, Vec<Seen>) {
            let bodies: Vec<String> = self.rounds.iter().map(|r| jobs(*r)).collect();
            let mut routes: Vec<Route> = vec![("GET", "/api/wireguard/service/show", 200, SHOW)];
            for s in &self.shows {
                routes.push(("GET", "/api/wireguard/service/show", 200, s));
            }
            routes.extend([
                ("GET", "/api/wireguard/client/searchClient", 200, CLIENTS),
                ("GET", "/getClient/c-ca", 200, GET_CLIENT),
                ("GET", "/getClient/c-nl", 200, GET_CLIENT),
                ("POST", "/setClient/c-nl", 200, r#"{"result":"saved"}"#),
                (
                    "POST",
                    "/api/wireguard/service/reconfigure",
                    200,
                    r#"{"status":"ok"}"#,
                ),
            ]);
            for (st, b) in &self.ca_sets {
                routes.push(("POST", "/setClient/c-ca", *st, b));
            }
            for b in &bodies {
                routes.push(("GET", "/api/diagnostics/ping/searchJobs", 200, NO_JOBS));
                routes.push(("GET", "/api/diagnostics/ping/searchJobs", 200, b));
                for id in ["j1", "j2", "j3"] {
                    routes.push((
                        "POST",
                        "/api/diagnostics/ping/set",
                        200,
                        match id {
                            "j1" => r#"{"result":"ok","uuid":"j1"}"#,
                            "j2" => r#"{"result":"ok","uuid":"j2"}"#,
                            _ => r#"{"result":"ok","uuid":"j3"}"#,
                        },
                    ));
                }
            }
            for p in [
                "/start/j1",
                "/start/j2",
                "/start/j3",
                "/stop/j1",
                "/stop/j2",
                "/stop/j3",
                "/remove/j1",
                "/remove/j2",
                "/remove/j3",
            ] {
                routes.push(("POST", p, 200, "{}"));
            }
            let allowed = self.allowed.clone();
            let (age, min_dwell_secs) = match self.dwell {
                Some((a, m)) => (Some(a), m),
                None => (None, 0),
            };
            run(&routes, |c, cfg| async move {
                optimize(
                    &c,
                    &cfg,
                    Selection {
                        allowed_ips: allowed.as_deref(),
                        since_last_switch: Some(&|i: &str| {
                            assert_eq!(i, "PIA");
                            age
                        }),
                        min_dwell_secs,
                        ..Default::default()
                    },
                    &th,
                    Duration::ZERO,
                    execute,
                )
                .await
            })
        }
    }

    fn fast(consecutive: u32) -> Thresholds {
        Thresholds {
            consecutive,
            probe_secs: 1,
            interval_secs: 0,
            ..Default::default()
        }
    }

    fn posts(seen: &[Seen]) -> Vec<&str> {
        seen.iter()
            .filter(|s| s.path().contains("setClient") || s.path().ends_with("service/reconfigure"))
            .map(|s| s.path())
            .collect()
    }

    #[test]
    fn switches_after_consecutive_rounds_with_a_stable_best() {
        // current 100ms (10) vs nl 20ms (50) and se 40ms (25): 10 < 0.5*50.
        let r = (Some(100.0), Some(20.0), Some(40.0));
        let (p, seen) = Case::new(vec![r, r]).go(fast(2), true);
        let p = p.unwrap();
        assert!(p.rounds.iter().all(|r| r.below_threshold));
        assert_eq!(p.switch_to.as_deref(), Some("pia-nl"));
        assert!(p.executed && !p.reverted);
        let w = posts(&seen);
        assert!(w[0].ends_with("/setClient/c-nl") && w[1].ends_with("/setClient/c-ca"));
    }

    #[test]
    fn all_targets_share_one_probe_window_per_round() {
        let r = (Some(100.0), Some(20.0), Some(40.0));
        let (_, seen) = Case::new(vec![r]).go(fast(1), false);
        let paths: Vec<&str> = seen.iter().map(|s| s.path()).collect();
        let starts: Vec<usize> = (0..paths.len())
            .filter(|i| paths[*i].contains("/start/"))
            .collect();
        let read = paths
            .iter()
            .rposition(|p| p.ends_with("searchJobs"))
            .unwrap();
        assert_eq!(starts.len(), 3);
        assert!(
            starts.iter().all(|i| *i < read),
            "all started before the single read"
        );
    }

    #[test]
    fn a_recent_switch_holds_until_the_dwell_passes() {
        let r = (Some(100.0), Some(20.0), Some(40.0));
        let mut case = Case::new(vec![r]);
        case.dwell = Some((600, 1800));
        let (p, seen) = case.go(fast(1), true);
        let p = p.unwrap();
        assert!(p.rounds.is_empty() && !p.executed, "{}", p.reason);
        assert!(p.reason.contains("minimum dwell"));
        assert!(
            !seen.iter().any(|s| s.path().contains("/ping/")),
            "no probes"
        );
        let mut case = Case::new(vec![r]);
        case.dwell = Some((1800, 1800));
        assert_eq!(
            case.go(fast(1), false).0.unwrap().switch_to.as_deref(),
            Some("pia-nl")
        );
    }

    #[test]
    fn country_policy_leaves_out_peers_outside_it() {
        // nl is outside the policy; probes cover ca (j1) and se (j2) only.
        let mut case = Case::new(vec![(Some(100.0), Some(20.0), None)]);
        case.allowed = Some(vec!["198.51.100.1".into(), "198.51.100.3".into()]);
        let (p, seen) = case.go(fast(1), false);
        let p = p.unwrap();
        assert_eq!(p.excluded_by_policy, ["pia-nl"]);
        assert_eq!(p.switch_to.as_deref(), Some("pia-se"));
        let sets = seen
            .iter()
            .filter(|s| s.path().ends_with("ping/set"))
            .count();
        assert_eq!(sets, 2);
    }

    #[test]
    fn a_changing_best_candidate_blocks_the_switch() {
        let (p, seen) = Case::new(vec![
            (Some(100.0), Some(20.0), Some(40.0)),
            (Some(100.0), Some(40.0), Some(20.0)),
        ])
        .go(fast(2), true);
        let p = p.unwrap();
        assert!(p.switch_to.is_none() && !p.executed);
        assert!(p.reason.contains("best candidate changed"), "{}", p.reason);
        assert!(posts(&seen).is_empty());
    }

    #[test]
    fn one_good_round_keeps_the_current_server() {
        // Round 2: 40ms (25) vs 20ms (50) -> exactly 50%, not below.
        let (p, seen) = Case::new(vec![
            (Some(100.0), Some(20.0), None),
            (Some(40.0), Some(20.0), None),
        ])
        .go(fast(3), true);
        let p = p.unwrap();
        assert_eq!(p.rounds.len(), 2, "stops at the first good round");
        assert!(p.switch_to.is_none() && !p.executed);
        assert!(posts(&seen).is_empty());
    }

    #[test]
    fn a_silent_current_server_with_a_healthy_tunnel_is_kept() {
        let (p, seen) = Case::new(vec![(None, Some(20.0), None)]).go(fast(1), true);
        let p = p.unwrap();
        assert_eq!(p.rounds[0].current_score, None);
        assert!(p.switch_to.is_none());
        assert!(p.reason.contains("did not reply"), "{}", p.reason);
        assert!(posts(&seen).is_empty());
    }

    #[test]
    fn a_silent_current_server_with_a_stale_tunnel_is_replaced() {
        let mut c = Case::new(vec![(None, Some(20.0), None)]);
        c.shows = vec![STALE, FRESH];
        let (p, _) = c.go(fast(1), true);
        let p = p.unwrap();
        assert_eq!(p.switch_to.as_deref(), Some("pia-nl"));
        assert!(p.executed && !p.reverted);
    }

    #[test]
    fn a_stale_tunnel_after_the_switch_reverts_it() {
        let mut c = Case::new(vec![(Some(100.0), Some(20.0), None)]);
        c.shows = vec![STALE];
        let (p, seen) = c.go(fast(1), true);
        let p = p.unwrap();
        assert!(p.executed && p.reverted);
        let w = posts(&seen);
        assert_eq!(w.len(), 6, "{w:?}");
        assert!(
            w[3].ends_with("/setClient/c-ca"),
            "revert re-enables the original first"
        );
        assert!(w[4].ends_with("/setClient/c-nl"));
    }

    #[test]
    fn a_failed_revert_is_a_rollback_error() {
        let mut c = Case::new(vec![(Some(100.0), Some(20.0), None)]);
        c.shows = vec![STALE];
        c.ca_sets = vec![(200, r#"{"result":"saved"}"#), (500, "refused")];
        match c.go(fast(1), true).0.unwrap_err() {
            OpnsenseError::RollbackFailed { old, new, .. } => {
                assert_eq!((old.as_str(), new.as_str()), ("pia-ca", "pia-nl"));
            }
            other => panic!("expected RollbackFailed, got {other}"),
        }
    }

    #[test]
    fn dry_run_reports_the_switch_without_writing_config() {
        let (p, seen) = Case::new(vec![(Some(100.0), Some(20.0), None)]).go(fast(1), false);
        let p = p.unwrap();
        assert_eq!(p.switch_to.as_deref(), Some("pia-nl"));
        assert!(p.dry_run && !p.executed && p.steps.len() == 4);
        assert!(posts(&seen).is_empty());
    }

    #[test]
    fn silent_candidates_never_trigger_a_switch() {
        let (p, _) = Case::new(vec![(Some(100.0), None, None)]).go(fast(1), true);
        let p = p.unwrap();
        assert!(p.switch_to.is_none());
        assert_eq!(p.rounds[0].best_score, 0.0);
    }

    #[test]
    fn a_ratio_of_one_is_rejected() {
        let th = Thresholds {
            switch_ratio: 1.0,
            ..fast(1)
        };
        let (out, seen) = Case::new(vec![]).go(th, false);
        assert!(matches!(out, Err(OpnsenseError::InvalidArgument(_))));
        assert!(seen.is_empty());
    }
}
