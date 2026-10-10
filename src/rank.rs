//! Rank PIA servers by expected throughput, measured from the firewall.
//!
//! A server's score is `1000 / avg_rtt_ms * (1 - loss)`: single-flow TCP
//! throughput scales with 1/RTT and collapses with loss, and a WireGuard
//! server that is not the active peer cannot be load-tested without
//! provisioning it. Higher is better; no reply scores 0.

use std::time::Duration;

use plugin_toolkit::reqwest;
use serde::{Deserialize, Serialize};

use crate::pia_servers::PiaRegion;
use crate::probe::{RttSample, rtt};
use crate::{Config, OpnsenseError};

/// Switching policy for throughput-driven server selection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Thresholds {
    /// Switch when the current server scores below this fraction of the best.
    pub switch_ratio: f64,
    /// ...for this many consecutive probe rounds.
    pub consecutive: u32,
    /// Ping window per round.
    pub probe_secs: u64,
    /// Pause between rounds.
    pub interval_secs: u64,
    /// Targets probed at once.
    pub batch: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            switch_ratio: 0.5,
            consecutive: 3,
            probe_secs: 5,
            interval_secs: 60,
            batch: 8,
        }
    }
}

impl Thresholds {
    pub fn validate(&self) -> Result<(), OpnsenseError> {
        let bad = |m: &str| Err(OpnsenseError::InvalidArgument(m.to_string()));
        if !(self.switch_ratio > 0.0 && self.switch_ratio <= 1.0) {
            return bad("switch_ratio must be in (0, 1]");
        }
        if self.consecutive == 0 || self.batch == 0 || self.probe_secs == 0 {
            return bad("consecutive, batch and probe_secs must be at least 1");
        }
        if self.probe_secs > MAX_PROBE_SECS
            || self.interval_secs > MAX_INTERVAL_SECS
            || self.consecutive > MAX_CONSECUTIVE
            || self.batch > MAX_BATCH
        {
            return Err(OpnsenseError::InvalidArgument(format!(
                "limits: probe_secs <= {MAX_PROBE_SECS}, interval_secs <= {MAX_INTERVAL_SECS}, \
                 consecutive <= {MAX_CONSECUTIVE}, batch <= {MAX_BATCH}"
            )));
        }
        Ok(())
    }
}

/// Hard upper bounds so one call cannot occupy the firewall for hours.
pub const MAX_PROBE_SECS: u64 = 60;
pub const MAX_INTERVAL_SECS: u64 = 3600;
pub const MAX_CONSECUTIVE: u32 = 10;
pub const MAX_BATCH: usize = 32;

pub fn score(s: &RttSample) -> f64 {
    match s.avg_ms {
        Some(ms) if ms.is_finite() && ms > 0.0 && s.loss.is_finite() => {
            1000.0 / ms * (1.0 - s.loss.clamp(0.0, 1.0))
        }
        _ => 0.0,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Ranked {
    pub region: String,
    pub region_name: String,
    pub ip: String,
    pub cn: String,
    pub sample: RttSample,
    pub score: f64,
}

/// `(region id, region name, ip, cn)` for the first WireGuard server of each
/// region, restricted to `only` (region ids) when non-empty.
pub(crate) fn targets(
    regions: &[PiaRegion],
    only: &[String],
) -> Vec<(String, String, String, String)> {
    regions
        .iter()
        .filter(|r| only.is_empty() || only.iter().any(|o| o == &r.id))
        .filter_map(|r| {
            r.wireguard
                .first()
                .map(|s| (r.id.clone(), r.name.clone(), s.ip.clone(), s.cn.clone()))
        })
        .collect()
}

/// Probe `ips` in batches from the firewall.
pub(crate) async fn probe_all(
    client: &reqwest::Client,
    cfg: &Config,
    ips: &[String],
    th: &Thresholds,
) -> Result<Vec<RttSample>, OpnsenseError> {
    let mut out = Vec::with_capacity(ips.len());
    for chunk in ips.chunks(th.batch) {
        out.extend(rtt(client, cfg, chunk, Duration::from_secs(th.probe_secs)).await?);
    }
    Ok(out)
}

/// Probe one server per region from the firewall and rank best-first.
pub async fn rank(
    client: &reqwest::Client,
    cfg: &Config,
    regions: &[PiaRegion],
    only: &[String],
    th: &Thresholds,
) -> Result<Vec<Ranked>, OpnsenseError> {
    th.validate()?;
    let t = targets(regions, only);
    if t.is_empty() {
        return Err(OpnsenseError::NotFound {
            kind: "PIA region",
            selector: if only.is_empty() {
                "any".to_string()
            } else {
                only.join(",")
            },
        });
    }
    let ips: Vec<String> = t.iter().map(|x| x.2.clone()).collect();
    let samples = probe_all(client, cfg, &ips, th).await?;
    let mut ranked: Vec<Ranked> = t
        .into_iter()
        .zip(samples)
        .map(|((region, region_name, ip, cn), sample)| Ranked {
            score: score(&sample),
            region,
            region_name,
            ip,
            cn,
            sample,
        })
        .collect();
    ranked.sort_by(|a, b| b.score.total_cmp(&a.score));
    Ok(ranked)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pia_servers::{parse, tests::LIST};
    use crate::testkit::{Route, run};

    fn sample(avg: Option<f64>, loss: f64) -> RttSample {
        RttSample {
            target: String::new(),
            sent: 5,
            received: if avg.is_some() { 5 } else { 0 },
            loss,
            avg_ms: avg,
        }
    }

    #[test]
    fn score_prefers_low_rtt_and_penalises_loss() {
        assert_eq!(score(&sample(Some(20.0), 0.0)), 50.0);
        assert_eq!(score(&sample(Some(20.0), 0.5)), 25.0);
        assert!(score(&sample(Some(10.0), 0.0)) > score(&sample(Some(20.0), 0.0)));
        assert_eq!(score(&sample(None, 1.0)), 0.0);
        for bad in [0.0, -5.0, f64::NAN, f64::INFINITY] {
            assert_eq!(score(&sample(Some(bad), 0.0)), 0.0, "{bad}");
        }
        assert_eq!(score(&sample(Some(20.0), f64::NAN)), 0.0);
    }

    #[test]
    fn defaults_and_validation() {
        let d = Thresholds::default();
        assert_eq!((d.switch_ratio, d.consecutive), (0.5, 3));
        assert!(d.validate().is_ok());
        for bad in [
            Thresholds {
                switch_ratio: 0.0,
                ..d.clone()
            },
            Thresholds {
                switch_ratio: 1.5,
                ..d.clone()
            },
            Thresholds {
                consecutive: 0,
                ..d.clone()
            },
            Thresholds {
                batch: 0,
                ..d.clone()
            },
            Thresholds {
                probe_secs: MAX_PROBE_SECS + 1,
                ..d.clone()
            },
            Thresholds {
                interval_secs: MAX_INTERVAL_SECS + 1,
                ..d.clone()
            },
            Thresholds {
                consecutive: MAX_CONSECUTIVE + 1,
                ..d.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn ranks_best_first_from_firewall_probes() {
        let regions = parse(LIST, true).unwrap();
        let routes: Vec<Route> = vec![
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
            ("POST", "/ping/start/j1", 200, "{}"),
            ("POST", "/ping/start/j2", 200, "{}"),
            (
                "GET",
                "/api/diagnostics/ping/searchJobs",
                200,
                crate::probe::tests::JOBS,
            ),
            ("POST", "/ping/stop/j1", 200, "{}"),
            ("POST", "/ping/stop/j2", 200, "{}"),
            ("POST", "/ping/remove/j1", 200, "{}"),
            ("POST", "/ping/remove/j2", 200, "{}"),
        ];
        let th = Thresholds {
            probe_secs: 1,
            ..Default::default()
        };
        // validate() forbids a zero window, so this test sleeps 1s.
        let (out, _) = run(&routes, |c, cfg| async move {
            rank(&c, &cfg, &regions, &[], &th).await
        });
        let r = out.unwrap();
        assert_eq!(r[0].region, "ca");
        assert_eq!(r[0].ip, "198.51.100.1");
        assert_eq!(r[1].region, "nl_amsterdam");
        assert!(r[0].score > r[1].score);
    }

    #[test]
    fn unknown_region_filter_errors_without_probing() {
        let regions = parse(LIST, true).unwrap();
        let (out, seen) = run(&[], |c, cfg| async move {
            rank(
                &c,
                &cfg,
                &regions,
                &["nope".to_string()],
                &Thresholds::default(),
            )
            .await
        });
        assert!(matches!(out, Err(OpnsenseError::NotFound { .. })));
        assert!(seen.is_empty());
    }
}
