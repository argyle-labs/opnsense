//! Converge PIA gateways: disable stale ones left by earlier regions.
//!
//! A stale gateway is an enabled `*pia*` gateway, other than the live one,
//! whose monitor status reads down. They are disabled (reversible), never
//! deleted, in one transaction: one `routes reconfigure`, then the live
//! tunnel and gateway are re-checked after `settle`, and every change is
//! reverted on a regression.

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::json;
use serde::{Deserialize, Serialize};

use crate::pia::{
    PiaSelectors, choose_gateway, gateway_gate, is_uuid, pia_gateways, reconfigure_routes,
    stale_gateways_of,
};
use crate::{Config, OpnsenseError, post_write};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ConvergePlan {
    pub live: String,
    /// Stale gateways to disable.
    pub disable: Vec<String>,
    /// Stale gateways left alone because they have no MVC uuid.
    pub skipped_legacy: Vec<String>,
    /// PIA gateway names that do not mention the live gateway's region word;
    /// reported only — renaming would break rules that reference them.
    pub naming: Vec<String>,
    pub dry_run: bool,
    pub executed: bool,
    pub steps: Vec<String>,
}

async fn set_disabled(
    client: &reqwest::Client,
    cfg: &Config,
    uuid: &str,
    disabled: bool,
) -> Result<(), OpnsenseError> {
    post_write(
        client,
        &cfg.api_url(&format!("routing/settings/setGateway/{uuid}")),
        &json!({"gateway_item": {"disabled": if disabled { "1" } else { "0" }}}),
    )
    .await
    .map(|_| ())
}

/// Plan, and with `execute` apply, the stale-gateway convergence.
pub async fn converge(
    client: &reqwest::Client,
    cfg: &Config,
    sel: &PiaSelectors,
    settle: std::time::Duration,
    execute: bool,
) -> Result<ConvergePlan, OpnsenseError> {
    let gws = pia_gateways(client, cfg).await?;
    let live = choose_gateway(&gws, sel.gateway.as_deref())?;
    let stale = stale_gateways_of(&gws, Some(&live.name));
    let (disable, skipped_legacy): (Vec<_>, Vec<_>) = gws
        .iter()
        .filter(|g| stale.contains(&g.name))
        .partition(|g| is_uuid(&g.uuid));
    // The live gateway's region word, e.g. VANCOUVER in GW_PIA_VANCOUVER.
    let region_word = live
        .name
        .rsplit('_')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let naming = gws
        .iter()
        .filter(|g| !g.disabled && g.name != live.name)
        .filter(|g| !g.name.to_ascii_lowercase().contains(&region_word))
        .map(|g| g.name.clone())
        .collect();
    let mut plan = ConvergePlan {
        live: live.name.clone(),
        disable: disable.iter().map(|g| g.name.clone()).collect(),
        skipped_legacy: skipped_legacy.iter().map(|g| g.name.clone()).collect(),
        naming,
        dry_run: !execute,
        executed: false,
        steps: Vec::new(),
    };
    if disable.is_empty() {
        return Ok(plan);
    }
    plan.steps = disable
        .iter()
        .map(|g| format!("POST routing/settings/setGateway/{} disabled=1", g.uuid))
        .collect();
    plan.steps.push("POST routing/settings/reconfigure".into());
    plan.steps.push(format!(
        "wait {}s, check {} + tunnel; re-enable all on a regression",
        settle.as_secs(),
        live.name
    ));
    if !execute {
        return Ok(plan);
    }
    let baseline = gateway_gate(client, cfg, sel, &live.uuid).await;
    let mut done: Vec<&crate::pia::GatewayInfo> = Vec::new();
    let mut failure: Option<String> = None;
    for g in &disable {
        match set_disabled(client, cfg, &g.uuid, true).await {
            Ok(()) => done.push(g),
            Err(e) => {
                failure = Some(format!("disable {}: {e}", g.name));
                break;
            }
        }
    }
    if !done.is_empty() {
        plan.executed = true;
    }
    if failure.is_none() {
        failure = match reconfigure_routes(client, cfg).await {
            Err(e) => Some(format!("reconfigure: {e}")),
            Ok(()) => {
                tokio::time::sleep(settle).await;
                gateway_gate(client, cfg, sel, &live.uuid)
                    .await
                    .regressions_from(&baseline)
                    .map(|r| format!("health gate: {r}"))
            }
        };
    }
    let Some(cause) = failure else {
        return Ok(plan);
    };
    let mut undo = Vec::new();
    for g in &done {
        if let Err(e) = set_disabled(client, cfg, &g.uuid, false).await {
            undo.push(format!("re-enable {}: {e}", g.name));
        }
    }
    if !done.is_empty()
        && let Err(e) = reconfigure_routes(client, cfg).await
    {
        undo.push(format!("reconfigure: {e}"));
    }
    let names = done
        .iter()
        .map(|g| g.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if undo.is_empty() {
        Err(OpnsenseError::RolledBack {
            what: "pia gateway convergence".into(),
            restored: format!("enabled: {names}"),
            attempted: format!("disabled: {names}"),
            cause,
        })
    } else {
        Err(OpnsenseError::RollbackFailed {
            what: "pia gateway convergence".into(),
            old: format!("enabled: {names}"),
            new: format!("disabled: {names}"),
            cause: format!("{cause}; undo failed: {}", undo.join("; ")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};
    use crate::wireguard::tests::SHOW;

    const U1: &str = "11111111-1111-4111-8111-111111111111";
    const U2: &str = "22222222-2222-4222-8222-222222222222";

    fn rows(live_status: &str) -> String {
        json!({"rows":[
            {"uuid": U1, "name":"GW_PIA_VANCOUVER","gateway":"10.20.128.1","disabled":false,"status": live_status},
            {"uuid": U2, "name":"GW_PIA_SWEDEN","gateway":"10.9.128.1","disabled":false,"status":"Offline"},
            {"uuid":"GW_PIA_USWEST","name":"GW_PIA_USWEST","gateway":"10.8.128.1","disabled":false,"status":"Offline"}
        ]})
        .to_string()
    }

    fn go(
        rows_seq: &[String],
        reconf: u16,
        execute: bool,
    ) -> (Result<ConvergePlan, OpnsenseError>, Vec<Seen>) {
        let set1 = format!("/setGateway/{U2}");
        let mut routes: Vec<Route> = rows_seq
            .iter()
            .map(|r| {
                (
                    "GET",
                    "/api/routing/settings/searchGateway",
                    200u16,
                    r.as_str(),
                )
            })
            .collect();
        routes.extend([
            ("GET", "/api/wireguard/service/show", 200, SHOW),
            ("POST", set1.as_str(), 200, r#"{"result":"saved"}"#),
            (
                "POST",
                "/api/routing/settings/reconfigure",
                reconf,
                r#"{"status":"ok"}"#,
            ),
            (
                "POST",
                "/api/routing/settings/reconfigure",
                200,
                r#"{"status":"ok"}"#,
            ),
        ]);
        let sel = PiaSelectors {
            gateway: Some("GW_PIA_VANCOUVER".into()),
            stale_after_secs: 180,
            ..Default::default()
        };
        run(&routes, |c, cfg| async move {
            converge(&c, &cfg, &sel, std::time::Duration::from_secs(30), execute).await
        })
    }

    fn bodies(seen: &[Seen]) -> Vec<String> {
        seen.iter()
            .filter(|s| s.path().contains("setGateway"))
            .map(|s| s.body.clone())
            .collect()
    }

    #[test]
    fn plans_disabling_stale_gateways_and_skips_legacy_ones() {
        let (p, seen) = go(&[rows("Online")], 200, false);
        let p = p.unwrap();
        assert_eq!(p.disable, ["GW_PIA_SWEDEN"]);
        assert_eq!(p.skipped_legacy, ["GW_PIA_USWEST"]);
        assert_eq!(p.naming, ["GW_PIA_SWEDEN", "GW_PIA_USWEST"]);
        assert!(p.dry_run && !p.executed);
        assert!(seen.iter().all(|s| s.method == "GET"));
    }

    #[test]
    fn execute_disables_and_keeps_a_healthy_live_gateway() {
        let (p, seen) = go(&[rows("Online")], 200, true);
        assert!(p.unwrap().executed);
        assert_eq!(bodies(&seen), [r#"{"gateway_item":{"disabled":"1"}}"#]);
    }

    #[test]
    fn a_live_gateway_regression_re_enables_everything() {
        let (p, seen) = go(
            &[rows("Online"), rows("Online"), rows("Offline")],
            200,
            true,
        );
        assert!(matches!(p, Err(OpnsenseError::RolledBack { .. })), "{p:?}");
        assert_eq!(
            bodies(&seen),
            [
                r#"{"gateway_item":{"disabled":"1"}}"#,
                r#"{"gateway_item":{"disabled":"0"}}"#
            ]
        );
    }

    #[test]
    fn a_failed_reconfigure_re_enables_everything() {
        let (p, seen) = go(&[rows("Online")], 500, true);
        assert!(matches!(p, Err(OpnsenseError::RolledBack { .. })), "{p:?}");
        assert_eq!(bodies(&seen).len(), 2);
    }
}
