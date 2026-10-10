//! Ensure the PIA kill-switch rule pair and the inbound port-forward exist, as
//! MVC filter / destination-NAT rules.
//!
//! Only MVC rules are visible to the API. With no MVC pass rule via the PIA
//! gateway the pair may live in legacy rules, so creating one then needs an
//! explicit `create_pass` and a position (`sequence`). After applying, the
//! rules are read back; if they do not check out, the added rules are deleted
//! again and the call fails with [`OpnsenseError::RolledBack`].

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::pia::{
    KillSwitchState, choose_gateway, field_str, inbound_of, kill_switch_of, pia_gateways,
};
use crate::{
    Config, OpnsenseError, PiaForwardedPort, SearchResult, get_json, post_json, post_write,
};

/// Description stamped on rules this plugin creates.
pub const RULE_TAG: &str = "orca opnsense";

#[derive(Debug, Clone, Default)]
pub struct RulesSpec {
    /// PIA gateway; `None` picks the single enabled `*pia*` gateway.
    pub gateway: Option<String>,
    /// Source alias/network of the policy-routed hosts (e.g. `vpn_hosts`).
    pub source: String,
    /// Interface the hosts sit on (e.g. `lan`).
    pub interface: String,
    /// Create the pass-via-gateway rule when no MVC one exists.
    pub create_pass: bool,
    /// Position of a created pass rule; the block goes right after it.
    pub sequence: Option<u32>,
    /// Inbound forward: WireGuard interface identifier (e.g. `opt4`); `None`
    /// skips the forward.
    pub wg_interface: Option<String>,
    /// Port alias carrying the PIA forwarded port.
    pub port_alias: String,
    /// Host and port the forwarded port goes to.
    pub target: String,
    pub local_port: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RulesPlan {
    pub gateway: String,
    pub kill_switch_before: KillSwitchState,
    pub inbound_before: bool,
    /// `(controller, rule body)` for every rule that would be added.
    pub add: Vec<(String, Value)>,
    pub dry_run: bool,
    pub executed: bool,
    pub steps: Vec<String>,
}

fn pass_rule(spec: &RulesSpec, gateway: &str, sequence: u32) -> Value {
    json!({"rule": {
        "enabled": "1", "action": "pass", "quick": "1", "direction": "in",
        "ipprotocol": "inet", "protocol": "any", "interface": spec.interface,
        "source_net": spec.source, "destination_net": "any", "gateway": gateway,
        "sequence": sequence.to_string(),
        "description": format!("{RULE_TAG}: {} out PIA", spec.source),
    }})
}

fn block_rule(spec: &RulesSpec, sequence: u32) -> Value {
    json!({"rule": {
        "enabled": "1", "action": "block", "quick": "1", "direction": "in",
        "ipprotocol": "inet", "protocol": "any", "interface": spec.interface,
        "source_net": spec.source, "destination_net": "any",
        "sequence": sequence.to_string(),
        "description": format!("{RULE_TAG}: kill switch for {}", spec.source),
    }})
}

fn rdr_rule(spec: &RulesSpec, wg: &str) -> Value {
    json!({"rule": {
        "interface": wg, "ipprotocol": "inet", "protocol": "tcp/udp",
        "destination": {"network": format!("{wg}ip"), "port": spec.port_alias},
        "target": spec.target, "local-port": spec.local_port.to_string(),
        "pass": "pass",
        "descr": format!("{RULE_TAG}: PIA forwarded port to {}", spec.target),
    }})
}

fn validate(spec: &RulesSpec) -> Result<(), OpnsenseError> {
    let bad = |m: String| Err(OpnsenseError::InvalidArgument(m));
    if spec.source.is_empty() || spec.interface.is_empty() {
        return bad("source and interface are required".into());
    }
    if spec.wg_interface.is_some() {
        crate::validate_alias_name(&spec.port_alias)?;
        if spec.target.parse::<std::net::IpAddr>().is_err() {
            return bad(format!("target {:?} is not an IP address", spec.target));
        }
        if spec.local_port == 0 {
            return bad("local_port must be in 1-65535".into());
        }
    }
    Ok(())
}

async fn rows(
    client: &reqwest::Client,
    cfg: &Config,
    path: &str,
) -> Result<Vec<Value>, OpnsenseError> {
    let r: SearchResult<Value> = get_json(client, &cfg.api_url(path)).await?;
    Ok(r.rows)
}

fn forward_matches(dnat: &[Value], alias: &str) -> bool {
    let probe = PiaForwardedPort {
        alias: alias.to_string(),
        port: 0,
        source: String::new(),
        nat_target_address: None,
        nat_target_port: None,
    };
    inbound_of(dnat, Some(&probe))
        .iter()
        .any(|f| f.matches_forwarded_port)
}

async fn apply(
    client: &reqwest::Client,
    cfg: &Config,
    controller: &str,
) -> Result<(), OpnsenseError> {
    post_json(
        client,
        &cfg.api_url(&format!("firewall/{controller}/apply")),
        &json!({}),
    )
    .await?;
    Ok(())
}

/// Plan, and with `execute` create and verify, the kill-switch pair and the
/// inbound forward. Dry run by default.
pub async fn ensure(
    client: &reqwest::Client,
    cfg: &Config,
    spec: &RulesSpec,
    execute: bool,
) -> Result<RulesPlan, OpnsenseError> {
    validate(spec)?;
    let gw = choose_gateway(&pia_gateways(client, cfg).await?, spec.gateway.as_deref())?;
    let filter = rows(client, cfg, "firewall/filter/searchRule").await?;
    let ks = kill_switch_of(&filter, &gw.name);
    let mut add: Vec<(String, Value)> = Vec::new();
    match ks.state {
        KillSwitchState::Present => {}
        KillSwitchState::Missing => {
            let pass = filter
                .iter()
                .find(|r| Some(field_str(r, "uuid")) == ks.pass_rule)
                .map(|r| field_str(r, "sequence").parse::<u32>().unwrap_or(0))
                .unwrap_or(0);
            add.push(("filter".into(), block_rule(spec, pass + 1)));
        }
        KillSwitchState::Unknown => {
            let (true, Some(seq)) = (spec.create_pass, spec.sequence) else {
                return Err(OpnsenseError::InvalidArgument(format!(
                    "no MVC pass rule routes via {}; the pair may exist as legacy rules the API \
                     cannot read. Pass --create-pass and --sequence to create it as MVC rules",
                    gw.name
                )));
            };
            add.push(("filter".into(), pass_rule(spec, &gw.name, seq)));
            add.push(("filter".into(), block_rule(spec, seq + 1)));
        }
    }
    let dnat = rows(client, cfg, "firewall/d_nat/searchRule").await?;
    let inbound_before = forward_matches(&dnat, &spec.port_alias);
    if let (Some(wg), false) = (&spec.wg_interface, inbound_before) {
        add.push(("d_nat".into(), rdr_rule(spec, wg)));
    }
    let mut steps: Vec<String> = add
        .iter()
        .map(|(c, b)| format!("POST firewall/{c}/addRule {}", b["rule"]))
        .collect();
    let controllers: Vec<String> = {
        let mut c: Vec<String> = add.iter().map(|(c, _)| c.clone()).collect();
        c.dedup();
        c
    };
    steps.extend(
        controllers
            .iter()
            .map(|c| format!("POST firewall/{c}/apply")),
    );
    if !add.is_empty() {
        steps.push("re-read rules; delete the added ones again if they do not verify".into());
    }
    let mut plan = RulesPlan {
        gateway: gw.name.clone(),
        kill_switch_before: ks.state,
        inbound_before,
        add,
        dry_run: !execute,
        executed: false,
        steps,
    };
    if !execute || plan.add.is_empty() {
        return Ok(plan);
    }
    let mut added: Vec<(String, String)> = Vec::new();
    let mut failure: Option<String> = None;
    for (c, body) in &plan.add {
        match post_write(client, &cfg.api_url(&format!("firewall/{c}/addRule")), body).await {
            Ok(Some(uuid)) => added.push((c.clone(), uuid)),
            Ok(None) => {
                failure = Some(format!("{c}/addRule returned no uuid"));
                break;
            }
            Err(e) => {
                failure = Some(format!("{c}/addRule: {e}"));
                break;
            }
        }
    }
    if failure.is_none() {
        for c in &controllers {
            if let Err(e) = apply(client, cfg, c).await {
                failure = Some(format!("{c}/apply: {e}"));
                break;
            }
        }
    }
    plan.executed = true;
    if failure.is_none() {
        let ks_ok = kill_switch_of(
            &rows(client, cfg, "firewall/filter/searchRule").await?,
            &gw.name,
        )
        .state
            == KillSwitchState::Present;
        let rdr_ok = spec.wg_interface.is_none()
            || forward_matches(
                &rows(client, cfg, "firewall/d_nat/searchRule").await?,
                &spec.port_alias,
            );
        if !(ks_ok && rdr_ok) {
            failure = Some(format!(
                "verification failed (kill switch present: {ks_ok}, inbound forward present: {rdr_ok})"
            ));
        }
    }
    let Some(cause) = failure else {
        return Ok(plan);
    };
    let mut undo_errors = Vec::new();
    for (c, uuid) in &added {
        if let Err(e) = post_write(
            client,
            &cfg.api_url(&format!("firewall/{c}/delRule/{uuid}")),
            &json!({}),
        )
        .await
        {
            undo_errors.push(format!("{c}/delRule/{uuid}: {e}"));
        }
    }
    for c in &controllers {
        if let Err(e) = apply(client, cfg, c).await {
            undo_errors.push(format!("{c}/apply: {e}"));
        }
    }
    let ids = added
        .iter()
        .map(|(c, u)| format!("{c}:{u}"))
        .collect::<Vec<_>>()
        .join(", ");
    if undo_errors.is_empty() {
        Err(OpnsenseError::RolledBack {
            what: "pia rules".into(),
            restored: "previous rule set".into(),
            attempted: ids,
            cause,
        })
    } else {
        Err(OpnsenseError::RollbackFailed {
            what: "pia rules".into(),
            old: "previous rule set".into(),
            new: ids,
            cause: format!("{cause}; undo failed: {}", undo_errors.join("; ")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};

    const GW: &str =
        r#"{"rows":[{"uuid":"g1","name":"GW_PIA","disabled":false,"status":"Online"}]}"#;
    const PASS_ONLY: &str = r#"{"rows":[{"uuid":"p","enabled":"1","action":"pass","source_net":"vpn_hosts","gateway":"GW_PIA","sequence":"10","sort_order":"200000.0000010"}]}"#;
    const PAIR: &str = r#"{"rows":[
        {"uuid":"p","enabled":"1","action":"pass","source_net":"vpn_hosts","gateway":"GW_PIA","sequence":"10","sort_order":"200000.0000010"},
        {"uuid":"b","enabled":"1","action":"block","quick":"1","source_net":"vpn_hosts","gateway":"","sequence":"11","sort_order":"200000.0000011"}]}"#;
    const NO_DNAT: &str = r#"{"rows":[]}"#;
    const DNAT_OK: &str = r#"{"rows":[{"uuid":"n","disabled":"0","destination":{"port":"pia_port"},"target":"10.0.0.15"}]}"#;

    fn spec() -> RulesSpec {
        RulesSpec {
            source: "vpn_hosts".into(),
            interface: "lan".into(),
            wg_interface: Some("opt4".into()),
            port_alias: "pia_port".into(),
            target: "10.0.0.15".into(),
            local_port: 6881,
            ..Default::default()
        }
    }

    fn go(
        filters: &[&str],
        dnats: &[&str],
        spec: RulesSpec,
        execute: bool,
        del_status: u16,
    ) -> (Result<RulesPlan, OpnsenseError>, Vec<Seen>) {
        let mut routes: Vec<Route> = vec![("GET", "/api/routing/settings/searchGateway", 200, GW)];
        for f in filters {
            routes.push(("GET", "/api/firewall/filter/searchRule", 200, f));
        }
        for d in dnats {
            routes.push(("GET", "/api/firewall/d_nat/searchRule", 200, d));
        }
        routes.extend([
            (
                "POST",
                "/api/firewall/filter/addRule",
                200,
                r#"{"result":"saved","uuid":"new-f"}"#,
            ),
            (
                "POST",
                "/api/firewall/d_nat/addRule",
                200,
                r#"{"result":"saved","uuid":"new-n"}"#,
            ),
            (
                "POST",
                "/api/firewall/filter/apply",
                200,
                r#"{"status":"OK"}"#,
            ),
            (
                "POST",
                "/api/firewall/d_nat/apply",
                200,
                r#"{"status":"OK"}"#,
            ),
            (
                "POST",
                "/api/firewall/filter/delRule/new-f",
                del_status,
                r#"{"result":"deleted"}"#,
            ),
            (
                "POST",
                "/api/firewall/d_nat/delRule/new-n",
                200,
                r#"{"result":"deleted"}"#,
            ),
        ]);
        run(&routes, |c, cfg| async move {
            ensure(&c, &cfg, &spec, execute).await
        })
    }

    fn posts(seen: &[Seen]) -> Vec<&str> {
        seen.iter()
            .filter(|s| s.method == "POST")
            .map(|s| s.path().trim_start_matches("https://10.0.0.1"))
            .collect()
    }

    #[test]
    fn complete_setup_is_a_no_op() {
        let (p, seen) = go(&[PAIR], &[DNAT_OK], spec(), true, 200);
        let p = p.unwrap();
        assert!(p.add.is_empty() && !p.executed);
        assert!(posts(&seen).is_empty());
    }

    #[test]
    fn missing_block_and_forward_are_planned_dry_run() {
        let (p, seen) = go(&[PASS_ONLY], &[NO_DNAT], spec(), false, 200);
        let p = p.unwrap();
        assert_eq!(p.kill_switch_before, KillSwitchState::Missing);
        assert_eq!(p.add.len(), 2);
        assert_eq!(p.add[0].1["rule"]["action"], "block");
        assert_eq!(
            p.add[0].1["rule"]["sequence"], "11",
            "directly after the pass rule"
        );
        assert_eq!(p.add[1].1["rule"]["destination"]["network"], "opt4ip");
        assert_eq!(p.add[1].1["rule"]["local-port"], "6881");
        assert!(posts(&seen).is_empty());
    }

    #[test]
    fn execute_adds_applies_and_verifies() {
        let (p, seen) = go(&[PASS_ONLY, PAIR], &[NO_DNAT, DNAT_OK], spec(), true, 200);
        assert!(p.unwrap().executed);
        let w = posts(&seen);
        assert_eq!(
            w,
            [
                "/api/firewall/filter/addRule",
                "/api/firewall/d_nat/addRule",
                "/api/firewall/filter/apply",
                "/api/firewall/d_nat/apply"
            ]
        );
    }

    #[test]
    fn unverified_result_is_deleted_again() {
        let (p, seen) = go(&[PASS_ONLY], &[NO_DNAT], spec(), true, 200);
        assert!(matches!(p, Err(OpnsenseError::RolledBack { .. })), "{p:?}");
        let w = posts(&seen);
        assert!(w.contains(&"/api/firewall/filter/delRule/new-f"));
        assert!(w.contains(&"/api/firewall/d_nat/delRule/new-n"));
    }

    #[test]
    fn failed_undo_is_rollback_failed() {
        let (p, _) = go(&[PASS_ONLY], &[NO_DNAT], spec(), true, 500);
        assert!(
            matches!(p, Err(OpnsenseError::RollbackFailed { .. })),
            "{p:?}"
        );
    }

    #[test]
    fn legacy_only_setup_needs_explicit_creation() {
        let (p, _) = go(&[r#"{"rows":[]}"#], &[DNAT_OK], spec(), false, 200);
        assert!(p.unwrap_err().to_string().contains("--create-pass"));
        let s = RulesSpec {
            create_pass: true,
            sequence: Some(5),
            ..spec()
        };
        let (p, _) = go(&[r#"{"rows":[]}"#], &[DNAT_OK], s, false, 200);
        let p = p.unwrap();
        assert_eq!(p.add[0].1["rule"]["gateway"], "GW_PIA");
        assert_eq!(p.add[1].1["rule"]["sequence"], "6");
    }

    #[test]
    fn bad_specs_are_refused_before_any_request() {
        for s in [
            RulesSpec {
                target: "host".into(),
                ..spec()
            },
            RulesSpec {
                local_port: 0,
                ..spec()
            },
            RulesSpec {
                port_alias: "a-b".into(),
                ..spec()
            },
            RulesSpec {
                source: String::new(),
                ..spec()
            },
        ] {
            let (p, seen) = go(&[], &[], s, false, 200);
            assert!(matches!(p, Err(OpnsenseError::InvalidArgument(_))), "{p:?}");
            assert!(seen.is_empty());
        }
    }
}
