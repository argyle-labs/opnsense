//! Handshake-based PIA failover between pre-provisioned WireGuard peers.
//!
//! When the tunnel is stale, the enabled peer is disabled and the next peer in
//! preference order (cyclic) is enabled, then WireGuard is reconfigured. Peers
//! must already be registered with PIA: obtaining a fresh server key (`addKey`)
//! needs PIA's API, which no OPNsense endpoint reaches.

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::pia::{field_str, is_ok_status};
use crate::wireguard::{TunnelHealth, tunnel_health};
use crate::{Config, OpnsenseError, SearchResult, get_json, post_json, post_write, truthy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Peer {
    pub uuid: String,
    pub name: String,
    pub enabled: bool,
    pub serveraddress: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FailoverPlan {
    pub tunnel: TunnelHealth,
    /// Candidate peers in preference order.
    pub candidates: Vec<Peer>,
    /// Enabled candidates that will be (or were) disabled.
    pub disable: Vec<String>,
    pub switch_to: Option<String>,
    pub reason: String,
    pub dry_run: bool,
    pub executed: bool,
    /// Tunnel health read after the switch settled; `None` when not switched.
    pub healthy_after: Option<bool>,
    pub steps: Vec<String>,
    /// pf states killed for `--flush-host` after the change.
    #[serde(default)]
    pub states_flushed: Vec<crate::states::FlushResult>,
}

/// Every WireGuard client (peer) row.
pub(crate) async fn list_peers(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<(Peer, String)>, OpnsenseError> {
    let rows: SearchResult<Value> =
        get_json(client, &cfg.api_url("wireguard/client/searchClient")).await?;
    Ok(rows
        .rows
        .iter()
        .map(|r| {
            (
                Peer {
                    uuid: field_str(r, "uuid"),
                    name: field_str(r, "name"),
                    enabled: r.get("enabled").is_some_and(truthy),
                    serveraddress: field_str(r, "serveraddress"),
                },
                field_str(r, "servers"),
            )
        })
        .collect())
}

/// Enabled peers attached to `instance`.
pub(crate) fn active_on(peers: &[(Peer, String)], instance: &str) -> Vec<Peer> {
    peers
        .iter()
        .filter(|(p, servers)| p.enabled && servers.split(',').any(|s| s.trim() == instance))
        .map(|(p, _)| p.clone())
        .collect()
}

/// Candidates: peers attached to `instance` — the named ones in the given
/// order, else all of them sorted by name. A named peer that is unknown, not
/// on the instance, or repeated is an error.
pub(crate) fn candidates(
    peers: Vec<(Peer, String)>,
    instance: &str,
    preference: &[String],
) -> Result<Vec<Peer>, OpnsenseError> {
    let on_instance: Vec<Peer> = peers
        .iter()
        .filter(|(_, servers)| servers.split(',').any(|s| s.trim() == instance))
        .map(|(p, _)| p.clone())
        .collect();
    let out: Vec<Peer> = if preference.is_empty() {
        let mut v = on_instance;
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    } else {
        let mut out: Vec<Peer> = Vec::with_capacity(preference.len());
        for want in preference {
            if out.iter().any(|p| &p.name == want) {
                return Err(OpnsenseError::InvalidArgument(format!(
                    "peer {want} is listed twice"
                )));
            }
            match on_instance.iter().find(|p| &p.name == want) {
                Some(p) => out.push(p.clone()),
                None if peers.iter().any(|(p, _)| &p.name == want) => {
                    return Err(OpnsenseError::InvalidArgument(format!(
                        "peer {want} is not attached to instance {instance}"
                    )));
                }
                None => {
                    return Err(OpnsenseError::NotFound {
                        kind: "wireguard peer",
                        selector: want.clone(),
                    });
                }
            }
        }
        out
    };
    if out.len() < 2 {
        return Err(OpnsenseError::InvalidArgument(format!(
            "failover needs at least two peers for {instance}, found {}",
            out.len()
        )));
    }
    Ok(out)
}

/// `(from, to)`: the first enabled candidate and the one after it, cyclically.
pub(crate) fn next_peer(candidates: &[Peer]) -> (Option<&Peer>, &Peer) {
    match candidates.iter().position(|p| p.enabled) {
        Some(i) => (
            Some(&candidates[i]),
            &candidates[(i + 1) % candidates.len()],
        ),
        None => (None, &candidates[0]),
    }
}

/// Selected server uuids of a peer, from `getClient`'s option map.
async fn peer_servers(
    client: &reqwest::Client,
    cfg: &Config,
    uuid: &str,
) -> Result<String, OpnsenseError> {
    let item: Value = get_json(
        client,
        &cfg.api_url(&format!("wireguard/client/getClient/{uuid}")),
    )
    .await?;
    let servers = item
        .get("client")
        .and_then(|c| c.get("servers"))
        .ok_or_else(|| OpnsenseError::Malformed(format!("peer {uuid}: no client.servers")))?;
    Ok(match servers {
        Value::Object(map) => map
            .iter()
            .filter(|(_, o)| o.get("selected").is_some_and(truthy))
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(","),
        Value::String(s) => s.clone(),
        _ => String::new(),
    })
}

/// `setClient` rebuilds server membership from the posted `servers`, so it
/// is always re-sent; omitting it would detach the peer from its instance.
async fn set_peer_enabled(
    client: &reqwest::Client,
    cfg: &Config,
    uuid: &str,
    enabled: bool,
) -> Result<(), OpnsenseError> {
    let servers = peer_servers(client, cfg, uuid).await?;
    post_write(
        client,
        &cfg.api_url(&format!("wireguard/client/setClient/{uuid}")),
        &json!({"client": {"enabled": if enabled { "1" } else { "0" }, "servers": servers}}),
    )
    .await?;
    Ok(())
}

/// Enable `to`, disable every peer in `disable`, reconfigure WireGuard. The
/// target is enabled first so a failure part-way leaves a peer up.
pub(crate) async fn switch_peers(
    client: &reqwest::Client,
    cfg: &Config,
    disable: &[Peer],
    to: &Peer,
) -> Result<(), OpnsenseError> {
    if disable.iter().any(|p| p.uuid == to.uuid) {
        return Err(OpnsenseError::InvalidArgument(format!(
            "refusing to switch peer {} to itself",
            to.name
        )));
    }
    set_peer_enabled(client, cfg, &to.uuid, true).await?;
    for p in disable {
        set_peer_enabled(client, cfg, &p.uuid, false).await?;
    }
    let v = post_json(
        client,
        &cfg.api_url("wireguard/service/reconfigure"),
        &json!({}),
    )
    .await?;
    if !is_ok_status(&v) {
        return Err(OpnsenseError::Rejected {
            result: field_str(&v, "result"),
            body: v.to_string(),
        });
    }
    Ok(())
}

/// Planned steps of [`switch_peers`], in execution order.
pub(crate) fn switch_steps(disable: &[Peer], to: &Peer) -> Vec<String> {
    let mut steps = vec![format!(
        "POST wireguard/client/setClient/{} enabled=1",
        to.uuid
    )];
    steps.extend(
        disable
            .iter()
            .map(|p| format!("POST wireguard/client/setClient/{} enabled=0", p.uuid)),
    );
    steps.push("POST wireguard/service/reconfigure".to_string());
    steps
}

/// Plan, and with `execute` perform, a failover of the PIA tunnel. Nothing
/// switches while the tunnel is healthy. After a switch, the tunnel is read
/// again once `settle` has passed and reported in `healthy_after`.
pub async fn failover(
    client: &reqwest::Client,
    cfg: &Config,
    instance: Option<&str>,
    preference: &[String],
    stale_after_secs: u64,
    settle: std::time::Duration,
    execute: bool,
) -> Result<FailoverPlan, OpnsenseError> {
    let tunnel = tunnel_health(client, cfg, instance, stale_after_secs).await?;
    let candidates = candidates(list_peers(client, cfg).await?, &tunnel.instance, preference)?;
    let mut plan = FailoverPlan {
        tunnel,
        candidates,
        disable: Vec::new(),
        switch_to: None,
        reason: String::new(),
        dry_run: !execute,
        executed: false,
        healthy_after: None,
        steps: Vec::new(),
        states_flushed: Vec::new(),
    };
    if plan.tunnel.healthy {
        plan.reason = "tunnel healthy; no failover".to_string();
        return Ok(plan);
    }
    let to = next_peer(&plan.candidates).1.clone();
    let disable: Vec<Peer> = plan
        .candidates
        .iter()
        .filter(|p| p.enabled && p.uuid != to.uuid)
        .cloned()
        .collect();
    plan.reason = format!(
        "no handshake within {}s on {}",
        plan.tunnel.stale_after_secs, plan.tunnel.interface
    );
    plan.steps = switch_steps(&disable, &to);
    plan.disable = disable.iter().map(|p| p.name.clone()).collect();
    plan.switch_to = Some(to.name.clone());
    if !execute {
        return Ok(plan);
    }
    switch_peers(client, cfg, &disable, &to).await?;
    plan.executed = true;
    tokio::time::sleep(settle).await;
    plan.healthy_after = Some(
        tunnel_health(client, cfg, Some(&plan.tunnel.instance), stale_after_secs)
            .await
            .is_ok_and(|t| t.healthy),
    );
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};

    const STALE: &str = r#"{"rows":[
        {"if":"wg4","type":"interface","ifname":"PIA"},
        {"if":"wg4","type":"peer","ifname":"PIA","name":"pia-ca","latest-handshake-age":900}]}"#;
    const FRESH: &str = r#"{"rows":[
        {"if":"wg4","type":"interface","ifname":"PIA"},
        {"if":"wg4","type":"peer","ifname":"PIA","name":"pia-ca","latest-handshake-age":30}]}"#;
    const CLIENTS: &str = r#"{"rows":[
        {"uuid":"c-nl","name":"pia-nl","enabled":"0","serveraddress":"198.51.100.2","servers":"PIA"},
        {"uuid":"c-ca","name":"pia-ca","enabled":"1","serveraddress":"198.51.100.1","servers":"PIA"},
        {"uuid":"c-x","name":"laptop","enabled":"1","servers":"office"}]}"#;
    const GET_CLIENT: &str = r#"{"client":{"servers":{"s-pia":{"value":"PIA","selected":1},"s-off":{"value":"office","selected":0}}}}"#;

    /// `show` answers the pre-switch read; the post-switch read gets FRESH.
    fn routes<'a>(show: &'a str, clients: &'a str) -> Vec<Route<'a>> {
        vec![
            ("GET", "/api/wireguard/service/show", 200, show),
            ("GET", "/api/wireguard/service/show", 200, FRESH),
            ("GET", "/api/wireguard/client/searchClient", 200, clients),
            ("GET", "/getClient/c-y", 200, GET_CLIENT),
            ("POST", "/setClient/c-y", 200, r#"{"result":"saved"}"#),
            ("GET", "/getClient/c-nl", 200, GET_CLIENT),
            ("GET", "/getClient/c-ca", 200, GET_CLIENT),
            ("POST", "/setClient/c-nl", 200, r#"{"result":"saved"}"#),
            ("POST", "/setClient/c-ca", 200, r#"{"result":"saved"}"#),
            (
                "POST",
                "/api/wireguard/service/reconfigure",
                200,
                r#"{"result":"ok"}"#,
            ),
        ]
    }

    fn plan_with(
        show: &str,
        clients: &str,
        pref: &[&str],
        execute: bool,
    ) -> (Result<FailoverPlan, OpnsenseError>, Vec<Seen>) {
        let pref: Vec<String> = pref.iter().map(|s| s.to_string()).collect();
        run(&routes(show, clients), |c, cfg| async move {
            failover(
                &c,
                &cfg,
                None,
                &pref,
                180,
                std::time::Duration::ZERO,
                execute,
            )
            .await
        })
    }

    fn plan(
        show: &str,
        pref: &[&str],
        execute: bool,
    ) -> (Result<FailoverPlan, OpnsenseError>, Vec<Seen>) {
        plan_with(show, CLIENTS, pref, execute)
    }

    #[test]
    fn healthy_tunnel_never_switches() {
        let (p, seen) = plan(FRESH, &[], true);
        let p = p.unwrap();
        assert!(p.switch_to.is_none() && !p.executed);
        assert!(seen.iter().all(|r| r.method == "GET"));
    }

    #[test]
    fn stale_tunnel_plans_the_next_peer_dry_run() {
        let (p, seen) = plan(STALE, &[], false);
        let p = p.unwrap();
        assert_eq!(
            p.candidates
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            ["pia-ca", "pia-nl"],
            "peers of other instances are excluded"
        );
        assert_eq!(p.disable, ["pia-ca"]);
        assert_eq!(p.switch_to.as_deref(), Some("pia-nl"));
        assert!(p.dry_run && !p.executed && p.healthy_after.is_none());
        assert_eq!(
            p.steps,
            [
                "POST wireguard/client/setClient/c-nl enabled=1",
                "POST wireguard/client/setClient/c-ca enabled=0",
                "POST wireguard/service/reconfigure",
            ],
            "steps are listed in execution order"
        );
        assert!(seen.iter().all(|r| r.method == "GET"));
    }

    #[test]
    fn execute_enables_target_first_and_preserves_servers() {
        let (p, seen) = plan(STALE, &[], true);
        let p = p.unwrap();
        assert!(p.executed);
        assert_eq!(p.healthy_after, Some(true), "post-switch read is reported");
        let posts: Vec<&Seen> = seen.iter().filter(|r| r.method == "POST").collect();
        assert_eq!(posts.len(), 3);
        assert!(posts[0].url.ends_with("/setClient/c-nl"));
        assert_eq!(
            posts[0].body,
            r#"{"client":{"enabled":"1","servers":"s-pia"}}"#
        );
        assert!(posts[1].url.ends_with("/setClient/c-ca"));
        assert_eq!(
            posts[1].body,
            r#"{"client":{"enabled":"0","servers":"s-pia"}}"#
        );
        assert!(posts[2].url.ends_with("/service/reconfigure"));
    }

    #[test]
    fn preference_order_wraps_around() {
        let (p, _) = plan(STALE, &["pia-nl", "pia-ca"], false);
        let p = p.unwrap();
        assert_eq!(p.disable, ["pia-ca"]);
        assert_eq!(
            p.switch_to.as_deref(),
            Some("pia-nl"),
            "last wraps to first"
        );
    }

    #[test]
    fn unknown_or_too_few_peers_error() {
        let err = plan(STALE, &["pia-ca", "nope"], false).0.unwrap_err();
        assert!(matches!(err, OpnsenseError::NotFound { .. }), "{err}");
        let err = plan(STALE, &["pia-ca"], false).0.unwrap_err();
        assert!(err.to_string().contains("at least two peers"), "{err}");
    }

    #[test]
    fn named_peers_must_be_on_the_instance_and_unique() {
        let err = plan(STALE, &["pia-ca", "laptop"], false).0.unwrap_err();
        assert!(
            err.to_string().contains("not attached to instance PIA"),
            "{err}"
        );
        let err = plan(STALE, &["pia-ca", "pia-nl", "pia-ca"], false)
            .0
            .unwrap_err();
        assert!(err.to_string().contains("listed twice"), "{err}");
    }

    #[test]
    fn every_other_enabled_candidate_is_disabled() {
        let clients = r#"{"rows":[
            {"uuid":"c-nl","name":"pia-nl","enabled":"0","servers":"PIA"},
            {"uuid":"c-ca","name":"pia-ca","enabled":"1","servers":"PIA"},
            {"uuid":"c-y","name":"pia-zz","enabled":"1","servers":"PIA"}]}"#;
        let (p, seen) = plan_with(STALE, clients, &[], true);
        let p = p.unwrap();
        assert_eq!(p.switch_to.as_deref(), Some("pia-nl"));
        assert_eq!(p.disable, ["pia-ca", "pia-zz"]);
        let posts: Vec<&str> = seen
            .iter()
            .filter(|r| r.method == "POST")
            .map(|r| r.path())
            .collect();
        assert!(posts[0].ends_with("/setClient/c-nl"));
        assert!(posts[1].ends_with("/setClient/c-ca"));
        assert!(posts[2].ends_with("/setClient/c-y"));
    }

    #[test]
    fn switch_to_self_is_refused() {
        let me = Peer {
            uuid: "a".into(),
            name: "a".into(),
            enabled: true,
            serveraddress: String::new(),
        };
        let (out, seen) = run(&[], |c, cfg| {
            let me = me.clone();
            async move { switch_peers(&c, &cfg, std::slice::from_ref(&me), &me).await }
        });
        assert!(matches!(out, Err(OpnsenseError::InvalidArgument(_))));
        assert!(seen.is_empty());
    }

    #[test]
    fn with_no_enabled_peer_the_first_candidate_is_chosen() {
        let c = vec![
            Peer {
                uuid: "a".into(),
                name: "a".into(),
                enabled: false,
                serveraddress: String::new(),
            },
            Peer {
                uuid: "b".into(),
                name: "b".into(),
                enabled: false,
                serveraddress: String::new(),
            },
        ];
        let (from, to) = next_peer(&c);
        assert!(from.is_none());
        assert_eq!(to.name, "a");
    }
}
