use std::collections::BTreeMap;

use plugin_toolkit::anyhow::{Result, anyhow, bail};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::tunnel::{
    PeerState, PortAliasOutcome, PortAliasSet, TunnelApply, TunnelApplyOutcome, TunnelProvider,
    TunnelQuery, TunnelState,
};

use crate::endpoint::{enabled_endpoints, resolve_config};
use crate::firewall::{AliasSpec, AliasType, list_aliases, set_alias, validate_alias};
use crate::plan::Action;
use crate::{WireguardHandshakeReport, wireguard_handshakes};

const STALE_AFTER_SECS: u64 = 180;

#[derive(Debug, Clone)]
pub struct OpnsenseTunnels {
    provider: &'static str,
}

impl OpnsenseTunnels {
    pub fn new(provider: &'static str) -> Self {
        Self { provider }
    }

    async fn endpoint_tunnels(&self, endpoint: &str) -> Result<Vec<TunnelState>> {
        let cfg = resolve_config(endpoint).await?;
        let client = cfg.build_client()?;
        let report = wireguard_handshakes(&client, &cfg, STALE_AFTER_SECS, unix_now()).await?;
        Ok(tunnel_states(self.provider, endpoint, report))
    }

    async fn owning_endpoint(&self, alias: &str) -> Result<String> {
        let mut owners = Vec::new();
        for endpoint in enabled_endpoints()? {
            let cfg = resolve_config(&endpoint).await?;
            let client = cfg.build_client()?;
            let aliases = list_aliases(&client, &cfg).await?;
            if let Some(found) = aliases.iter().find(|a| a.name == alias) {
                if found.kind != AliasType::Port {
                    bail!("alias `{alias}` on `{endpoint}` is not a port alias");
                }
                owners.push(endpoint);
            }
        }
        match owners.as_slice() {
            [one] => Ok(one.clone()),
            [] => bail!("no enabled opnsense endpoint has a port alias named `{alias}`"),
            many => bail!("port alias `{alias}` exists on several endpoints: {many:?}"),
        }
    }

    async fn set_port_alias(&self, set: PortAliasSet) -> Result<PortAliasOutcome> {
        let endpoint = self.owning_endpoint(&set.alias).await?;
        let cfg = resolve_config(&endpoint).await?;
        let client = cfg.build_client()?;
        let current = list_aliases(&client, &cfg)
            .await?
            .into_iter()
            .find(|a| a.name == set.alias)
            .ok_or_else(|| anyhow!("port alias `{}` vanished from `{endpoint}`", set.alias))?;
        let spec = AliasSpec {
            name: current.name,
            rename_to: None,
            kind: AliasType::Port,
            content: set.ports.iter().map(u16::to_string).collect(),
            description: current.description,
            enabled: current.enabled,
        };
        validate_alias(&spec)?;
        let written = set_alias(&client, &cfg, spec).await?;
        Ok(PortAliasOutcome {
            changed: written.plan.action != Action::Unchanged,
        })
    }
}

impl TunnelProvider for OpnsenseTunnels {
    fn name(&self) -> &str {
        self.provider
    }

    fn list(&self, query: TunnelQuery) -> BoxFuture<'_, Result<Vec<TunnelState>>> {
        Box::pin(async move {
            let mut tunnels = Vec::new();
            for endpoint in enabled_endpoints()? {
                tunnels.extend(self.endpoint_tunnels(&endpoint).await?);
            }
            tunnels.retain(|t| query.id.as_ref().is_none_or(|id| *id == t.id));
            Ok(tunnels)
        })
    }

    fn apply(&self, apply: TunnelApply) -> BoxFuture<'_, Result<TunnelApplyOutcome>> {
        Box::pin(async move {
            bail!(
                "opnsense does not apply tunnel settings; `{}` is left untouched",
                apply.tunnel_id
            )
        })
    }

    fn port_alias_set(&self, set: PortAliasSet) -> BoxFuture<'_, Result<PortAliasOutcome>> {
        Box::pin(self.set_port_alias(set))
    }
}

pub fn tunnel_states(
    provider: &str,
    endpoint: &str,
    report: WireguardHandshakeReport,
) -> Vec<TunnelState> {
    let mut by_device: BTreeMap<String, Vec<PeerState>> = BTreeMap::new();
    for peer in report.peers {
        by_device
            .entry(peer.interface)
            .or_default()
            .push(PeerState {
                id: peer.peer,
                endpoint: peer.endpoint.unwrap_or_default(),
                pubkey: peer.public_key,
                latest_handshake: peer.latest_handshake,
            });
    }
    by_device
        .into_iter()
        .map(|(device, peers)| TunnelState {
            provider: provider.to_owned(),
            id: format!("{endpoint}/{device}"),
            device,
            enabled: true,
            local_address: String::new(),
            peers,
        })
        .collect()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WireguardPeerHandshake;

    fn peer(interface: &str, name: &str) -> WireguardPeerHandshake {
        WireguardPeerHandshake {
            interface: interface.into(),
            peer: name.into(),
            public_key: format!("{name}-key"),
            endpoint: Some("vpn.example:51820".into()),
            latest_handshake: Some(100),
            handshake_age_secs: Some(5),
            stale: false,
        }
    }

    #[test]
    fn peers_group_into_one_tunnel_per_device() {
        let report = WireguardHandshakeReport {
            stale_after_secs: STALE_AFTER_SECS,
            peers: vec![peer("wg1", "a"), peer("wg0", "b"), peer("wg1", "c")],
            stale_count: 0,
        };
        let tunnels = tunnel_states("opnsense", "fw", report);
        let ids: Vec<&str> = tunnels.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["fw/wg0", "fw/wg1"]);
        assert_eq!(tunnels[1].peers.len(), 2);
        assert_eq!(tunnels[1].peers[0].pubkey, "a-key");
        assert_eq!(tunnels[0].peers[0].latest_handshake, Some(100));
    }
}
