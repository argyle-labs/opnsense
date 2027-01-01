use std::collections::BTreeMap;

use plugin_toolkit::anyhow::{Result, anyhow, bail};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::contract::tunnel::{
    PeerState, PortAliasOutcome, PortAliasSet, TunnelApply, TunnelApplyOutcome, TunnelProvider,
    TunnelQuery, TunnelState,
};

use crate::Config;
use crate::firewall::{Alias, list_aliases, set_port_alias_content};
use crate::instance::{enabled_names, resolve_config};
use crate::{WireguardPeerHandshake, wireguard_handshakes};

#[derive(Debug, Clone)]
pub struct OpnsenseTunnels {
    provider: &'static str,
}

impl OpnsenseTunnels {
    pub fn new(provider: &'static str) -> Self {
        Self { provider }
    }

    async fn instance_tunnels(&self, instance: &str) -> Result<Vec<TunnelState>> {
        let cfg = resolve_config(instance)?;
        let client = cfg.build_client()?;
        let peers = wireguard_handshakes(&client, &cfg).await?;
        Ok(tunnel_states(self.provider, instance, peers))
    }

    async fn owning_alias(&self, name: &str) -> Result<(Config, Alias)> {
        let mut owners = Vec::new();
        for instance in enabled_names()? {
            let cfg = resolve_config(&instance)?;
            let client = cfg.build_client()?;
            let found = list_aliases(&client, &cfg)
                .await?
                .into_iter()
                .find(|a| a.name == name);
            if let Some(alias) = found {
                if !alias.is_port {
                    bail!("alias `{name}` on `{instance}` is not a port alias");
                }
                owners.push((instance, cfg, alias));
            }
        }
        match owners.len() {
            1 => {
                let (_, cfg, alias) = owners.remove(0);
                Ok((cfg, alias))
            }
            0 => Err(anyhow!(
                "no enabled opnsense instance has a port alias named `{name}`"
            )),
            _ => {
                let names: Vec<String> = owners.into_iter().map(|(i, _, _)| i).collect();
                bail!("port alias `{name}` exists on several instances: {names:?}")
            }
        }
    }

    async fn set_port_alias(&self, set: PortAliasSet) -> Result<PortAliasOutcome> {
        let (cfg, alias) = self.owning_alias(&set.alias).await?;
        let client = cfg.build_client()?;
        let ports = set.ports.iter().map(u16::to_string).collect();
        Ok(PortAliasOutcome {
            changed: set_port_alias_content(&client, &cfg, &alias, ports).await?,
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
            for instance in enabled_names()? {
                tunnels.extend(self.instance_tunnels(&instance).await?);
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
    instance: &str,
    peers: Vec<WireguardPeerHandshake>,
) -> Vec<TunnelState> {
    let mut by_device: BTreeMap<String, Vec<PeerState>> = BTreeMap::new();
    for peer in peers {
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
            id: format!("{instance}/{device}"),
            device,
            enabled: true,
            local_address: String::new(),
            peers,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(interface: &str, name: &str) -> WireguardPeerHandshake {
        WireguardPeerHandshake {
            interface: interface.into(),
            peer: name.into(),
            public_key: format!("{name}-key"),
            endpoint: Some("vpn.example:51820".into()),
            latest_handshake: Some(100),
        }
    }

    #[test]
    fn peers_group_into_one_tunnel_per_device() {
        let peers = vec![peer("wg1", "a"), peer("wg0", "b"), peer("wg1", "c")];
        let tunnels = tunnel_states("opnsense", "fw", peers);
        let ids: Vec<&str> = tunnels.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["fw/wg0", "fw/wg1"]);
        assert_eq!(tunnels[1].peers.len(), 2);
        assert_eq!(tunnels[1].peers[0].pubkey, "a-key");
        assert_eq!(tunnels[0].peers[0].latest_handshake, Some(100));
    }
}
