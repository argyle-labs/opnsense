use plugin_toolkit::anyhow::{Result, anyhow};
use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{InstanceConfig, PluginInstance, instances};
use plugin_toolkit::secrets::{Secret, get_required};
use plugin_toolkit::tool_manifest::minimal_ctx;
use serde::Deserialize;

use crate::Config;

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
pub struct OpnsenseInstance {
    pub base_url: String,
    #[serde(default)]
    pub insecure: bool,
}

impl InstanceConfig for OpnsenseInstance {
    const PLUGIN: &'static str = "opnsense";
}

fn enabled() -> Result<Vec<PluginInstance<OpnsenseInstance>>> {
    let mut ctx = minimal_ctx(OrcaEnv::default());
    ctx.set_plugin_principal(OpnsenseInstance::PLUGIN);
    Ok(instances::<OpnsenseInstance>(&ctx)?
        .into_iter()
        .filter(|i| i.enabled)
        .collect())
}

fn secret(instance: &PluginInstance<OpnsenseInstance>, field: &str) -> Result<Secret<String>> {
    let decl = instance
        .secrets
        .get(field)
        .ok_or_else(|| anyhow!("instance `{}` has no `{field}` secret", instance.name))?;
    get_required(&decl.path.to_string())
}

fn config(instance: &PluginInstance<OpnsenseInstance>) -> Result<Config> {
    Ok(Config {
        base_url: instance.config.base_url.clone(),
        api_key: secret(instance, "api_key")?,
        api_secret: secret(instance, "api_secret")?,
        insecure: instance.config.insecure,
    })
}

pub fn enabled_names() -> Result<Vec<String>> {
    Ok(enabled()?.into_iter().map(|i| i.name).collect())
}

pub fn resolve_config(name: &str) -> Result<Config> {
    let instance = enabled()?
        .into_iter()
        .find(|i| i.name == name)
        .ok_or_else(|| anyhow!("no enabled opnsense instance named `{name}`"))?;
    config(&instance)
}
