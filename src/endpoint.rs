use plugin_toolkit::prelude::*;

use crate::Config;

#[endpoint_resource(plugin = "opnsense")]
pub struct OpnsenseEndpoint {
    pub name: String,
    #[secret]
    pub api_key: String,
    #[secret]
    pub api_secret: String,
    pub insecure: bool,
    pub enabled: bool,
    pub management_ports: Option<String>,
}

pub async fn resolve_config(name: &str) -> Result<Config> {
    let row = endpoint_db::require(name)?;
    let api_key = plugin_toolkit::secrets::resolve_scoped("opnsense", name, "api_key")?;
    let api_secret = plugin_toolkit::secrets::resolve_scoped("opnsense", name, "api_secret")?;
    let base_url = route::resolve_reachable(name, &row.routes, row.insecure).await?;
    Ok(Config {
        base_url,
        api_key,
        api_secret,
        insecure: row.insecure,
    })
}

pub fn enabled_endpoints() -> Result<Vec<String>> {
    Ok(endpoint_db::list()?
        .into_iter()
        .filter(|row| row.enabled)
        .map(|row| row.name)
        .collect())
}
