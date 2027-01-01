plugin_toolkit::instrument::bootstrap!();

use opnsense::OpnsenseBackend;
use opnsense::instance::OpnsenseInstance;
use opnsense::tunnel::OpnsenseTunnels;
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    PluginServer::named("opnsense", plugin_toolkit::plugin_version!())
        .service(OpnsenseBackend::new("opnsense"))
        .tunnel(OpnsenseTunnels::new("opnsense"))
        .instance_config::<OpnsenseInstance>()
        .serve()
}
