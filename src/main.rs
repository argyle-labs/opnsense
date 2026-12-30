plugin_toolkit::instrument::bootstrap!();

use opnsense::OpnsenseBackend;
use opnsense::tunnel::OpnsenseTunnels;
use plugin_toolkit::plugin::Plugin;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    Plugin::named("opnsense")
        .service(OpnsenseBackend::new("opnsense"))
        .tunnel(OpnsenseTunnels::new("opnsense"))
        .tools(["opnsense."])
        .serve()
}
