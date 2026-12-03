//! Caller authorization shared by the mutating tool verbs.

use plugin_toolkit::prelude::*;

/// Admin gate for mutating verbs, applied before any planning so a dry run
/// needs the same role as the execute it previews.
pub fn require_admin(ctx: &ToolCtx) -> Result<()> {
    plugin_toolkit::authz::require_admin("this opnsense verb, dry run included,", ctx).map(|_| ())
}
