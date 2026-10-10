//! Host filesystem checks from `GET /api/diagnostics/system/systemDisk` (`df` as JSON).

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::Value;
use serde::{Deserialize, Serialize};

use crate::pia::field_str;
use crate::{Config, OpnsenseError, get_json};

/// Usage at or above this is a warning.
pub const DEFAULT_WARN_PCT: u8 = 80;
/// Usage at or above this is critical: logging starts failing with ENOSPC.
pub const DEFAULT_CRIT_PCT: u8 = 95;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Mount {
    pub device: String,
    /// Filesystem type (`tmpfs` = RAM disk).
    pub kind: String,
    pub mountpoint: String,
    pub used_pct: u8,
    /// Absent on releases that only report human-readable sizes.
    pub available_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Ok,
    Warn,
    Critical,
}

pub fn level(used_pct: u8, warn: u8, crit: u8) -> Level {
    if used_pct >= crit {
        Level::Critical
    } else if used_pct >= warn {
        Level::Warn
    } else {
        Level::Ok
    }
}

fn pct(v: Option<&Value>) -> Option<u8> {
    match v? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().trim_end_matches('%').trim().parse().ok(),
        _ => None,
    }
    .map(|p| p.min(100) as u8)
}

/// Every mounted filesystem the firewall reports.
pub async fn mounts(client: &reqwest::Client, cfg: &Config) -> Result<Vec<Mount>, OpnsenseError> {
    let v: Value = get_json(client, &cfg.api_url("diagnostics/system/systemDisk")).await?;
    let devices = v
        .get("devices")
        .and_then(Value::as_array)
        .ok_or_else(|| OpnsenseError::Malformed("systemDisk: no devices".to_string()))?;
    Ok(devices
        .iter()
        .filter_map(|d| {
            Some(Mount {
                device: field_str(d, "device"),
                kind: field_str(d, "type"),
                mountpoint: field_str(d, "mountpoint"),
                used_pct: pct(d.get("used_pct"))?,
                available_bytes: d.get("available_bytes").and_then(Value::as_u64),
            })
        })
        .collect())
}

/// The mount holding `path`: the longest mountpoint that is a path prefix.
pub fn mount_for<'a>(mounts: &'a [Mount], path: &str) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|m| {
            let mp = m.mountpoint.trim_end_matches('/');
            path == mp || path.starts_with(&format!("{mp}/")) || m.mountpoint == "/"
        })
        .max_by_key(|m| m.mountpoint.len())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct VarLogCheck {
    /// The filesystem holding `/var/log`.
    pub mount: Option<Mount>,
    /// `/var/log` is its own tmpfs ("Use RAM disks").
    pub ram_disk: bool,
    pub level: Level,
    pub remedy: Option<String>,
}

/// `host.varlog_ramdisk`: a full `/var/log` breaks logging system-wide.
pub fn varlog_check(mounts: &[Mount], warn: u8, crit: u8) -> VarLogCheck {
    let mount = mount_for(mounts, "/var/log").cloned();
    let ram_disk = mount
        .as_ref()
        .is_some_and(|m| m.kind == "tmpfs" && m.mountpoint == "/var/log");
    let lvl = mount
        .as_ref()
        .map(|m| level(m.used_pct, warn, crit))
        .unwrap_or(Level::Ok);
    let remedy = (lvl != Level::Ok).then(|| {
        if ram_disk {
            "truncate volatile logs (filter, flowd); reduce filter/flow log retention or enlarge the RAM disk".to_string()
        } else {
            "reduce log retention or free space on the /var/log filesystem".to_string()
        }
    });
    VarLogCheck {
        mount,
        ram_disk,
        level: lvl,
        remedy,
    }
}

/// Read-only `/var/log` headroom check.
pub async fn varlog(
    client: &reqwest::Client,
    cfg: &Config,
    warn: u8,
    crit: u8,
) -> Result<VarLogCheck, OpnsenseError> {
    Ok(varlog_check(&mounts(client, cfg).await?, warn, crit))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testkit::{Route, run};

    pub(crate) const DISK: &str = r#"{"devices":[
        {"device":"/dev/gpt/rootfs","type":"ufs","mountpoint":"/","used_pct":41,"available_bytes":9000000000},
        {"device":"tmpfs","type":"tmpfs","mountpoint":"/var/log","used_pct":"97%","used":"2.4G"},
        {"device":"tmpfs","type":"tmpfs","mountpoint":"/tmp","used_pct":3}
    ]}"#;

    fn check(disk: &str) -> Result<VarLogCheck, OpnsenseError> {
        let routes: [Route; 1] = [("GET", "/api/diagnostics/system/systemDisk", 200, disk)];
        run(&routes, |c, cfg| async move {
            varlog(&c, &cfg, DEFAULT_WARN_PCT, DEFAULT_CRIT_PCT).await
        })
        .0
    }

    #[test]
    fn full_ram_disk_is_critical() {
        let c = check(DISK).unwrap();
        assert!(c.ram_disk);
        assert_eq!(c.level, Level::Critical);
        assert_eq!(c.mount.unwrap().used_pct, 97, "parses \"97%\"");
        assert!(c.remedy.unwrap().contains("RAM disk"));
    }

    #[test]
    fn without_a_separate_mount_the_parent_filesystem_is_checked() {
        let disk = r#"{"devices":[
            {"device":"zroot","type":"zfs","mountpoint":"/","used_pct":85},
            {"device":"zroot/var","type":"zfs","mountpoint":"/var","used_pct":12},
            {"device":"zroot/variety","type":"zfs","mountpoint":"/variety","used_pct":99}]}"#;
        let c = check(disk).unwrap();
        assert!(!c.ram_disk);
        assert_eq!(
            c.mount.unwrap().mountpoint,
            "/var",
            "prefix match is per path segment"
        );
        assert_eq!(c.level, Level::Ok);
    }

    #[test]
    fn thresholds() {
        assert_eq!(level(79, 80, 95), Level::Ok);
        assert_eq!(level(80, 80, 95), Level::Warn);
        assert_eq!(level(95, 80, 95), Level::Critical);
    }

    #[test]
    fn malformed_payload_errors() {
        assert!(matches!(check("{}"), Err(OpnsenseError::Malformed(_))));
    }
}
