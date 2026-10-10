//! Last-switch record for pia.optimize's minimum dwell time.
//!
//! The firewall does not record when a peer was switched, so the time of
//! each executed switch is kept in a small JSON file on the orca host:
//! `$ORCA_HOME/plugins/opnsense/dwell.json` (`~/.orca` when unset), keyed by
//! `<endpoint>/<instance>`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn state_path() -> Option<PathBuf> {
    let home = match std::env::var_os("ORCA_HOME") {
        Some(h) => PathBuf::from(h),
        None => PathBuf::from(std::env::var_os("HOME")?).join(".orca"),
    };
    Some(home.join("plugins/opnsense/dwell.json"))
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn key(endpoint: &str, instance: &str) -> String {
    format!("{endpoint}/{instance}")
}

fn load(path: &Path) -> BTreeMap<String, u64> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| plugin_toolkit::serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Seconds since the last recorded switch; `None` when there is none. A
/// timestamp in the future (clock moved back) reads as age 0.
pub fn age_secs(path: &Path, endpoint: &str, instance: &str, now: u64) -> Option<u64> {
    load(path)
        .get(&key(endpoint, instance))
        .map(|t| now.saturating_sub(*t))
}

/// Record a switch at `now`. Written to a temp file then renamed, so a
/// crash never leaves a half-written record.
pub fn record(path: &Path, endpoint: &str, instance: &str, now: u64) -> std::io::Result<()> {
    let mut m = load(path);
    m.insert(key(endpoint, instance), now);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = plugin_toolkit::serde_json::to_string_pretty(&m).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_and_ages_per_endpoint_and_instance() {
        let dir = std::env::temp_dir().join(format!("opnsense-dwell-{}", std::process::id()));
        let p = dir.join("dwell.json");
        assert_eq!(age_secs(&p, "fw", "PIA", 1000), None);
        record(&p, "fw", "PIA", 1000).unwrap();
        record(&p, "fw", "PIA2", 1500).unwrap();
        assert_eq!(age_secs(&p, "fw", "PIA", 1600), Some(600));
        assert_eq!(age_secs(&p, "fw", "PIA2", 1600), Some(100));
        assert_eq!(age_secs(&p, "fw", "PIA", 900), Some(0), "clock moved back");
        std::fs::write(&p, "not json").unwrap();
        assert_eq!(
            age_secs(&p, "fw", "PIA", 1600),
            None,
            "corrupt file reads as none"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
