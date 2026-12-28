use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};
use serde::{Deserialize, Serialize};

use crate::plan::WritePlan;
use crate::{Config, OpnsenseError, alias_content_entries, get_json, post_json, post_write};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ApplyResult {
    pub rollback_protected: bool,
    pub status: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct StagedWritePlan<T> {
    #[serde(flatten)]
    pub plan: WritePlan<T>,
    pub apply: Option<ApplyResult>,
}

pub fn usable_uuid<'a>(
    uuid: Option<&'a str>,
    kind: &str,
    label: &str,
) -> Result<&'a str, OpnsenseError> {
    uuid.filter(|u| !u.is_empty() && u.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
        .ok_or_else(|| OpnsenseError::Malformed(format!("{kind} {label:?} has no usable uuid")))
}

pub struct Staged {
    pub key: &'static str,
    pub add: &'static str,
    pub set: &'static str,
    pub del: &'static str,
    pub get: &'static str,
    pub apply: &'static str,
    pub applied: &'static str,
    pub health: &'static str,
    pub newline_lists: &'static [&'static str],
}

pub enum Undo {
    Delete(String),
    Restore(String, Value),
    Readd(Value),
}

pub fn status_is(v: &Value, expected: &str) -> bool {
    v.get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim() == expected)
}

pub async fn post_ok(
    client: &reqwest::Client,
    cfg: &Config,
    path: &str,
    expected: &str,
) -> Result<Value, OpnsenseError> {
    let v = post_json(client, &cfg.api_url(path), &json!({})).await?;
    if status_is(&v, expected) {
        Ok(v)
    } else {
        Err(OpnsenseError::Rejected {
            result: v.get("status").map(Value::to_string).unwrap_or_default(),
            body: v.to_string(),
        })
    }
}

const SNAPSHOT_SKIP: [&str; 5] = ["created", "updated", "audit", "categories", "address"];

pub fn flatten_rule(v: &Value) -> Value {
    if let Some(items) = v.as_array() {
        let parts: Vec<String> = items
            .iter()
            .map(|i| match flatten_rule(i) {
                Value::String(s) => s,
                other => other.to_string(),
            })
            .filter(|s| !s.is_empty())
            .collect();
        return Value::String(parts.join(","));
    }
    let Some(obj) = v.as_object() else {
        return v.clone();
    };
    if obj.is_empty() {
        return Value::String(String::new());
    }
    let is_options = obj
        .values()
        .all(|o| o.as_object().is_some_and(|o| o.contains_key("selected")));
    if is_options {
        let selected: Vec<&str> = obj
            .iter()
            .filter(|(_, o)| crate::truthy(&o["selected"]))
            .map(|(k, _)| k.as_str())
            .collect();
        return Value::String(selected.join(","));
    }
    Value::Object(
        obj.iter()
            .filter(|(k, _)| !SNAPSHOT_SKIP.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), flatten_rule(v)))
            .collect(),
    )
}

impl Staged {
    pub fn at(&self, op: &str, uuid: &str) -> String {
        format!("{op}/{uuid}")
    }

    pub async fn snapshot(
        &self,
        client: &reqwest::Client,
        cfg: &Config,
        uuid: &str,
    ) -> Result<Value, OpnsenseError> {
        let raw: Value = get_json(client, &cfg.api_url(&self.at(self.get, uuid))).await?;
        let item = raw.get(self.key).ok_or_else(|| {
            OpnsenseError::Malformed(format!(
                "{}/{uuid} returned no {}: {raw}",
                self.get, self.key
            ))
        })?;
        let mut flat = flatten_rule(item);
        if let Some(obj) = flat.as_object_mut() {
            for field in self.newline_lists {
                if let Some(list) = item.get(*field) {
                    obj.insert(
                        field.to_string(),
                        Value::String(alias_content_entries(list).join("\n")),
                    );
                }
            }
        }
        Ok(json!({ self.key: flat }))
    }

    pub async fn compensate(
        &self,
        client: &reqwest::Client,
        cfg: &Config,
        undo: Undo,
    ) -> (bool, String) {
        let key = self.key;
        let (what, write) = match &undo {
            Undo::Delete(uuid) => (
                format!("deleted created {key} {uuid}"),
                post_write(client, &cfg.api_url(&self.at(self.del, uuid)), &json!({})).await,
            ),
            Undo::Restore(uuid, body) => (
                format!("restored {key} {uuid} from snapshot"),
                post_write(client, &cfg.api_url(&self.at(self.set, uuid)), body).await,
            ),
            Undo::Readd(body) => {
                let mut body = body.clone();
                if let Some(item) = body.get_mut(key).and_then(Value::as_object_mut) {
                    item.remove("associated-rule-id");
                }
                let added = post_write(client, &cfg.api_url(self.add), &body).await;
                let what = match &added {
                    Ok(Some(uuid)) => {
                        format!("re-added deleted {key} from snapshot as new uuid {uuid}")
                    }
                    _ => format!("re-added deleted {key} from snapshot"),
                };
                (what, added)
            }
        };
        if let Err(e) = write {
            return (false, format!("compensation FAILED ({what}): {e}"));
        }
        match post_ok(client, cfg, self.apply, self.applied).await {
            Ok(_) => (true, format!("compensated: {what} and re-applied")),
            Err(e) => (
                false,
                format!("compensation written but re-apply FAILED ({what}): {e}"),
            ),
        }
    }

    pub async fn apply_and_verify(
        &self,
        client: &reqwest::Client,
        cfg: &Config,
        uuid: &str,
        undo: Undo,
    ) -> Result<ApplyResult, OpnsenseError> {
        let status = match post_ok(client, cfg, self.apply, self.applied).await {
            Ok(s) => s,
            Err(e) => {
                let (compensated, note) = self.compensate(client, cfg, undo).await;
                return Err(OpnsenseError::NotApplied {
                    uuid: uuid.to_string(),
                    compensated,
                    reason: format!("{e}; {note}"),
                });
            }
        };
        if let Err(e) = get_json::<Value>(client, &cfg.api_url(self.health)).await {
            let (compensated, note) = self.compensate(client, cfg, undo).await;
            return Err(OpnsenseError::Unhealthy {
                uuid: uuid.to_string(),
                compensated,
                reason: format!("{e}; {note}"),
            });
        }
        Ok(ApplyResult {
            rollback_protected: false,
            status,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatten_rule_maps_selected_options_arrays_and_empties() {
        let raw = json!({
            "category": {
                "c1": {"value": "web", "selected": 1},
                "c2": {"value": "db", "selected": 0},
                "c3": {"value": "lan", "selected": "1"}
            },
            "empty_list": [],
            "list": ["a", "b"],
            "nothing": {},
            "plain": "x"
        });
        let flat = flatten_rule(&raw);
        assert_eq!(flat["category"], "c1,c3");
        assert_eq!(flat["empty_list"], "");
        assert_eq!(flat["list"], "a,b");
        assert_eq!(flat["nothing"], "");
        assert_eq!(flat["plain"], "x");
    }

    #[test]
    fn status_text_matches_configd_exactly() {
        assert!(status_is(&json!({"status": "OK\n\n"}), "OK"));
        assert!(!status_is(&json!({"status": "ok"}), "OK"));
        assert!(!status_is(&json!({"status": "Error (1)"}), "OK"));
        assert!(!status_is(&json!({}), "OK"));
    }
}
