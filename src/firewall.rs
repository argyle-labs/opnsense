use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::{Value, json};

use crate::{
    Config, OpnsenseError, SearchResult, alias_content_entries, get_json, post_json, post_write,
    truthy, value_str,
};

const SEARCH: &str = "firewall/alias/searchItem";
const GET: &str = "firewall/alias/getItem";
const SET: &str = "firewall/alias/setItem";
const RECONFIGURE: &str = "firewall/alias/reconfigure";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    pub uuid: Option<String>,
    pub name: String,
    pub is_port: bool,
    pub content: Vec<String>,
}

impl Alias {
    fn from_row(row: &Value) -> Self {
        Alias {
            uuid: value_str(row, "uuid"),
            name: value_str(row, "name").unwrap_or_default(),
            is_port: value_str(row, "type").is_some_and(|t| {
                let t = t.trim().to_ascii_lowercase();
                t == "port" || t == "port(s)"
            }),
            content: alias_content_entries(row.get("content").unwrap_or(&Value::Null)),
        }
    }
}

pub async fn list_aliases(
    client: &reqwest::Client,
    cfg: &Config,
) -> Result<Vec<Alias>, OpnsenseError> {
    let result: SearchResult<Value> = get_json(client, &cfg.api_url(SEARCH)).await?;
    Ok(result.rows.iter().map(Alias::from_row).collect())
}

fn usable_uuid(alias: &Alias) -> Result<&str, OpnsenseError> {
    alias
        .uuid
        .as_deref()
        .filter(|u| !u.is_empty() && u.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-'))
        .ok_or_else(|| {
            OpnsenseError::Malformed(format!("alias {:?} has no usable uuid", alias.name))
        })
}

fn flatten(v: &Value) -> Value {
    let Some(obj) = v.as_object() else {
        return v.clone();
    };
    let is_options = !obj.is_empty()
        && obj
            .values()
            .all(|o| o.as_object().is_some_and(|o| o.contains_key("selected")));
    if is_options {
        let selected: Vec<&str> = obj
            .iter()
            .filter(|(_, o)| truthy(&o["selected"]))
            .map(|(k, _)| k.as_str())
            .collect();
        return Value::String(selected.join(","));
    }
    Value::Object(obj.iter().map(|(k, v)| (k.clone(), flatten(v))).collect())
}

async fn snapshot(
    client: &reqwest::Client,
    cfg: &Config,
    uuid: &str,
) -> Result<Value, OpnsenseError> {
    let raw: Value = get_json(client, &cfg.api_url(&format!("{GET}/{uuid}"))).await?;
    let item = raw.get("alias").ok_or_else(|| {
        OpnsenseError::Malformed(format!("{GET}/{uuid} returned no alias: {raw}"))
    })?;
    let mut flat = flatten(item);
    if let (Some(obj), Some(content)) = (flat.as_object_mut(), item.get("content")) {
        obj.insert(
            "content".to_owned(),
            Value::String(alias_content_entries(content).join("\n")),
        );
    }
    Ok(json!({ "alias": flat }))
}

async fn reconfigure(client: &reqwest::Client, cfg: &Config) -> Result<(), OpnsenseError> {
    let v = post_json(client, &cfg.api_url(RECONFIGURE), &json!({})).await?;
    if v.get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim() == "ok")
    {
        Ok(())
    } else {
        Err(OpnsenseError::Rejected {
            result: v.get("status").map(Value::to_string).unwrap_or_default(),
            body: v.to_string(),
        })
    }
}

async fn apply_or_restore(
    client: &reqwest::Client,
    cfg: &Config,
    uuid: &str,
    before: &Value,
) -> Result<(), OpnsenseError> {
    let failure = match reconfigure(client, cfg).await {
        Ok(()) => match get_json::<Value>(client, &cfg.api_url(SEARCH)).await {
            Ok(_) => return Ok(()),
            Err(e) => e,
        },
        Err(e) => e,
    };
    let restored = post_write(client, &cfg.api_url(&format!("{SET}/{uuid}")), before)
        .await
        .is_ok()
        && reconfigure(client, cfg).await.is_ok();
    Err(OpnsenseError::NotApplied {
        uuid: uuid.to_owned(),
        compensated: restored,
        reason: failure.to_string(),
    })
}

pub async fn set_port_alias_content(
    client: &reqwest::Client,
    cfg: &Config,
    alias: &Alias,
    content: Vec<String>,
) -> Result<bool, OpnsenseError> {
    if alias.content == content {
        return Ok(false);
    }
    let uuid = usable_uuid(alias)?;
    let before = snapshot(client, cfg, uuid).await?;
    let mut after = before.clone();
    after["alias"]["content"] = Value::String(content.join("\n"));
    post_write(client, &cfg.api_url(&format!("{SET}/{uuid}")), &after).await?;
    apply_or_restore(client, cfg, uuid, &before).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{Route, with_mock};

    fn ok(v: Value) -> Vec<(u16, String)> {
        vec![(200, v.to_string())]
    }

    fn port_alias() -> Alias {
        Alias {
            uuid: Some("aaaa-1111".into()),
            name: "pia_port".into(),
            is_port: true,
            content: vec!["51000".into()],
        }
    }

    fn posts(calls: &[(String, String)]) -> Vec<String> {
        calls
            .iter()
            .filter(|(m, _)| m == "POST")
            .map(|(_, u)| u.split("/api/").nth(1).unwrap_or_default().to_owned())
            .collect()
    }

    #[test]
    fn rows_map_to_port_aliases() {
        let rows = json!({"rows": [{"uuid": "aaaa-1111", "name": "pia_port", "type": "Port(s)", "content": "51000"}]});
        let routes: Vec<Route> = vec![("GET", SEARCH, ok(rows))];
        let (got, _) = with_mock(routes, async |c, cfg| list_aliases(c, cfg).await);
        assert_eq!(got.unwrap(), vec![port_alias()]);
    }

    #[test]
    fn unchanged_content_writes_nothing() {
        let (got, calls) = with_mock(vec![], async |c, cfg| {
            set_port_alias_content(c, cfg, &port_alias(), vec!["51000".into()]).await
        });
        assert!(!got.unwrap());
        assert!(calls.is_empty());
    }

    #[test]
    fn changed_content_writes_and_reconfigures() {
        let routes: Vec<Route> = vec![
            (
                "GET",
                "/firewall/alias/getItem/aaaa-1111",
                ok(
                    json!({"alias": {"name": "pia_port", "content": {"51000": {"value": "51000", "selected": 1}}}}),
                ),
            ),
            (
                "POST",
                "/firewall/alias/setItem/aaaa-1111",
                ok(json!({"result": "saved"})),
            ),
            ("POST", RECONFIGURE, ok(json!({"status": "ok"}))),
            ("GET", SEARCH, ok(json!({"rows": []}))),
        ];
        let (got, calls) = with_mock(routes, async |c, cfg| {
            set_port_alias_content(c, cfg, &port_alias(), vec!["52000".into()]).await
        });
        assert!(got.unwrap());
        assert_eq!(
            posts(&calls),
            vec![format!("{SET}/aaaa-1111"), RECONFIGURE.to_owned()]
        );
    }

    #[test]
    fn failed_reconfigure_restores_the_snapshot() {
        let routes: Vec<Route> = vec![
            (
                "GET",
                "/firewall/alias/getItem/aaaa-1111",
                ok(json!({"alias": {"content": "51000"}})),
            ),
            (
                "POST",
                "/firewall/alias/setItem/aaaa-1111",
                ok(json!({"result": "saved"})),
            ),
            (
                "POST",
                RECONFIGURE,
                vec![
                    (500, "boom".into()),
                    (200, json!({"status": "ok"}).to_string()),
                ],
            ),
        ];
        let (got, calls) = with_mock(routes, async |c, cfg| {
            set_port_alias_content(c, cfg, &port_alias(), vec!["52000".into()]).await
        });
        assert!(matches!(
            got,
            Err(OpnsenseError::NotApplied {
                compensated: true,
                ..
            })
        ));
        assert_eq!(posts(&calls).len(), 4);
    }
}
