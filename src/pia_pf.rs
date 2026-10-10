//! PIA port forwarding: token, `getSignature`, `bindPort`.
//!
//! The port-forward API listens on the connected server's tunnel gateway
//! (`<server_vip>:19999`), so it is only reachable through the tunnel: the
//! orca host issuing these calls must itself be routed out PIA. PIA serves it
//! with a certificate from PIA's private CA for the server's hostname, which
//! the http capability cannot pin, so those calls run with TLS verification
//! off and require an explicit opt-in.

use plugin_toolkit::reqwest;
use plugin_toolkit::serde_json::Value;
use serde::{Deserialize, Serialize};

use crate::pia::{PiaSelectors, PortSync, choose_gateway, field_str, pia_gateways, sync_port};
use crate::{Config, OpnsenseError, query_escape};

pub const TOKEN_URL: &str = "https://www.privateinternetaccess.com/api/client/v2/token";
pub const PF_PORT: u16 = 19999;

/// PIA account credentials, resolved from orca secrets.
#[derive(Clone)]
pub struct PiaCreds {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for PiaCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PiaCreds")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A port PIA reserved for this session; `payload` + `signature` bind it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PfSignature {
    pub port: u16,
    pub expires_at: String,
    #[serde(skip)]
    pub payload: String,
    #[serde(skip)]
    pub signature: String,
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

async fn get_text(client: &reqwest::Client, url: &str) -> Result<Value, OpnsenseError> {
    let resp = client.get(url).send().await.map_err(crate::transport)?;
    let status = resp.status();
    let body = resp.text().await.map_err(crate::transport)?;
    if !status.is_success() {
        return Err(OpnsenseError::Api {
            status: status.as_u16(),
            body,
        });
    }
    plugin_toolkit::serde_json::from_str(&body).map_err(|e| OpnsenseError::Malformed(e.to_string()))
}

fn require_ok(v: &Value, what: &str) -> Result<(), OpnsenseError> {
    if field_str(v, "status") != "OK" {
        return Err(OpnsenseError::Rejected {
            result: format!("{what}: {}", field_str(v, "status")),
            body: v.to_string(),
        });
    }
    Ok(())
}

/// `POST /api/client/v2/token` with the account credentials.
pub async fn token(client: &reqwest::Client, creds: &PiaCreds) -> Result<String, OpnsenseError> {
    let form = format!(
        "username={}&password={}",
        query_escape(&creds.username),
        query_escape(&creds.password)
    );
    let resp = client
        .post(TOKEN_URL)
        .header(
            "content-type",
            reqwest::header::HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .body(form)
        .send()
        .await
        .map_err(crate::transport)?;
    let status = resp.status();
    let body = resp.text().await.map_err(crate::transport)?;
    if !status.is_success() {
        // The body can echo the submitted form; keep only the status.
        return Err(OpnsenseError::Api {
            status: status.as_u16(),
            body: "PIA token request refused".to_string(),
        });
    }
    let v: Value = plugin_toolkit::serde_json::from_str(&body)
        .map_err(|e| OpnsenseError::Malformed(format!("PIA token: {e}")))?;
    Some(field_str(&v, "token"))
        .filter(|t| !t.is_empty())
        .ok_or_else(|| OpnsenseError::Malformed("PIA token: no token in response".to_string()))
}

/// `GET https://<gateway>:19999/getSignature?token=`. Reserves (or returns the
/// already reserved) port for this token; nothing is bound yet.
pub async fn get_signature(
    pf: &reqwest::Client,
    gateway: &str,
    token: &str,
) -> Result<PfSignature, OpnsenseError> {
    let v = get_text(
        pf,
        &format!(
            "https://{gateway}:{PF_PORT}/getSignature?token={}",
            query_escape(token)
        ),
    )
    .await?;
    require_ok(&v, "getSignature")?;
    let payload = field_str(&v, "payload");
    let signature = field_str(&v, "signature");
    let decoded: Value = base64_decode(&payload)
        .and_then(|b| plugin_toolkit::serde_json::from_slice(&b).ok())
        .ok_or_else(|| OpnsenseError::Malformed("getSignature: undecodable payload".to_string()))?;
    let port = decoded
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| OpnsenseError::Malformed("getSignature: no port in payload".to_string()))?;
    Ok(PfSignature {
        port,
        expires_at: field_str(&decoded, "expires_at"),
        payload,
        signature,
    })
}

/// `GET https://<gateway>:19999/bindPort?payload=&signature=`. PIA drops the
/// binding unless this is repeated every 15 minutes.
pub async fn bind_port(
    pf: &reqwest::Client,
    gateway: &str,
    sig: &PfSignature,
) -> Result<(), OpnsenseError> {
    let v = get_text(
        pf,
        &format!(
            "https://{gateway}:{PF_PORT}/bindPort?payload={}&signature={}",
            query_escape(&sig.payload),
            query_escape(&sig.signature)
        ),
    )
    .await?;
    require_ok(&v, "bindPort")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct PfAcquire {
    /// The PIA gateway whose far address hosts the port-forward API.
    pub gateway: String,
    pub api_host: String,
    pub signature: PfSignature,
    pub dry_run: bool,
    pub executed: bool,
    /// The alias plan (and result, when executed).
    pub alias: PortSync,
    pub steps: Vec<String>,
    pub notes: Vec<String>,
}

/// Acquire the forwarded port and publish it. Dry run: token + `getSignature`
/// (which only reserves a port at PIA) and the alias plan. Execute: also
/// `bindPort`, then write the alias. `pf` must be a client that skips TLS
/// verification (see the module docs).
pub async fn acquire(
    fw: &reqwest::Client,
    cfg: &Config,
    public: &reqwest::Client,
    pf: &reqwest::Client,
    creds: &PiaCreds,
    sel: &PiaSelectors,
    execute: bool,
) -> Result<PfAcquire, OpnsenseError> {
    let gw = choose_gateway(&pia_gateways(fw, cfg).await?, sel.gateway.as_deref())?;
    let api_host: std::net::IpAddr = gw.address.parse().map_err(|_| {
        OpnsenseError::InvalidArgument(format!(
            "gateway {} has no far-gateway IP ({:?}) to reach the port-forward API",
            gw.name, gw.address
        ))
    })?;
    let api_host = api_host.to_string();
    let tok = token(public, creds).await?;
    let signature = get_signature(pf, &api_host, &tok).await?;
    let mut alias = sync_port(fw, cfg, sel.alias.as_deref(), signature.port, false).await?;
    let mut out = PfAcquire {
        gateway: gw.name.clone(),
        api_host: api_host.clone(),
        signature: signature.clone(),
        dry_run: !execute,
        executed: false,
        steps: {
            let mut s = vec![format!("GET https://{api_host}:{PF_PORT}/bindPort")];
            s.extend(alias.steps.iter().cloned());
            s
        },
        alias: alias.clone(),
        notes: vec![
            "bindPort must be repeated within 15 minutes or PIA releases the port; \
             re-run this verb on that cadence"
                .to_string(),
            "the port-forward API was called with TLS verification off (PIA private CA)"
                .to_string(),
        ],
    };
    if !execute {
        return Ok(out);
    }
    bind_port(pf, &api_host, &signature).await?;
    out.executed = true;
    alias = sync_port(fw, cfg, sel.alias.as_deref(), signature.port, true).await?;
    out.alias = alias;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Route, Seen, run};

    fn b64(s: &str) -> String {
        crate::base64_encode(s.as_bytes())
    }

    const GATEWAYS: &str = r#"{"rows":[{"uuid":"g1","name":"GW_PIA_VANCOUVER","gateway":"10.20.128.1","disabled":false,"status":"Online"}]}"#;
    const UUID: &str = r#"{"uuid":"1111-2222"}"#;
    const ITEM: &str =
        r#"{"alias":{"name":"pia_vancouver_port","enabled":"1","type":"port","content":"51234"}}"#;

    fn sig_body(port: u16) -> String {
        let payload = b64(&format!(
            r#"{{"token":"t","port":{port},"expires_at":"2026-12-01T00:00:00Z"}}"#
        ));
        format!(r#"{{"status":"OK","payload":"{payload}","signature":"sig/+="}}"#)
    }

    fn go(sig: &str, bind: &str, execute: bool) -> (Result<PfAcquire, OpnsenseError>, Vec<Seen>) {
        let routes: Vec<Route> = vec![
            ("GET", "/api/routing/settings/searchGateway", 200, GATEWAYS),
            ("POST", "/api/client/v2/token", 200, r#"{"token":"tok&en"}"#),
            ("GET", "/getSignature", 200, sig),
            ("GET", "/bindPort", 200, bind),
            ("GET", "/getAliasUUID/pia_vancouver_port", 200, UUID),
            ("GET", "/api/firewall/alias/getItem/1111-2222", 200, ITEM),
            (
                "POST",
                "/api/firewall/alias/setItem/1111-2222",
                200,
                r#"{"result":"saved"}"#,
            ),
            (
                "POST",
                "/api/firewall/alias/reconfigure",
                200,
                r#"{"status":"ok"}"#,
            ),
        ];
        let sel = PiaSelectors {
            alias: Some("pia_vancouver_port".into()),
            ..Default::default()
        };
        let creds = PiaCreds {
            username: "p1234567".into(),
            password: "pa ss&word".into(),
        };
        run(&routes, |c, cfg| async move {
            acquire(&c, &cfg, &c, &c, &creds, &sel, execute).await
        })
    }

    #[test]
    fn dry_run_reserves_and_plans_without_binding_or_writing() {
        let (out, seen) = go(&sig_body(40000), r#"{"status":"OK"}"#, false);
        let a = out.unwrap();
        assert_eq!(a.signature.port, 40000);
        assert_eq!(a.api_host, "10.20.128.1");
        assert!(a.dry_run && !a.executed && !a.alias.in_sync);
        assert!(
            !seen
                .iter()
                .any(|s| s.path().ends_with("/bindPort") || s.path().contains("setItem"))
        );
        let tok = seen
            .iter()
            .find(|s| s.path().ends_with("/v2/token"))
            .unwrap();
        assert_eq!(tok.body, "username=p1234567&password=pa%20ss%26word");
        let sig = seen
            .iter()
            .find(|s| s.path().ends_with("/getSignature"))
            .unwrap();
        assert_eq!(
            sig.url,
            "https://10.20.128.1:19999/getSignature?token=tok%26en"
        );
    }

    #[test]
    fn execute_binds_then_writes_the_alias() {
        let (out, seen) = go(
            &sig_body(40000),
            r#"{"status":"OK","message":"port scheduled for add"}"#,
            true,
        );
        let a = out.unwrap();
        assert!(a.executed && a.alias.executed);
        let paths: Vec<&str> = seen.iter().map(|s| s.path()).collect();
        let bind = paths.iter().position(|p| p.ends_with("/bindPort")).unwrap();
        let set = paths.iter().position(|p| p.contains("setItem")).unwrap();
        assert!(bind < set, "bind before publishing");
        assert!(
            seen[bind].url.contains("signature=sig%2F%2B%3D"),
            "{}",
            seen[bind].url
        );
    }

    #[test]
    fn pia_refusals_surface_and_stop_before_the_alias() {
        let (out, seen) = go(
            &sig_body(40000),
            r#"{"status":"ERROR","message":"expired"}"#,
            true,
        );
        assert!(
            matches!(out, Err(OpnsenseError::Rejected { .. })),
            "{out:?}"
        );
        assert!(!seen.iter().any(|s| s.path().contains("setItem")));
        let (out, _) = go(r#"{"status":"ERROR"}"#, "{}", false);
        assert!(matches!(out, Err(OpnsenseError::Rejected { .. })));
        let (out, _) = go(
            r#"{"status":"OK","payload":"!!","signature":"s"}"#,
            "{}",
            false,
        );
        assert!(matches!(out, Err(OpnsenseError::Malformed(_))));
    }

    #[test]
    fn base64_decode_round_trips_and_accepts_urlsafe() {
        for s in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
            assert_eq!(base64_decode(&b64(s)).unwrap(), s.as_bytes());
        }
        assert_eq!(base64_decode("_-8").unwrap(), vec![0xff, 0xef]);
    }

    #[test]
    fn creds_debug_redacts_the_password() {
        let c = PiaCreds {
            username: "u".into(),
            password: "secret".into(),
        };
        assert!(!format!("{c:?}").contains("secret"));
    }
}
