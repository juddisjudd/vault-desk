use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use crate::error::{Error, Result};
use crate::json::str_field;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVerification {
    Required,
    Preferred,
    Discouraged,
}

#[derive(Clone, Debug)]
pub struct SecurityKeyRequest {
    pub rp_id: String,
    pub client_data_json: Vec<u8>,
    pub allow_credentials: Vec<Vec<u8>>,
    pub timeout_ms: u32,
    pub user_verification: UserVerification,
    pub app_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SecurityKeyAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub app_id_used: bool,
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(s).or_else(|_| STANDARD_NO_PAD.decode(s)).ok()
}

fn web_origin(server_url: &str) -> Result<(String, String)> {
    let bad = || Error::Protocol(format!("{server_url} is not a web address"));
    let (scheme, rest) = server_url.split_once("://").ok_or_else(bad)?;
    let authority = rest.split(['/', '?', '#']).next().filter(|a| !a.is_empty()).ok_or_else(bad)?.to_lowercase();
    let scheme = scheme.to_lowercase();
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let authority = authority.strip_suffix(default_port).unwrap_or(&authority).to_string();
    let host = authority.rsplit_once(':').map_or(authority.as_str(), |(h, _)| h).to_string();
    Ok((format!("{scheme}://{authority}"), host))
}

fn valid_rp_id(rp_id: &str, host: &str) -> bool {
    let (rp_id, host) = (rp_id.to_ascii_lowercase(), host.to_ascii_lowercase());
    if rp_id.is_empty() || host.is_empty() {
        return false;
    }
    if rp_id == host {
        return true;
    }
    rp_id.contains('.') && host.strip_suffix(&rp_id).is_some_and(|prefix| prefix.ends_with('.'))
}

impl SecurityKeyRequest {
    pub fn from_options(options: &Value, server_url: &str) -> Result<Self> {
        let challenge = options
            .get("challenge")
            .and_then(Value::as_str)
            .and_then(decode_b64)
            .ok_or_else(|| Error::Protocol("the security key challenge is missing".into()))?;
        let (origin, host) = web_origin(server_url)?;
        let rp_id = match str_field(options, "rpId") {
            Some(rp_id) if valid_rp_id(&rp_id, &host) => rp_id.to_ascii_lowercase(),
            Some(_) => return Err(Error::Protocol("the security key domain does not match this server".into())),
            None => host,
        };
        let allow_credentials = options
            .get("allowCredentials")
            .and_then(Value::as_array)
            .map(|list| list.iter().filter_map(|c| c.get("id").and_then(Value::as_str).and_then(decode_b64)).collect())
            .unwrap_or_default();
        let user_verification = match options.get("userVerification").and_then(Value::as_str) {
            Some("required") => UserVerification::Required,
            Some("discouraged") => UserVerification::Discouraged,
            _ => UserVerification::Preferred,
        };
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": URL_SAFE_NO_PAD.encode(&challenge),
            "origin": origin,
            "crossOrigin": false,
        });
        Ok(Self {
            rp_id,
            client_data_json: serde_json::to_vec(&client_data)?,
            allow_credentials,
            timeout_ms: options.get("timeout").and_then(Value::as_u64).map_or(60_000, |t| t.clamp(15_000, 300_000))
                as u32,
            user_verification,
            app_id: options.pointer("/extensions/appid").and_then(Value::as_str).map(String::from),
        })
    }
}

impl SecurityKeyAssertion {
    pub fn token(&self, client_data_json: &[u8]) -> String {
        let b64 = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        json!({
            "id": b64(&self.credential_id),
            "rawId": b64(&self.credential_id),
            "type": "public-key",
            "extensions": { "appid": self.app_id_used },
            "response": {
                "authenticatorData": b64(&self.authenticator_data),
                "clientDataJSON": b64(client_data_json),
                "signature": b64(&self.signature),
                "userHandle": self.user_handle.as_deref().map(b64),
            },
        })
        .to_string()
    }
}

pub fn duo_auth_url(data: &Value) -> Option<String> {
    str_field(data, "authUrl").filter(|url| url.starts_with("https://"))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match (bytes[i], bytes.get(i + 1).copied().and_then(hex), bytes.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            (b, _, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn query_param(url: &str, name: &str) -> Option<String> {
    let query = url.split_once('?')?.1.split('#').next()?;
    query.split('&').filter_map(|pair| pair.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| percent_decode(v))
}

// Duo hands its result to the desktop app as bitwarden://duo-callback; the same query also stays in the browser's address bar.
pub fn duo_token(link: &str) -> Option<String> {
    let code = query_param(link, "code").filter(|c| !c.is_empty())?;
    let state = query_param(link, "state").filter(|s| !s.is_empty() && !s.contains('|'))?;
    Some(format!("{code}|{state}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_key_request_from_vaultwarden_options() {
        let options = json!({
            "challenge": "q83vEjRWeJA",
            "timeout": 60000,
            "rpId": "vault.example.com",
            "allowCredentials": [{ "type": "public-key", "id": "AQID" }, { "type": "public-key", "id": "BAUG" }],
            "userVerification": "discouraged",
            "extensions": { "appid": "https://vault.example.com/app-id.json" },
        });
        let req = SecurityKeyRequest::from_options(&options, "https://Vault.Example.com:443/").unwrap();
        assert_eq!(req.rp_id, "vault.example.com");
        assert_eq!(req.allow_credentials, vec![vec![1, 2, 3], vec![4, 5, 6]]);
        assert_eq!(req.user_verification, UserVerification::Discouraged);
        assert_eq!(req.timeout_ms, 60_000);
        assert_eq!(req.app_id.as_deref(), Some("https://vault.example.com/app-id.json"));
        let client: Value = serde_json::from_slice(&req.client_data_json).unwrap();
        assert_eq!(client["type"], "webauthn.get");
        assert_eq!(client["challenge"], "q83vEjRWeJA");
        assert_eq!(client["origin"], "https://vault.example.com");
    }

    #[test]
    fn security_key_origin_keeps_custom_ports_and_drops_paths() {
        let options = json!({ "challenge": "AAEC" });
        let req = SecurityKeyRequest::from_options(&options, "http://localhost:8000/vault").unwrap();
        let client: Value = serde_json::from_slice(&req.client_data_json).unwrap();
        assert_eq!(client["origin"], "http://localhost:8000");
        assert_eq!(req.rp_id, "localhost");
        assert_eq!(req.user_verification, UserVerification::Preferred);
    }

    #[test]
    fn security_key_token_uses_url_safe_base64() {
        let assertion = SecurityKeyAssertion {
            credential_id: vec![0xfb, 0xff],
            authenticator_data: vec![1],
            signature: vec![2],
            user_handle: None,
            app_id_used: true,
        };
        let token: Value = serde_json::from_str(&assertion.token(b"{}")).unwrap();
        assert_eq!(token["id"], "-_8");
        assert_eq!(token["rawId"], "-_8");
        assert_eq!(token["extensions"]["appid"], true);
        assert_eq!(token["response"]["clientDataJSON"], "e30");
        assert!(token["response"]["userHandle"].is_null());
    }

    #[test]
    fn duo_results_from_callback_or_browser_address() {
        assert_eq!(duo_token("bitwarden://duo-callback?code=abc%2B1&state=xyz").as_deref(), Some("abc+1|xyz"));
        assert_eq!(
            duo_token("https://vault.example.com/duo-redirect-connector.html?client=desktop&code=c1&state=s1#x")
                .as_deref(),
            Some("c1|s1")
        );
        assert_eq!(duo_token("https://vault.example.com/duo-redirect-connector.html?client=desktop"), None);
        assert_eq!(duo_token("bitwarden://duo-callback?code=a&state=b%7Cc"), None);
        assert!(duo_auth_url(&json!({ "authUrl": "https://api-1.duosecurity.com/oauth" })).is_some());
        assert_eq!(duo_auth_url(&json!({ "host": "api-1.duosecurity.com", "signature": "x" })), None);
    }
}
