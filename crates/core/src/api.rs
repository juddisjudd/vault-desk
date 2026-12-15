use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crypto::KdfParams;
use crate::error::{Error, Result};
use crate::icons::{MAX_ICON_BYTES, looks_like_image};
use crate::json::{normalize_keys, str_field};
use crate::sends::PreparedSend;
use crate::vault::AttachmentUpload;

pub const CLIENT_NAME: &str = "desktop";
pub const CLIENT_VERSION: &str = "2026.11.0";
const MAX_BODY: u64 = 256 * 1024 * 1024;
const MAX_FILE: u64 = 600 * 1024 * 1024;
const FILE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const ICON_TIMEOUT: Duration = Duration::from_secs(15);
const BULK_LIMIT: usize = 500;

#[derive(Clone, Copy)]
enum Payload<'a> {
    EmptyJson,
    Json(&'a Value),
    Raw { content_type: &'a str, bytes: &'a [u8] },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub identifier: String,
    pub name: String,
    pub kind: u8,
}

impl DeviceInfo {
    pub fn for_this_platform(identifier: String) -> Self {
        let kind = if cfg!(target_os = "windows") {
            6
        } else if cfg!(target_os = "macos") {
            7
        } else {
            8
        };
        let name = if cfg!(target_os = "windows") {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        };
        Self { identifier, name: name.into(), kind }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TwoFactorKind {
    Authenticator,
    Email,
    Duo,
    YubiKey,
    U2f,
    Remember,
    OrganizationDuo,
    WebAuthn,
    Other(u8),
}

impl TwoFactorKind {
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Authenticator,
            1 => Self::Email,
            2 => Self::Duo,
            3 => Self::YubiKey,
            4 => Self::U2f,
            5 => Self::Remember,
            6 => Self::OrganizationDuo,
            7 => Self::WebAuthn,
            n => Self::Other(n),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::Authenticator => 0,
            Self::Email => 1,
            Self::Duo => 2,
            Self::YubiKey => 3,
            Self::U2f => 4,
            Self::Remember => 5,
            Self::OrganizationDuo => 6,
            Self::WebAuthn => 7,
            Self::Other(n) => n,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Authenticator => "Authenticator app",
            Self::Email => "Email",
            Self::Duo => "Duo",
            Self::OrganizationDuo => "Duo (organization)",
            Self::YubiKey => "YubiKey OTP",
            Self::U2f | Self::WebAuthn => "Security key",
            Self::Remember => "Remembered device",
            Self::Other(_) => "Unknown method",
        }
    }

    pub fn is_supported(self) -> bool {
        matches!(
            self,
            Self::Authenticator | Self::Email | Self::YubiKey | Self::WebAuthn | Self::Duo | Self::OrganizationDuo
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorProvider {
    pub kind: TwoFactorKind,
    pub email_hint: Option<String>,
    #[serde(default)]
    pub data: Value,
}

#[derive(Clone, Copy, Debug)]
pub enum Grant<'a> {
    Password { email: &'a str, password_hash: &'a str },
    Sso { code: &'a str, code_verifier: &'a str, redirect_uri: &'a str },
    Device { email: &'a str, access_code: &'a str, request_id: &'a str },
}

#[derive(Clone, Debug)]
pub struct TwoFactorAnswer {
    pub kind: TwoFactorKind,
    pub token: String,
    pub remember: bool,
}

#[derive(Clone, Debug)]
pub struct LoginResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: u64,
    pub protected_user_key: String,
    pub protected_private_key: Option<String>,
    pub kdf: Option<KdfParams>,
    pub remember_token: Option<String>,
}

#[derive(Clone, Debug)]
struct Tokens {
    access: String,
    refresh: String,
    expires_at: Instant,
}

const MAX_EXPIRES_IN: u64 = 86_400 * 365;

fn token_expiry(expires_in: u64) -> Instant {
    Instant::now() + Duration::from_secs(expires_in.min(MAX_EXPIRES_IN).saturating_sub(60))
}

#[derive(Clone)]
pub struct ApiClient {
    agent: ureq::Agent,
    outside_agent: ureq::Agent,
    base: String,
    headers: Vec<Header>,
    device: DeviceInfo,
    tokens: Arc<Mutex<Option<Tokens>>>,
    refresh_lock: Arc<Mutex<()>>,
}

pub fn normalize_server_url(url: &str) -> Result<String> {
    let mut url = url.trim().trim_end_matches('/').to_string();
    if url.is_empty() {
        return Err(Error::Protocol("Enter a server URL.".into()));
    }
    if !url.contains("://") {
        url = format!("https://{url}");
    }
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(Error::Protocol("The server URL must start with https://".into()));
    }
    Ok(url)
}

impl ApiClient {
    pub fn new(server_url: &str, headers: Vec<Header>, device: DeviceInfo) -> Result<Self> {
        let base = normalize_server_url(server_url)?;
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let config = ureq::Agent::config_builder()
            .tls_config(tls.clone())
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent(format!("VaultDesk/{}", env!("CARGO_PKG_VERSION")))
            .build();
        let outside_config = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(3)
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent(format!("VaultDesk/{}", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Self {
            agent: ureq::Agent::new_with_config(config),
            outside_agent: ureq::Agent::new_with_config(outside_config),
            base,
            headers: headers.into_iter().filter(|h| !h.name.trim().is_empty()).collect(),
            device,
            tokens: Arc::new(Mutex::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    pub(crate) fn custom_headers(&self) -> &[Header] {
        &self.headers
    }

    pub(crate) fn device_identifier(&self) -> &str {
        &self.device.identifier
    }

    pub fn set_headers(&mut self, headers: Vec<Header>) {
        self.headers = headers.into_iter().filter(|h| !h.name.trim().is_empty()).collect();
    }

    pub fn set_refresh_token(&self, refresh: String) {
        *self.tokens.lock().unwrap() = Some(Tokens { access: String::new(), refresh, expires_at: Instant::now() });
    }

    pub fn refresh_token(&self) -> Option<String> {
        self.tokens.lock().unwrap().as_ref().map(|t| t.refresh.clone())
    }

    pub fn clear_tokens(&self) {
        *self.tokens.lock().unwrap() = None;
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn decorate<B>(&self, mut req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        req = req
            .header("Accept", "application/json")
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("Device-Type", self.device.kind.to_string());
        for h in &self.headers {
            req = req.header(h.name.trim(), h.value.trim());
        }
        req
    }

    fn read(resp: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<(u16, Value)> {
        let mut resp = resp.map_err(|e| Error::Network(e.to_string()))?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            let location = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
            if location.contains("cloudflareaccess.com") || location.contains("/cdn-cgi/access/") {
                return Err(Error::CloudflareAccess);
            }
            return Err(Error::Redirected(location));
        }
        let text = resp
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_string()
            .map_err(|e| Error::Network(e.to_string()))?;
        if text.trim().is_empty() {
            return Ok((status, Value::Null));
        }
        match serde_json::from_str::<Value>(&text) {
            Ok(v) => Ok((status, normalize_keys(v))),
            Err(_) if text.contains("Cloudflare Access") => Err(Error::CloudflareAccess),
            Err(_) if (200..300).contains(&status) => Err(Error::Protocol(
                "The server did not return JSON. Is this a Vaultwarden or Bitwarden server?".into(),
            )),
            Err(_) => Ok((status, Value::String(text.chars().take(300).collect()))),
        }
    }

    fn error_from(status: u16, body: &Value) -> Error {
        if status == 401 {
            return Error::SessionExpired;
        }
        let message = extract_error_message(body).unwrap_or_else(|| format!("The server answered with HTTP {status}."));
        Error::Server { status, message }
    }

    pub fn server_info(&self) -> Result<ServerInfo> {
        let (status, body) = Self::read(self.decorate(self.agent.get(self.url("/api/config"))).call())?;
        if !(200..300).contains(&status) {
            return Err(Self::error_from(status, &body));
        }
        let mut info = parse_server_info(&body);
        if info.is_vaultwarden() {
            // Vaultwarden's /api/config reports a Bitwarden compatibility version; its own release is here.
            info.version = Self::read(self.decorate(self.agent.get(self.url("/api/version"))).call())
                .ok()
                .and_then(|(status, v)| (200..300).contains(&status).then_some(v))
                .and_then(|v| v.as_str().map(String::from))
                .filter(|v| !v.trim().is_empty());
        }
        Ok(info)
    }

    pub fn prelogin(&self, email: &str) -> Result<KdfParams> {
        let req = self.decorate(self.agent.post(self.url("/identity/accounts/prelogin")));
        let (status, body) = Self::read(req.send_json(json!({ "email": email.trim() })))?;
        if !(200..300).contains(&status) {
            return Err(Self::error_from(status, &body));
        }
        parse_kdf(&body).ok_or_else(|| Error::Protocol("prelogin response had no KDF settings".into()))
    }

    pub fn login(
        &self,
        grant: Grant<'_>,
        two_factor: Option<&TwoFactorAnswer>,
        remember_token: Option<&str>,
    ) -> Result<LoginResponse> {
        let mut form: Vec<(&str, String)> = match grant {
            Grant::Password { email, password_hash } => vec![
                ("grant_type", "password".into()),
                ("username", email.trim().into()),
                ("password", password_hash.into()),
            ],
            Grant::Sso { code, code_verifier, redirect_uri } => vec![
                ("grant_type", "authorization_code".into()),
                ("code", code.into()),
                ("code_verifier", code_verifier.into()),
                ("redirect_uri", redirect_uri.into()),
            ],
            Grant::Device { email, access_code, request_id } => vec![
                ("grant_type", "password".into()),
                ("username", email.trim().into()),
                ("password", access_code.into()),
                ("authRequest", request_id.into()),
            ],
        };
        form.extend([
            ("scope", "api offline_access".into()),
            ("client_id", CLIENT_NAME.into()),
            ("deviceType", self.device.kind.to_string()),
            ("deviceIdentifier", self.device.identifier.clone()),
            ("deviceName", self.device.name.clone()),
        ]);
        if let Some(answer) = two_factor {
            form.push(("twoFactorToken", answer.token.trim().replace(' ', "")));
            form.push(("twoFactorProvider", answer.kind.code().to_string()));
            form.push(("twoFactorRemember", if answer.remember { "1" } else { "0" }.into()));
        } else if let Some(token) = remember_token {
            form.push(("twoFactorToken", token.into()));
            form.push(("twoFactorProvider", TwoFactorKind::Remember.code().to_string()));
            form.push(("twoFactorRemember", "0".into()));
        }
        let mut req = self.decorate(self.agent.post(self.url("/identity/connect/token")));
        if let Grant::Password { email, .. } | Grant::Device { email, .. } = grant {
            req = req.header("Auth-Email", URL_SAFE_NO_PAD.encode(email.trim().as_bytes()));
        }
        let (status, body) = Self::read(req.send_form(form.iter().map(|(k, v)| (*k, v.as_str()))))?;
        if (200..300).contains(&status) {
            let login = parse_login(&body)?;
            *self.tokens.lock().unwrap() = Some(Tokens {
                access: login.access_token.clone(),
                refresh: login.refresh_token.clone(),
                expires_at: token_expiry(login.expires_in),
            });
            return Ok(login);
        }
        if let Some(providers) = parse_two_factor(&body) {
            return Err(Error::TwoFactorRequired(providers));
        }
        let message = extract_error_message(&body).unwrap_or_else(|| format!("Login failed (HTTP {status})."));
        Err(Error::Server { status, message })
    }

    pub fn send_email_login(&self, email: &str, grant: Grant<'_>) -> Result<()> {
        let req = self.decorate(self.agent.post(self.url("/api/two-factor/send-email-login")));
        let mut body = json!({ "email": email.trim(), "deviceIdentifier": self.device.identifier });
        match grant {
            Grant::Password { password_hash, .. } => body["masterPasswordHash"] = password_hash.into(),
            Grant::Device { access_code, request_id, .. } => {
                body["authRequestId"] = request_id.into();
                body["authRequestAccessCode"] = access_code.into();
            }
            Grant::Sso { .. } => {}
        }
        let (status, body) = Self::read(req.send_json(body))?;
        if (200..300).contains(&status) { Ok(()) } else { Err(Self::error_from(status, &body)) }
    }

    pub fn is_known_device(&self, email: &str) -> Result<bool> {
        let req = self
            .decorate(self.agent.get(self.url("/api/devices/knowndevice")))
            .header("X-Request-Email", URL_SAFE_NO_PAD.encode(email.trim().as_bytes()))
            .header("X-Device-Identifier", &self.device.identifier);
        let (status, body) = Self::read(req.call())?;
        if !(200..300).contains(&status) {
            return Err(Self::error_from(status, &body));
        }
        Ok(body.as_bool().unwrap_or(false))
    }

    pub fn create_auth_request(&self, email: &str, public_key: &str, access_code: &str) -> Result<String> {
        let req = self.decorate(self.agent.post(self.url("/api/auth-requests")));
        let body = json!({
            "email": email.trim(),
            "publicKey": public_key,
            "deviceIdentifier": self.device.identifier,
            "accessCode": access_code,
            "type": 0,
        });
        let (status, body) = Self::read(req.send_json(body))?;
        if !(200..300).contains(&status) {
            return Err(Self::error_from(status, &body));
        }
        str_field(&body, "id").ok_or_else(|| Error::Protocol("the server gave no login request id".into()))
    }

    pub fn auth_request_response(&self, id: &str, access_code: &str) -> Result<Value> {
        let path = format!(
            "/api/auth-requests/{}/response?code={}",
            crate::sso::url_encode(id),
            crate::sso::url_encode(access_code)
        );
        let (status, body) = Self::read(self.decorate(self.agent.get(self.url(&path))).call())?;
        if (200..300).contains(&status) { Ok(body) } else { Err(Self::error_from(status, &body)) }
    }

    pub fn sso_prevalidate(&self, identifier: &str) -> Result<String> {
        let query = format!("/identity/sso/prevalidate?domainHint={}", crate::sso::url_encode(identifier.trim()));
        let (status, body) = Self::read(self.decorate(self.agent.get(self.url(&query))).call())?;
        if !(200..300).contains(&status) {
            return Err(Self::error_from(status, &body));
        }
        str_field(&body, "token").ok_or_else(|| Error::Protocol("the server gave no SSO token".into()))
    }

    fn refresh(&self, refresh: &str) -> Result<String> {
        let form = [("grant_type", "refresh_token"), ("client_id", CLIENT_NAME), ("refresh_token", refresh)];
        let req = self.decorate(self.agent.post(self.url("/identity/connect/token")));
        let (status, body) = Self::read(req.send_form(form))?;
        if !(200..300).contains(&status) {
            if matches!(status, 400 | 401) {
                let mut guard = self.tokens.lock().unwrap();
                if guard.as_ref().is_some_and(|t| t.refresh == refresh) {
                    *guard = None;
                }
                return Err(Error::SessionExpired);
            }
            return Err(Self::error_from(status, &body));
        }
        let access = str_field(&body, "access_token")
            .ok_or_else(|| Error::Protocol("refresh response had no access token".into()))?;
        let new_refresh = str_field(&body, "refresh_token").unwrap_or_else(|| refresh.to_string());
        let expires_in = body.get("expires_in").and_then(Value::as_u64).unwrap_or(3600);
        *self.tokens.lock().unwrap() =
            Some(Tokens { access: access.clone(), refresh: new_refresh, expires_at: token_expiry(expires_in) });
        Ok(access)
    }

    pub(crate) fn access_token(&self, force_refresh: bool) -> Result<String> {
        self.access_token_for(force_refresh, None)
    }

    fn access_token_for(&self, force_refresh: bool, stale_access: Option<&str>) -> Result<String> {
        if !force_refresh {
            let tokens = self.tokens.lock().unwrap().clone().ok_or(Error::SessionExpired)?;
            if !tokens.access.is_empty() && Instant::now() < tokens.expires_at {
                return Ok(tokens.access);
            }
        }
        let _refresh_guard = self.refresh_lock.lock().unwrap();
        let tokens = self.tokens.lock().unwrap().clone().ok_or(Error::SessionExpired)?;
        let fresh = !tokens.access.is_empty() && Instant::now() < tokens.expires_at;
        if fresh && (!force_refresh || stale_access.is_some_and(|old| old != tokens.access)) {
            return Ok(tokens.access);
        }
        self.refresh(&tokens.refresh)
    }

    fn authed(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        self.authed_with(method, path, body.map_or(Payload::EmptyJson, Payload::Json))
    }

    fn authed_with(&self, method: &str, path: &str, body: Payload<'_>) -> Result<Value> {
        let mut stale: Option<String> = None;
        loop {
            let token = self.access_token_for(stale.is_some(), stale.as_deref())?;
            let url = self.url(path);
            let auth = format!("Bearer {token}");
            let result = match method {
                "GET" => Self::read(self.decorate(self.agent.get(&url)).header("Authorization", &auth).call()),
                "DELETE" => Self::read(self.decorate(self.agent.delete(&url)).header("Authorization", &auth).call()),
                "POST" | "PUT" => {
                    let req = if method == "POST" { self.agent.post(&url) } else { self.agent.put(&url) };
                    let req = self.decorate(req).header("Authorization", &auth);
                    Self::read(match body {
                        Payload::Json(b) => req.send_json(b),
                        Payload::EmptyJson => req.send_json(json!({})),
                        Payload::Raw { content_type, bytes } => req
                            .header("Content-Type", content_type)
                            .config()
                            .timeout_global(Some(FILE_TIMEOUT))
                            .build()
                            .send(bytes),
                    })
                }
                _ => unreachable!("unsupported method {method}"),
            };
            let (status, value) = result?;
            if status == 401 && stale.is_none() {
                stale = Some(token);
                continue;
            }
            if (200..300).contains(&status) {
                return Ok(value);
            }
            return Err(Self::error_from(status, &value));
        }
    }

    pub fn sync(&self) -> Result<Value> {
        self.authed("GET", "/api/sync?excludeDomains=true", None)
    }

    pub fn create_cipher(&self, body: &Value) -> Result<Value> {
        self.authed("POST", "/api/ciphers", Some(body))
    }

    pub fn update_cipher(&self, id: &str, body: &Value) -> Result<Value> {
        self.authed("PUT", &format!("/api/ciphers/{id}"), Some(body))
    }

    pub fn trash_cipher(&self, id: &str) -> Result<()> {
        self.authed("PUT", &format!("/api/ciphers/{id}/delete"), None).map(|_| ())
    }

    pub fn restore_cipher(&self, id: &str) -> Result<Value> {
        self.authed("PUT", &format!("/api/ciphers/{id}/restore"), None)
    }

    pub fn archive_cipher(&self, id: &str) -> Result<Value> {
        self.authed("PUT", &format!("/api/ciphers/{id}/archive"), None)
    }

    pub fn unarchive_cipher(&self, id: &str) -> Result<Value> {
        self.authed("PUT", &format!("/api/ciphers/{id}/unarchive"), None)
    }

    pub fn delete_cipher(&self, id: &str) -> Result<()> {
        self.authed("DELETE", &format!("/api/ciphers/{id}"), None).map(|_| ())
    }

    pub fn create_org_cipher(&self, body: &Value, collection_ids: &[String]) -> Result<Value> {
        self.authed("POST", "/api/ciphers/create", Some(&json!({ "cipher": body, "collectionIds": collection_ids })))
    }

    pub fn share_cipher(&self, id: &str, body: &Value, collection_ids: &[String]) -> Result<Value> {
        let payload = json!({ "cipher": body, "collectionIds": collection_ids });
        self.authed("PUT", &format!("/api/ciphers/{id}/share"), Some(&payload))
    }

    pub fn share_ciphers(&self, ciphers: &[Value], collection_ids: &[String]) -> Result<()> {
        for chunk in ciphers.chunks(BULK_LIMIT) {
            let payload = json!({ "ciphers": chunk, "collectionIds": collection_ids });
            self.authed("PUT", "/api/ciphers/share", Some(&payload))?;
        }
        Ok(())
    }

    pub fn update_cipher_collections(&self, id: &str, collection_ids: &[String]) -> Result<Value> {
        let payload = json!({ "collectionIds": collection_ids });
        self.authed("PUT", &format!("/api/ciphers/{id}/collections_v2"), Some(&payload))
    }

    fn bulk(&self, method: &str, path: &str, ids: &[String], extra: Option<(&str, Value)>) -> Result<()> {
        for chunk in ids.chunks(BULK_LIMIT) {
            let mut payload = json!({ "ids": chunk });
            if let Some((key, value)) = &extra {
                payload[*key] = value.clone();
            }
            self.authed(method, path, Some(&payload))?;
        }
        Ok(())
    }

    pub fn move_ciphers(&self, ids: &[String], folder_id: Option<&str>) -> Result<()> {
        self.bulk("POST", "/api/ciphers/move", ids, Some(("folderId", json!(folder_id))))
    }

    pub fn trash_ciphers(&self, ids: &[String]) -> Result<()> {
        self.bulk("PUT", "/api/ciphers/delete", ids, None)
    }

    pub fn delete_ciphers(&self, ids: &[String]) -> Result<()> {
        self.bulk("POST", "/api/ciphers/delete", ids, None)
    }

    pub fn restore_ciphers(&self, ids: &[String]) -> Result<()> {
        self.bulk("PUT", "/api/ciphers/restore", ids, None)
    }

    pub fn archive_ciphers(&self, ids: &[String], archived: bool) -> Result<()> {
        self.bulk("PUT", if archived { "/api/ciphers/archive" } else { "/api/ciphers/unarchive" }, ids, None)
    }

    pub fn change_password(&self, body: &Value) -> Result<()> {
        self.authed("POST", "/api/accounts/password", Some(body)).map(|_| ())
    }

    pub fn devices(&self) -> Result<Value> {
        self.authed("GET", "/api/devices", None)
    }

    pub fn org_export(&self, org_id: &str) -> Result<Value> {
        self.authed("GET", &format!("/api/organizations/{org_id}/export"), None)
    }

    pub fn import(&self, body: &Value) -> Result<()> {
        self.authed("POST", "/api/ciphers/import", Some(body)).map(|_| ())
    }

    pub fn create_folder(&self, encrypted_name: &str) -> Result<Value> {
        self.authed("POST", "/api/folders", Some(&json!({ "name": encrypted_name })))
    }

    pub fn update_folder(&self, id: &str, encrypted_name: &str) -> Result<Value> {
        self.authed("PUT", &format!("/api/folders/{id}"), Some(&json!({ "name": encrypted_name })))
    }

    pub fn delete_folder(&self, id: &str) -> Result<()> {
        self.authed("DELETE", &format!("/api/folders/{id}"), None).map(|_| ())
    }

    fn icons_base(&self) -> String {
        match self.base.as_str() {
            "https://vault.bitwarden.com" => "https://icons.bitwarden.net".into(),
            "https://vault.bitwarden.eu" => "https://icons.bitwarden.eu".into(),
            base => format!("{base}/icons"),
        }
    }

    fn on_own_server(&self, url: &str) -> bool {
        url.strip_prefix(&self.base).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?']))
    }

    // Vaultwarden behind a proxy that hides the scheme hands out http links to itself.
    fn upgrade_own_link(&self, url: &str) -> String {
        match (url.strip_prefix("http://"), self.base.strip_prefix("https://")) {
            (Some(rest), Some(_)) if self.on_own_server(&format!("https://{rest}")) => format!("https://{rest}"),
            _ => url.to_string(),
        }
    }

    fn get_file(&self, url: &str, accept: &str, timeout: Duration) -> Result<ureq::http::Response<ureq::Body>> {
        let send = |req: ureq::RequestBuilder<ureq::typestate::WithoutBody>| {
            req.header("Accept", accept)
                .config()
                .timeout_global(Some(timeout))
                .build()
                .call()
                .map_err(|e| Error::Network(e.to_string()))
        };
        let url = if url.starts_with('/') { format!("{}{url}", self.base) } else { self.upgrade_own_link(url) };
        if !self.on_own_server(&url) {
            return send(self.outside_agent.get(&url));
        }
        let mut req = self.agent.get(&url);
        for h in &self.headers {
            req = req.header(h.name.trim(), h.value.trim());
        }
        let resp = send(req)?;
        if !(300..400).contains(&resp.status().as_u16()) {
            return Ok(resp);
        }
        let location = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or_default();
        if location.contains("cloudflareaccess.com") || location.contains("/cdn-cgi/access/") {
            return Err(Error::CloudflareAccess);
        }
        if !location.starts_with("https://") {
            return Err(Error::Redirected(location.to_string()));
        }
        // Files and icons can live on an outside service, which must never see the Cloudflare Access token.
        send(self.outside_agent.get(location))
    }

    pub fn fetch_icon(&self, host: &str) -> Result<Option<Vec<u8>>> {
        let mut resp = self.get_file(&format!("{}/{host}/icon.png", self.icons_base()), "image/*", ICON_TIMEOUT)?;
        let status = resp.status().as_u16();
        if status >= 500 {
            return Err(Error::Server { status, message: "The icon service failed.".into() });
        }
        if !(200..300).contains(&status) {
            return Ok(None);
        }
        let bytes = resp
            .body_mut()
            .with_config()
            .limit(MAX_ICON_BYTES)
            .read_to_vec()
            .map_err(|e| Error::Network(e.to_string()))?;
        Ok(looks_like_image(&bytes).then_some(bytes))
    }

    pub fn download_attachment(&self, cipher_id: &str, attachment_id: &str) -> Result<Vec<u8>> {
        let info = self.authed("GET", &format!("/api/ciphers/{cipher_id}/attachment/{attachment_id}"), None)?;
        let url = str_field(&info, "url").ok_or_else(|| Error::Protocol("The server gave no download link.".into()))?;
        let mut resp = self.get_file(&url, "*/*", FILE_TIMEOUT)?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(Error::Server { status, message: "The server could not send the file.".into() });
        }
        resp.body_mut().with_config().limit(MAX_FILE).read_to_vec().map_err(|e| Error::Network(e.to_string()))
    }

    pub fn upload_attachment(&self, cipher_id: &str, upload: &AttachmentUpload) -> Result<Value> {
        let created = self.authed(
            "POST",
            &format!("/api/ciphers/{cipher_id}/attachment/v2"),
            Some(&json!({
                "key": upload.key,
                "fileName": upload.file_name,
                "fileSize": upload.data.len(),
                "adminRequest": false,
            })),
        )?;
        let attachment_id = str_field(&created, "attachmentId")
            .ok_or_else(|| Error::Protocol("The server did not accept the attachment.".into()))?;
        let sent = match created.get("fileUploadType").and_then(Value::as_u64) {
            Some(0) => self.post_file(
                &format!("/api/ciphers/{cipher_id}/attachment/{attachment_id}"),
                &upload.file_name,
                &upload.data,
            ),
            Some(1) => str_field(&created, "url")
                .ok_or_else(|| Error::Protocol("The server gave no upload link.".into()))
                .and_then(|url| self.put_azure_blob(&url, &upload.data)),
            other => Err(Error::Protocol(format!("Unsupported upload type {other:?}."))),
        };
        if let Err(e) = sent {
            let _ = self.delete_attachment(cipher_id, &attachment_id);
            return Err(e);
        }
        Ok(created.get("cipherResponse").cloned().unwrap_or(Value::Null))
    }

    pub fn create_send(&self, prepared: &PreparedSend) -> Result<Value> {
        let Some(upload) = &prepared.upload else {
            return self.authed("POST", "/api/sends", Some(&prepared.body));
        };
        let created = self.authed("POST", "/api/sends/file/v2", Some(&prepared.body))?;
        let send = created.get("sendResponse").cloned().unwrap_or(Value::Null);
        let send_id =
            str_field(&send, "id").ok_or_else(|| Error::Protocol("The server did not accept the Send.".into()))?;
        let file_id = send.get("file").and_then(|f| str_field(f, "id"));
        let sent = match (created.get("fileUploadType").and_then(Value::as_u64), file_id) {
            (Some(0), Some(file_id)) => {
                self.post_file(&format!("/api/sends/{send_id}/file/{file_id}"), &upload.file_name, &upload.data)
            }
            (Some(1), _) => str_field(&created, "url")
                .ok_or_else(|| Error::Protocol("The server gave no upload link.".into()))
                .and_then(|url| self.put_azure_blob(&url, &upload.data)),
            (other, _) => Err(Error::Protocol(format!("Unsupported upload type {other:?}."))),
        };
        if let Err(e) = sent {
            let _ = self.delete_send(&send_id);
            return Err(e);
        }
        Ok(send)
    }

    pub fn update_send(&self, id: &str, body: &Value) -> Result<Value> {
        self.authed("PUT", &format!("/api/sends/{id}"), Some(body))
    }

    pub fn remove_send_password(&self, id: &str) -> Result<Value> {
        self.authed("PUT", &format!("/api/sends/{id}/remove-password"), None)
    }

    pub fn delete_send(&self, id: &str) -> Result<()> {
        self.authed("DELETE", &format!("/api/sends/{id}"), None).map(|_| ())
    }

    fn post_file(&self, path: &str, file_name: &str, data: &[u8]) -> Result<()> {
        let boundary = format!("----VaultDesk{}", uuid::Uuid::new_v4().simple());
        let body = multipart_file(&boundary, file_name, data);
        let content_type = format!("multipart/form-data; boundary={boundary}");
        self.authed_with("POST", path, Payload::Raw { content_type: &content_type, bytes: &body }).map(|_| ())
    }

    fn put_azure_blob(&self, url: &str, data: &[u8]) -> Result<()> {
        let version = url
            .split_once('?')
            .and_then(|(_, query)| query.split('&').find_map(|p| p.strip_prefix("sv=")))
            .unwrap_or("2020-04-08");
        let date = jiff::Timestamp::now().strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let resp = self
            .outside_agent
            .put(url)
            .header("x-ms-date", &date)
            .header("x-ms-version", version)
            .header("x-ms-blob-type", "BlockBlob")
            .config()
            .timeout_global(Some(FILE_TIMEOUT))
            .build()
            .send(data)
            .map_err(|e| Error::Network(e.to_string()))?;
        match resp.status().as_u16() {
            201 => Ok(()),
            status => Err(Error::Server { status, message: "The file storage refused the upload.".into() }),
        }
    }

    pub fn delete_attachment(&self, cipher_id: &str, attachment_id: &str) -> Result<Value> {
        let resp = self.authed("DELETE", &format!("/api/ciphers/{cipher_id}/attachment/{attachment_id}"), None)?;
        Ok(resp.get("cipher").cloned().unwrap_or(Value::Null))
    }

    pub fn get_cipher(&self, id: &str) -> Result<Value> {
        self.authed("GET", &format!("/api/ciphers/{id}"), None)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerInfo {
    pub name: Option<String>,
    pub version: Option<String>,
}

impl ServerInfo {
    pub fn is_vaultwarden(&self) -> bool {
        self.name.as_deref().is_some_and(|n| n.to_lowercase().contains("vaultwarden"))
    }

    pub fn label(&self) -> Option<String> {
        let name = self.name.clone().or_else(|| self.version.as_ref().map(|_| "Bitwarden".to_string()))?;
        Some(match &self.version {
            Some(v) => format!("{name} {v}"),
            None => name,
        })
    }
}

fn parse_server_info(body: &Value) -> ServerInfo {
    let name = body.get("server").and_then(|s| str_field(s, "name"));
    let vaultwarden = name.as_deref().is_some_and(|n| n.to_lowercase().contains("vaultwarden"));
    let version = if vaultwarden { None } else { str_field(body, "version") };
    ServerInfo { name, version }
}

pub fn parse_kdf(body: &Value) -> Option<KdfParams> {
    let kdf = u8::try_from(body.get("kdf")?.as_u64()?).ok()?;
    let iterations = u32::try_from(body.get("kdfIterations")?.as_u64()?).ok()?;
    let memory = match body.get("kdfMemory").and_then(Value::as_u64) {
        Some(v) => Some(u32::try_from(v).ok()?),
        None => None,
    };
    let parallelism = match body.get("kdfParallelism").and_then(Value::as_u64) {
        Some(v) => Some(u32::try_from(v).ok()?),
        None => None,
    };
    let params = KdfParams { kdf, iterations, memory, parallelism };
    params.validate().ok()?;
    Some(params)
}

fn parse_login(body: &Value) -> Result<LoginResponse> {
    let missing = |what: &str| Error::Protocol(format!("login response had no {what}"));
    let has_master_password = body.pointer("/userDecryptionOptions/hasMasterPassword").and_then(Value::as_bool);
    let protected_user_key = str_field(body, "key")
        .or_else(|| {
            body.pointer("/userDecryptionOptions/masterPasswordUnlock/masterKeyEncryptedUserKey")
                .and_then(Value::as_str)
                .map(String::from)
        })
        .ok_or_else(|| match has_master_password {
            Some(false) => Error::Unsupported(
                "This account has no master password yet. Log in to the web vault once to set one, then try again."
                    .into(),
            ),
            _ => missing("encrypted user key"),
        })?;
    Ok(LoginResponse {
        access_token: str_field(body, "access_token").ok_or_else(|| missing("access token"))?,
        refresh_token: str_field(body, "refresh_token").ok_or_else(|| missing("refresh token"))?,
        expires_in: body.get("expires_in").and_then(Value::as_u64).unwrap_or(3600),
        protected_user_key,
        protected_private_key: str_field(body, "privateKey"),
        kdf: parse_kdf(body),
        remember_token: str_field(body, "twoFactorToken"),
    })
}

fn parse_two_factor(body: &Value) -> Option<Vec<TwoFactorProvider>> {
    let details = body.get("twoFactorProviders2").and_then(Value::as_object);
    let list = body.get("twoFactorProviders").and_then(Value::as_array);
    if details.is_none() && list.is_none() {
        return None;
    }
    let mut codes: Vec<u8> = Vec::new();
    if let Some(map) = details {
        codes.extend(map.keys().filter_map(|k| k.parse::<u8>().ok()));
    }
    if let Some(list) = list {
        for v in list {
            let code = v.as_u64().map(|n| n as u8).or_else(|| v.as_str().and_then(|s| s.parse().ok()));
            if let Some(code) = code.filter(|c| !codes.contains(c)) {
                codes.push(code);
            }
        }
    }
    codes.sort_unstable();
    Some(
        codes
            .into_iter()
            .map(|code| {
                let data = details.and_then(|m| m.get(&code.to_string())).cloned().unwrap_or(Value::Null);
                let email_hint = data.get("email").and_then(Value::as_str).map(String::from);
                TwoFactorProvider { kind: TwoFactorKind::from_code(code), email_hint, data }
            })
            .collect(),
    )
}

pub fn extract_error_message(body: &Value) -> Option<String> {
    if let Some(s) = body.as_str() {
        return Some(s.to_string()).filter(|s| !s.trim().is_empty());
    }
    let candidates = [body.pointer("/errorModel/message"), body.get("error_description"), body.get("message")];
    for c in candidates.into_iter().flatten() {
        if let Some(s) = c.as_str().filter(|s| !s.trim().is_empty())
            && s != "The model state is invalid."
        {
            return Some(s.to_string());
        }
    }
    if let Some(errors) = body.get("validationErrors").and_then(Value::as_object) {
        let joined: Vec<String> =
            errors.values().filter_map(Value::as_array).flatten().filter_map(Value::as_str).map(String::from).collect();
        if !joined.is_empty() {
            return Some(joined.join(" "));
        }
    }
    body.get("error").and_then(Value::as_str).map(String::from)
}

fn multipart_file(boundary: &str, file_name: &str, data: &[u8]) -> Vec<u8> {
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"data\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_body_uses_crlf() {
        let body = multipart_file("XB", "2.a|b|c", b"\x00\x01");
        let expected: &[u8] = b"--XB\r\nContent-Disposition: form-data; name=\"data\"; filename=\"2.a|b|c\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\r\n--XB--\r\n";
        assert_eq!(body, expected);
    }

    #[test]
    fn custom_headers_stay_on_the_own_server() {
        let device = DeviceInfo::for_this_platform("test".into());
        let api = ApiClient::new("https://vault.example.com", Vec::new(), device).unwrap();
        assert!(api.on_own_server("https://vault.example.com"));
        assert!(api.on_own_server("https://vault.example.com/attachments/c/a?token=x"));
        assert!(!api.on_own_server("https://vault.example.com.evil.net/attachments"));
        assert!(!api.on_own_server("https://vault.example.community/x"));
        assert!(!api.on_own_server("https://blob.core.windows.net/x"));
        assert!(!api.on_own_server("http://vault.example.com/x"));
    }

    #[test]
    fn own_http_links_become_https() {
        let device = DeviceInfo::for_this_platform("test".into());
        let api = ApiClient::new("https://vault.example.com", Vec::new(), device.clone()).unwrap();
        assert_eq!(
            api.upgrade_own_link("http://vault.example.com/attachments/c/a?token=x"),
            "https://vault.example.com/attachments/c/a?token=x"
        );
        assert_eq!(api.upgrade_own_link("http://vault.example.com.evil.net/x"), "http://vault.example.com.evil.net/x");
        assert_eq!(api.upgrade_own_link("http://other.example.com/x"), "http://other.example.com/x");
        assert_eq!(api.upgrade_own_link("https://blob.core.windows.net/x"), "https://blob.core.windows.net/x");
        let plain = ApiClient::new("http://vault.local:8080", Vec::new(), device).unwrap();
        assert_eq!(plain.upgrade_own_link("http://vault.local:8080/x"), "http://vault.local:8080/x");
    }

    // Reaches Bitwarden's public icon service.
    #[test]
    #[ignore]
    fn fetches_a_public_icon() {
        let device = DeviceInfo::for_this_platform("test".into());
        let api = ApiClient::new("https://vault.bitwarden.com", Vec::new(), device).unwrap();
        let bytes = api.fetch_icon("github.com").unwrap().expect("an icon");
        assert!(looks_like_image(&bytes));
    }

    #[test]
    fn parses_two_factor_providers() {
        let body = normalize_keys(json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["0", "1"],
            "TwoFactorProviders2": { "0": null, "1": { "Email": "j***@example.com" } }
        }));
        let providers = parse_two_factor(&body).unwrap();
        assert_eq!(providers.len(), 2);
        assert_eq!(providers[0].kind, TwoFactorKind::Authenticator);
        assert_eq!(providers[1].kind, TwoFactorKind::Email);
        assert_eq!(providers[1].email_hint.as_deref(), Some("j***@example.com"));
    }

    #[test]
    fn extracts_vaultwarden_error() {
        let body = normalize_keys(json!({
            "error": "invalid_grant",
            "error_description": "Username or password is incorrect. Try again",
            "ErrorModel": { "Message": "Username or password is incorrect. Try again", "Object": "error" }
        }));
        assert_eq!(extract_error_message(&body).unwrap(), "Username or password is incorrect. Try again");
    }

    #[test]
    fn detects_vaultwarden_from_config() {
        let body = normalize_keys(json!({
            "version": "2025.12.0",
            "server": { "name": "Vaultwarden", "url": "https://github.com/dani-garcia/vaultwarden" },
            "object": "config"
        }));
        let info = parse_server_info(&body);
        assert!(info.is_vaultwarden());
        assert_eq!(info.label().unwrap(), "Vaultwarden");

        let official = parse_server_info(&normalize_keys(json!({ "version": "2026.11.1", "server": null })));
        assert!(!official.is_vaultwarden());
        assert_eq!(official.label().unwrap(), "Bitwarden 2026.11.1");
    }

    #[test]
    fn normalizes_urls() {
        assert_eq!(normalize_server_url("vault.example.com/").unwrap(), "https://vault.example.com");
        assert_eq!(normalize_server_url(" https://v.example.com/sub/ ").unwrap(), "https://v.example.com/sub");
        assert!(normalize_server_url("").is_err());
        assert!(normalize_server_url("ftp://x").is_err());
    }
}
