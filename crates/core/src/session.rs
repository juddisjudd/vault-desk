use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

use crate::api::{
    ApiClient, DeviceInfo, Grant, LoginResponse, ServerInfo, TwoFactorAnswer, TwoFactorKind, TwoFactorProvider,
};
use crate::auth_request::{ApprovedKey, AuthRequest};
use crate::crypto::{KdfParams, MasterKey, SymmetricKey, derive_master_key, normalize_email};
use crate::error::{Error, Result};
use crate::sso::{SsoRequest, token_email};
use crate::store::{AccountState, Store};
use crate::vault::Vault;

pub struct Session {
    pub api: ApiClient,
    pub vault: Vault,
    pub account: AccountState,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("email", &self.account.email).finish_non_exhaustive()
    }
}

enum Method {
    Password { kdf: KdfParams, master_key: MasterKey, password_hash: String },
    Sso { code: String, code_verifier: String, redirect_uri: String },
    Device { key: ApprovedKey, access_code: String, request_id: String },
}

pub struct PendingLogin {
    api: ApiClient,
    email: String,
    method: Method,
    providers: Mutex<Vec<TwoFactorProvider>>,
}

// SSO proves who the user is; the master password still has to decrypt the vault.
pub struct SsoUnlock {
    api: ApiClient,
    email: String,
    resp: LoginResponse,
}

pub struct SsoLogin {
    api: ApiClient,
    request: SsoRequest,
    email_hint: String,
}

pub struct DeviceLogin {
    api: ApiClient,
    email: String,
    request: AuthRequest,
}

pub enum LoginStep {
    Done(Box<Session>),
    TwoFactor(Box<PendingLogin>),
    MasterPassword(Box<SsoUnlock>),
}

fn remember_secret_name(email: &str) -> String {
    format!("two-factor-remember:{}", normalize_email(email))
}

pub fn connect(store: &Store, server_url: &str, device_id: &str) -> Result<ApiClient> {
    ApiClient::new(server_url, store.load_headers(), DeviceInfo::for_this_platform(device_id.to_string()))
}

pub fn check_server(store: &Store, server_url: &str, device_id: &str) -> Result<ServerInfo> {
    let api = connect(store, server_url, device_id)?;
    match api.server_info() {
        Err(Error::Server { status: 404, .. }) => {
            api.prelogin("connection-check@vaultdesk.invalid").map(|_| ServerInfo::default())
        }
        other => other,
    }
}

pub fn login(store: &Store, server_url: &str, device_id: &str, email: &str, password: &str) -> Result<LoginStep> {
    let api = connect(store, server_url, device_id)?;
    let email = email.trim().to_string();
    let kdf = api.prelogin(&email)?;
    let master_key = derive_master_key(password, &email, &kdf)?;
    let password_hash = master_key.password_hash(password);
    PendingLogin::new(api, email, Method::Password { kdf, master_key, password_hash }).begin(store)
}

pub fn start_sso(
    store: &Store,
    server_url: &str,
    device_id: &str,
    identifier: &str,
    email_hint: &str,
) -> Result<SsoLogin> {
    let api = connect(store, server_url, device_id)?;
    let request = SsoRequest::start(&api, identifier)?;
    Ok(SsoLogin { api, request, email_hint: email_hint.trim().to_string() })
}

impl SsoLogin {
    pub fn authorize_url(&self) -> &str {
        &self.request.authorize_url
    }

    pub fn finish(self, store: &Store, cancel: &AtomicBool) -> Result<LoginStep> {
        let code = self.request.wait_for_code(cancel)?;
        let method = Method::Sso {
            code,
            code_verifier: self.request.code_verifier.clone(),
            redirect_uri: self.request.redirect_uri.clone(),
        };
        PendingLogin::new(self.api, self.email_hint, method).begin(store)
    }
}

pub fn start_device_login(store: &Store, server_url: &str, device_id: &str, email: &str) -> Result<DeviceLogin> {
    let api = connect(store, server_url, device_id)?;
    let email = email.trim().to_string();
    let request = AuthRequest::create(&api, &email)?;
    Ok(DeviceLogin { api, email, request })
}

impl DeviceLogin {
    pub fn fingerprint(&self) -> &str {
        &self.request.fingerprint
    }

    pub fn finish(self, store: &Store, cancel: &AtomicBool) -> Result<LoginStep> {
        let key = self.request.wait_for_approval(&self.api, cancel)?;
        let method =
            Method::Device { key, access_code: self.request.access_code.clone(), request_id: self.request.id.clone() };
        PendingLogin::new(self.api, self.email, method).begin(store)
    }
}

impl PendingLogin {
    fn new(api: ApiClient, email: String, method: Method) -> Self {
        Self { api, email, method, providers: Mutex::new(Vec::new()) }
    }

    fn grant(&self) -> Grant<'_> {
        match &self.method {
            Method::Password { password_hash, .. } => Grant::Password { email: &self.email, password_hash },
            Method::Sso { code, code_verifier, redirect_uri } => Grant::Sso { code, code_verifier, redirect_uri },
            Method::Device { access_code, request_id, .. } => {
                Grant::Device { email: &self.email, access_code, request_id }
            }
        }
    }

    fn set_providers(&self, providers: Vec<TwoFactorProvider>) {
        *self.providers.lock().unwrap() = providers.into_iter().filter(|p| p.kind != TwoFactorKind::Remember).collect();
    }

    fn begin(self, store: &Store) -> Result<LoginStep> {
        let remember = Some(self.email.as_str())
            .filter(|e| !e.is_empty())
            .and_then(|e| store.get_secret(&remember_secret_name(e)).ok().flatten());
        match self.api.login(self.grant(), None, remember.as_deref()) {
            Ok(resp) => self.complete(store, resp),
            Err(Error::TwoFactorRequired(providers)) => {
                if remember.is_some() {
                    let _ = store.delete_secret(&remember_secret_name(&self.email));
                }
                self.set_providers(providers);
                Ok(LoginStep::TwoFactor(Box::new(self)))
            }
            Err(e) => Err(e),
        }
    }

    fn complete(&self, store: &Store, resp: LoginResponse) -> Result<LoginStep> {
        match &self.method {
            Method::Password { kdf, master_key, .. } => {
                let user_key = master_key.decrypt_user_key(&resp.protected_user_key)?;
                finish_login(store, self.api.clone(), &self.email, *kdf, user_key, resp)
                    .map(|s| LoginStep::Done(Box::new(s)))
            }
            Method::Sso { .. } => {
                let email = token_email(&resp.access_token).unwrap_or_else(|| self.email.clone());
                Ok(LoginStep::MasterPassword(Box::new(SsoUnlock { api: self.api.clone(), email, resp })))
            }
            Method::Device { key, .. } => {
                let user_key = match key {
                    ApprovedKey::User(key) => key.clone(),
                    ApprovedKey::Master(master_key) => master_key.decrypt_user_key(&resp.protected_user_key)?,
                };
                let kdf = match resp.kdf {
                    Some(kdf) => kdf,
                    None => self.api.prelogin(&self.email)?,
                };
                finish_login(store, self.api.clone(), &self.email, kdf, user_key, resp)
                    .map(|s| LoginStep::Done(Box::new(s)))
            }
        }
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn providers(&self) -> Vec<TwoFactorProvider> {
        self.providers.lock().unwrap().clone()
    }

    pub fn server_url(&self) -> &str {
        self.api.base_url()
    }

    pub fn send_email_code(&self) -> Result<()> {
        if self.email.is_empty() {
            return Err(Error::Unsupported(
                "VaultDesk needs your email address to send the code. Go back, enter it, and log in with SSO again."
                    .into(),
            ));
        }
        self.api.send_email_login(&self.email, self.grant())
    }

    pub fn submit(&self, store: &Store, answer: &TwoFactorAnswer) -> Result<LoginStep> {
        match self.api.login(self.grant(), Some(answer), None) {
            Ok(resp) => {
                if let Some(token) = &resp.remember_token {
                    let email = token_email(&resp.access_token).unwrap_or_else(|| self.email.clone());
                    let _ = store.set_secret(&remember_secret_name(&email), token);
                }
                self.complete(store, resp)
            }
            Err(Error::TwoFactorRequired(providers)) => {
                self.set_providers(providers.clone());
                Err(Error::TwoFactorRequired(providers))
            }
            // The server drops a security key or Duo challenge once it is answered, even wrongly, and sends no new one.
            Err(e @ Error::Server { .. })
                if matches!(
                    answer.kind,
                    TwoFactorKind::WebAuthn | TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo
                ) =>
            {
                if let Err(Error::TwoFactorRequired(providers)) = self.api.login(self.grant(), None, None) {
                    self.set_providers(providers);
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
}

impl SsoUnlock {
    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn unlock(&self, store: &Store, password: &str) -> Result<Session> {
        let kdf = match self.resp.kdf {
            Some(kdf) => kdf,
            None => self.api.prelogin(&self.email)?,
        };
        let master_key = derive_master_key(password, &self.email, &kdf)?;
        let user_key = match master_key.decrypt_user_key(&self.resp.protected_user_key) {
            Ok(key) => key,
            Err(Error::MacMismatch | Error::Crypto(_)) => return Err(Error::WrongPassword),
            Err(e) => return Err(e),
        };
        finish_login(store, self.api.clone(), &self.email, kdf, user_key, self.resp.clone())
    }
}

fn finish_login(
    store: &Store,
    api: ApiClient,
    email: &str,
    kdf: KdfParams,
    user_key: SymmetricKey,
    resp: LoginResponse,
) -> Result<Session> {
    let sync = api.sync()?;
    let vault = Vault::from_sync(user_key, &sync)?;
    store.set_secret("refresh-token", &resp.refresh_token)?;
    store.save_cache(&vault.to_cache())?;
    let account = AccountState {
        server_url: api.base_url().to_string(),
        email: email.to_string(),
        kdf: resp.kdf.unwrap_or(kdf),
        protected_user_key: resp.protected_user_key,
        last_sync: Some(jiff::Timestamp::now().to_string()),
        pin: None,
        pin_failures: 0,
    };
    store.save_account(&account)?;
    Ok(Session { api, vault, account })
}

pub fn unlock(store: &Store, device_id: &str, password: &str) -> Result<Session> {
    let account = store.load_account()?.ok_or_else(|| Error::Storage("no saved account".into()))?;
    let master_key = derive_master_key(password, &account.email, &account.kdf)?;
    let user_key = match master_key.decrypt_user_key(&account.protected_user_key) {
        Ok(k) => k,
        Err(Error::MacMismatch | Error::Crypto(_)) => return Err(Error::WrongPassword),
        Err(e) => return Err(e),
    };
    open_session(store, device_id, account, user_key)
}

pub fn unlock_with_key(store: &Store, device_id: &str, user_key: SymmetricKey) -> Result<Session> {
    let account = store.load_account()?.ok_or_else(|| Error::Storage("no saved account".into()))?;
    open_session(store, device_id, account, user_key)
}

fn open_session(store: &Store, device_id: &str, account: AccountState, user_key: SymmetricKey) -> Result<Session> {
    let api = connect(store, &account.server_url, device_id)?;
    if let Some(refresh) = store.get_secret("refresh-token")? {
        api.set_refresh_token(refresh);
    }
    let cache = store.load_cache()?.unwrap_or_else(|| serde_json::json!({ "profile": {} }));
    let vault = Vault::from_sync(user_key, &cache)?;
    Ok(Session { api, vault, account })
}

pub fn verify_master_password(account: &AccountState, password: &str) -> bool {
    derive_master_key(password, &account.email, &account.kdf)
        .and_then(|mk| mk.decrypt_user_key(&account.protected_user_key))
        .is_ok()
}

pub fn change_master_password(
    api: &ApiClient,
    account: &AccountState,
    user_key: &SymmetricKey,
    current: &str,
    new: &str,
    hint: &str,
) -> Result<String> {
    let old = derive_master_key(current, &account.email, &account.kdf)?;
    old.decrypt_user_key(&account.protected_user_key).map_err(|_| Error::WrongPassword)?;
    let next = derive_master_key(new, &account.email, &account.kdf)?;
    let protected = next.stretch().encrypt_bytes(&user_key.to_bytes())?;
    let hint = hint.trim();
    api.change_password(&serde_json::json!({
        "masterPasswordHash": old.password_hash(current),
        "newMasterPasswordHash": next.password_hash(new),
        "masterPasswordHint": (!hint.is_empty()).then_some(hint),
        "key": protected,
    }))?;
    Ok(protected)
}

pub fn fetch_vault(api: &ApiClient, user_key: SymmetricKey) -> Result<Vault> {
    let sync = api.sync()?;
    Vault::from_sync(user_key, &sync)
}

impl Session {
    pub fn persist(&mut self, store: &Store, synced: bool) -> Result<()> {
        if synced {
            self.account.last_sync = Some(jiff::Timestamp::now().to_string());
            store.save_account(&self.account)?;
        }
        if let Some(refresh) = self.api.refresh_token()
            && store.get_secret("refresh-token").ok().flatten().as_deref() != Some(refresh.as_str())
        {
            store.set_secret("refresh-token", &refresh)?;
        }
        store.save_cache(&self.vault.to_cache())
    }
}

pub fn forget_account(store: &Store, emails: &[&str]) -> Result<()> {
    for email in emails.iter().filter(|e| !e.trim().is_empty()) {
        let _ = store.delete_secret(&remember_secret_name(email));
    }
    store.clear_account()?;
    store.save_headers(&[])
}

pub fn logout(root: &Store, id: &str) -> Result<()> {
    let store = root.account_store(id)?;
    if id.is_empty() {
        return store.clear_account();
    }
    let email = store.load_account().ok().flatten().map(|a| a.email).unwrap_or_default();
    forget_account(&store, &[&email])?;
    root.remove_account_dir(id)
}

pub fn remove_if_unused(root: &Store, id: &str) -> Result<()> {
    if id.is_empty() {
        return Ok(());
    }
    match root.account_store(id)?.load_account() {
        Ok(None) => logout(root, id),
        _ => Ok(()),
    }
}
