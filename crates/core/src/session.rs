use crate::api::{ApiClient, DeviceInfo, LoginResponse, ServerInfo, TwoFactorAnswer, TwoFactorKind, TwoFactorProvider};
use crate::crypto::{KdfParams, MasterKey, SymmetricKey, derive_master_key, normalize_email};
use crate::error::{Error, Result};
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

pub struct PendingLogin {
    api: ApiClient,
    email: String,
    kdf: KdfParams,
    master_key: MasterKey,
    password_hash: String,
    pub providers: Vec<TwoFactorProvider>,
}

pub enum LoginStep {
    Done(Box<Session>),
    TwoFactor(Box<PendingLogin>),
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
    let remember = store.get_secret(&remember_secret_name(&email)).ok().flatten();
    match api.login_password(&email, &password_hash, None, remember.as_deref()) {
        Ok(resp) => finish_login(store, api, &email, kdf, &master_key, resp).map(|s| LoginStep::Done(Box::new(s))),
        Err(Error::TwoFactorRequired(providers)) => {
            if remember.is_some() {
                let _ = store.delete_secret(&remember_secret_name(&email));
            }
            let providers: Vec<TwoFactorProvider> =
                providers.into_iter().filter(|p| p.kind != TwoFactorKind::Remember).collect();
            Ok(LoginStep::TwoFactor(Box::new(PendingLogin { api, email, kdf, master_key, password_hash, providers })))
        }
        Err(e) => Err(e),
    }
}

impl PendingLogin {
    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn send_email_code(&self) -> Result<()> {
        self.api.send_email_login(&self.email, &self.password_hash)
    }

    pub fn submit(&self, store: &Store, answer: &TwoFactorAnswer) -> Result<Session> {
        let resp = self.api.login_password(&self.email, &self.password_hash, Some(answer), None)?;
        if let Some(token) = &resp.remember_token {
            let _ = store.set_secret(&remember_secret_name(&self.email), token);
        }
        finish_login(store, self.api.clone(), &self.email, self.kdf, &self.master_key, resp)
    }
}

fn finish_login(
    store: &Store,
    api: ApiClient,
    email: &str,
    kdf: KdfParams,
    master_key: &MasterKey,
    resp: LoginResponse,
) -> Result<Session> {
    let user_key = master_key.decrypt_user_key(&resp.protected_user_key)?;
    store.set_secret("refresh-token", &resp.refresh_token)?;
    let sync = api.sync()?;
    let vault = Vault::from_sync(user_key, &sync)?;
    store.save_cache(&vault.to_cache())?;
    let account = AccountState {
        server_url: api.base_url().to_string(),
        email: email.to_string(),
        kdf: resp.kdf.unwrap_or(kdf),
        protected_user_key: resp.protected_user_key,
        last_sync: Some(jiff::Timestamp::now().to_string()),
        pin: None,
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

pub fn logout(store: &Store) -> Result<()> {
    store.clear_account()
}
