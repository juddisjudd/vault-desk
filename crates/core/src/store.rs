use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::api::Header;
use crate::crypto::KdfParams;
use crate::error::{Error, Result};
use crate::generator::{PassphraseOptions, PasswordKind, PasswordOptions, UsernameOptions};
use crate::icons::IconCache;
use crate::quick_unlock::{HELLO_SECRET, PIN_SECRET, PinSetup};

const KEYRING_SERVICE: &str = "VaultDesk";
const SETTINGS_FILE: &str = "settings.json";
const ACCOUNT_FILE: &str = "account.json";
const CACHE_FILE: &str = "vault-cache.json";
const ACCOUNTS_DIR: &str = "accounts";
pub const MAX_ACCOUNTS: usize = 5;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemePreference {
    System,
    Light,
    #[default]
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshPrompt {
    #[default]
    Always,
    UntilLocked,
    Never,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutotypeShortcut {
    #[default]
    CtrlShiftB,
    CtrlAltA,
    CtrlShiftY,
}

impl AutotypeShortcut {
    pub fn label(self) -> &'static str {
        match self {
            Self::CtrlShiftB => "Ctrl+Shift+B",
            Self::CtrlAltA => "Ctrl+Alt+A",
            Self::CtrlShiftY => "Ctrl+Shift+Y",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub server_url: String,
    pub email: String,
    pub sso_identifier: String,
    pub device_id: String,
    pub auto_lock_minutes: u32,
    pub lock_with_system: bool,
    pub clipboard_clear_seconds: u32,
    pub allow_screen_capture: bool,
    pub theme: ThemePreference,
    pub palette: String,
    pub generator: PasswordOptions,
    pub password_kind: PasswordKind,
    pub passphrase: PassphraseOptions,
    pub username_generator: UsernameOptions,
    pub tray_icon: bool,
    pub close_to_tray: bool,
    pub start_hidden: bool,
    pub always_on_top: bool,
    pub minimize_on_copy: bool,
    pub show_icons: bool,
    pub check_for_updates: bool,
    pub ssh_agent: bool,
    pub ssh_prompt: SshPrompt,
    pub passkeys: bool,
    pub autotype: bool,
    pub autotype_shortcut: AutotypeShortcut,
    pub autotype_enter: bool,
    pub active_account: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            email: String::new(),
            sso_identifier: String::new(),
            device_id: uuid::Uuid::new_v4().to_string(),
            auto_lock_minutes: 15,
            lock_with_system: true,
            clipboard_clear_seconds: 30,
            allow_screen_capture: false,
            theme: ThemePreference::Dark,
            palette: String::new(),
            generator: PasswordOptions::default(),
            password_kind: PasswordKind::default(),
            passphrase: PassphraseOptions::default(),
            username_generator: UsernameOptions::default(),
            tray_icon: true,
            close_to_tray: false,
            start_hidden: false,
            always_on_top: false,
            minimize_on_copy: false,
            show_icons: true,
            check_for_updates: true,
            ssh_agent: false,
            ssh_prompt: SshPrompt::default(),
            passkeys: false,
            autotype: false,
            autotype_shortcut: AutotypeShortcut::default(),
            autotype_enter: false,
            active_account: String::new(),
        }
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountState {
    pub server_url: String,
    pub email: String,
    pub kdf: KdfParams,
    pub protected_user_key: String,
    pub last_sync: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<PinSetup>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pin_failures: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedAccount {
    pub id: String,
    pub email: String,
    pub server_url: String,
}

fn valid_account_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.chars().all(|c| c.is_ascii_alphanumeric())
}

#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
    service: String,
}

fn ensure_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        file.write_all(bytes)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}

impl Store {
    pub fn open_default() -> Result<Self> {
        Self::open_profile(None)
    }

    pub fn open_profile(profile: Option<&str>) -> Result<Self> {
        let base = dirs::data_dir().ok_or_else(|| Error::Storage("no application data folder".into()))?;
        let name = match profile {
            Some(p) => format!("{KEYRING_SERVICE}-{p}"),
            None => KEYRING_SERVICE.to_string(),
        };
        let mut store = Self::open(base.join(&name))?;
        store.service = name;
        Ok(store)
    }

    pub fn open(dir: PathBuf) -> Result<Self> {
        ensure_dir(&dir)?;
        Ok(Self { dir, service: KEYRING_SERVICE.to_string() })
    }

    pub fn account_store(&self, id: &str) -> Result<Store> {
        if id.is_empty() {
            return Ok(self.clone());
        }
        if !valid_account_id(id) {
            return Err(Error::Storage(format!("invalid account id {id:?}")));
        }
        let dir = self.dir.join(ACCOUNTS_DIR).join(id);
        ensure_dir(&dir)?;
        Ok(Store { dir, service: format!("{}.{id}", self.service) })
    }

    pub fn account_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = std::fs::read_dir(self.dir.join(ACCOUNTS_DIR))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|id| valid_account_id(id))
            .collect();
        ids.sort();
        ids.insert(0, String::new());
        ids
    }

    pub fn saved_accounts(&self) -> Vec<SavedAccount> {
        let mut accounts: Vec<SavedAccount> = self
            .account_ids()
            .into_iter()
            .filter_map(|id| {
                let account = self.account_store(&id).ok()?.load_account().ok().flatten()?;
                Some(SavedAccount { id, email: account.email, server_url: account.server_url })
            })
            .collect();
        accounts.sort_by(|a, b| (a.email.to_lowercase(), &a.server_url).cmp(&(b.email.to_lowercase(), &b.server_url)));
        accounts
    }

    pub fn free_account_id(&self) -> String {
        if self.load_account().ok().flatten().is_none() {
            return String::new();
        }
        loop {
            let id = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
            if !self.dir.join(ACCOUNTS_DIR).join(&id).exists() {
                return id;
            }
        }
    }

    pub fn remove_account_dir(&self, id: &str) -> Result<()> {
        if !valid_account_id(id) {
            return Ok(());
        }
        match std::fs::remove_dir_all(self.dir.join(ACCOUNTS_DIR).join(id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn secret_entry(&self, name: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, name).map_err(|e| Error::Storage(format!("credential store: {e}")))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    fn read_json<T: DeserializeOwned>(&self, file: &str) -> Result<Option<T>> {
        let path = self.dir.join(file);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes).map_err(|e| Error::Storage(format!("{file}: {e}")))?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn write_json<T: Serialize>(&self, file: &str, value: &T) -> Result<()> {
        let path = self.dir.join(file);
        let tmp = self.dir.join(format!("{file}.{}.tmp", uuid::Uuid::new_v4().simple()));
        let bytes = serde_json::to_vec(value)?;
        if let Err(e) = write_private(&tmp, &bytes).and_then(|()| std::fs::rename(&tmp, &path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    fn remove(&self, file: &str) -> Result<()> {
        match std::fs::remove_file(self.dir.join(file)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub fn load_settings(&self) -> Settings {
        match self.read_json::<Settings>(SETTINGS_FILE) {
            Ok(Some(settings)) => settings,
            Ok(None) => {
                let settings = Settings::default();
                let _ = self.save_settings(&settings);
                settings
            }
            Err(e) => {
                log::error!("loading {SETTINGS_FILE}: {e}");
                Settings::default()
            }
        }
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<()> {
        self.write_json(SETTINGS_FILE, settings)
    }

    pub fn load_account(&self) -> Result<Option<AccountState>> {
        self.read_json(ACCOUNT_FILE)
    }

    pub fn save_account(&self, account: &AccountState) -> Result<()> {
        self.write_json(ACCOUNT_FILE, account)
    }

    pub fn load_cache(&self) -> Result<Option<Value>> {
        self.read_json(CACHE_FILE)
    }

    pub fn save_cache(&self, cache: &Value) -> Result<()> {
        self.write_json(CACHE_FILE, cache)
    }

    pub fn icon_cache(&self) -> IconCache {
        IconCache::new(self.dir.join("icons"))
    }

    pub fn clear_account(&self) -> Result<()> {
        let mut first_err = None;
        let mut record = |res: Result<()>| {
            if let Err(e) = res
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        };
        record(self.delete_secret(PIN_SECRET));
        record(self.delete_secret(HELLO_SECRET));
        record(self.delete_secret("refresh-token"));
        record(self.remove(ACCOUNT_FILE));
        record(self.remove(CACHE_FILE));
        record(self.icon_cache().clear().map_err(Error::from));
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub fn get_secret(&self, name: &str) -> Result<Option<String>> {
        match self.secret_entry(name)?.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(Error::Storage(format!("credential store: {e}"))),
        }
    }

    pub fn set_secret(&self, name: &str, value: &str) -> Result<()> {
        self.secret_entry(name)?.set_password(value).map_err(|e| Error::Storage(format!("credential store: {e}")))
    }

    pub fn delete_secret(&self, name: &str) -> Result<()> {
        match self.secret_entry(name)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(Error::Storage(format!("credential store: {e}"))),
        }
    }

    pub fn load_headers(&self) -> Vec<Header> {
        self.get_secret("server-headers").ok().flatten().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save_headers(&self, headers: &[Header]) -> Result<()> {
        let headers: Vec<&Header> = headers.iter().filter(|h| !h.name.trim().is_empty()).collect();
        if headers.is_empty() {
            self.delete_secret("server-headers")
        } else {
            self.set_secret("server-headers", &serde_json::to_string(&headers)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_roundtrip_and_defaults() {
        let dir = std::env::temp_dir().join(format!("vaultdesk-test-{}", uuid::Uuid::new_v4()));
        let store = Store::open(dir.clone()).unwrap();
        let mut s = store.load_settings();
        assert_eq!(s.auto_lock_minutes, 15);
        assert!(!s.device_id.is_empty());
        let device_id = s.device_id.clone();
        s.server_url = "https://vault.example.com".into();
        store.save_settings(&s).unwrap();
        let loaded = store.load_settings();
        assert_eq!(loaded.server_url, "https://vault.example.com");
        assert_eq!(loaded.device_id, device_id);
        assert!(store.load_account().unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    // Writes to the real credential store of the user who runs it, so it only runs on request.
    #[test]
    #[ignore]
    fn secrets_roundtrip_through_the_system_credential_store() {
        let dir = std::env::temp_dir().join(format!("vaultdesk-test-{}", uuid::Uuid::new_v4()));
        let mut store = Store::open(dir.clone()).unwrap();
        store.service = format!("VaultDesk-test-{}", uuid::Uuid::new_v4());
        assert_eq!(store.get_secret("token").unwrap(), None);
        store.set_secret("token", "first").unwrap();
        store.set_secret("token", "second").unwrap();
        assert_eq!(store.get_secret("token").unwrap().as_deref(), Some("second"));
        store.delete_secret("token").unwrap();
        assert_eq!(store.get_secret("token").unwrap(), None);
        store.delete_secret("token").unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn keeps_each_account_in_its_own_slot() {
        let dir = std::env::temp_dir().join(format!("vaultdesk-test-{}", uuid::Uuid::new_v4()));
        let root = Store::open(dir.clone()).unwrap();
        let account = |email: &str| AccountState {
            server_url: "https://vault.example.com".into(),
            email: email.into(),
            kdf: KdfParams { kdf: 0, iterations: 600_000, memory: None, parallelism: None },
            protected_user_key: "2.x".into(),
            last_sync: None,
            pin: None,
            pin_failures: 0,
        };
        assert_eq!(root.free_account_id(), "");
        root.save_account(&account("zoe@example.com")).unwrap();
        let id = root.free_account_id();
        assert_eq!(id.len(), 8);
        let second = root.account_store(&id).unwrap();
        assert_eq!(second.service(), format!("VaultDesk.{id}"));
        second.save_account(&account("adam@example.com")).unwrap();
        let empty = root.free_account_id();
        root.account_store(&empty).unwrap();
        let saved = root.saved_accounts();
        assert_eq!(saved.iter().map(|a| a.email.as_str()).collect::<Vec<_>>(), ["adam@example.com", "zoe@example.com"]);
        assert_eq!(saved[0].id, id);
        assert_eq!(saved[1].id, "");
        assert!(root.account_store("../escape").is_err());
        root.remove_account_dir(&id).unwrap();
        assert_eq!(root.saved_accounts().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn older_settings_files_get_safe_defaults() {
        let s: Settings = serde_json::from_str(r#"{ "auto_lock_minutes": 5, "tray_icon": false }"#).unwrap();
        assert_eq!(s.auto_lock_minutes, 5);
        assert!(s.lock_with_system);
        assert!(!s.allow_screen_capture);
        assert!(!s.always_on_top);
        assert!(!s.minimize_on_copy);
        assert_eq!(s.password_kind, PasswordKind::Password);
        assert_eq!(s.passphrase.words, 6);
    }
}
