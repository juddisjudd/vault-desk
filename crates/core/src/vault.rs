use std::collections::{BTreeMap, HashMap};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::crypto::{EncString, SymmetricKey, decrypt_org_key, decrypt_private_key};
use crate::error::{Error, Result};
use crate::json::str_field;
use crate::passkey::{Passkey, credential_id_bytes};
use crate::policy::Policies;
use crate::sends::SendItem;
use zeroize::Zeroize;

const PASSWORD_HISTORY_LIMIT: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ItemKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
}

#[derive(Clone, Copy, Debug)]
pub struct FieldSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub secret: bool,
    pub multiline: bool,
}

const fn field(key: &'static str, label: &'static str) -> FieldSpec {
    FieldSpec { key, label, secret: false, multiline: false }
}

const fn secret(key: &'static str, label: &'static str) -> FieldSpec {
    FieldSpec { key, label, secret: true, multiline: false }
}

const LOGIN_FIELDS: &[FieldSpec] =
    &[field("username", "Username"), secret("password", "Password"), secret("totp", "Authenticator key (TOTP)")];

const CARD_FIELDS: &[FieldSpec] = &[
    field("cardholderName", "Cardholder name"),
    field("brand", "Brand"),
    secret("number", "Number"),
    field("expMonth", "Expiration month"),
    field("expYear", "Expiration year"),
    secret("code", "Security code"),
];

const IDENTITY_FIELDS: &[FieldSpec] = &[
    field("title", "Title"),
    field("firstName", "First name"),
    field("middleName", "Middle name"),
    field("lastName", "Last name"),
    field("username", "Username"),
    field("company", "Company"),
    field("email", "Email"),
    field("phone", "Phone"),
    field("address1", "Address 1"),
    field("address2", "Address 2"),
    field("address3", "Address 3"),
    field("city", "City / Town"),
    field("state", "State / Province"),
    field("postalCode", "Zip / Postal code"),
    field("country", "Country"),
    secret("ssn", "Social Security number"),
    secret("passportNumber", "Passport number"),
    secret("licenseNumber", "License number"),
];

const SSH_FIELDS: &[FieldSpec] = &[
    FieldSpec { key: "privateKey", label: "Private key", secret: true, multiline: true },
    FieldSpec { key: "publicKey", label: "Public key", secret: false, multiline: true },
    field("keyFingerprint", "Fingerprint"),
];

impl ItemKind {
    pub const ALL: [ItemKind; 5] =
        [ItemKind::Login, ItemKind::Card, ItemKind::Identity, ItemKind::SecureNote, ItemKind::SshKey];

    pub fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::Login,
            2 => Self::SecureNote,
            3 => Self::Card,
            4 => Self::Identity,
            5 => Self::SshKey,
            _ => return None,
        })
    }

    pub fn code(self) -> u8 {
        match self {
            Self::Login => 1,
            Self::SecureNote => 2,
            Self::Card => 3,
            Self::Identity => 4,
            Self::SshKey => 5,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Login => "Login",
            Self::SecureNote => "Secure note",
            Self::Card => "Card",
            Self::Identity => "Identity",
            Self::SshKey => "SSH key",
        }
    }

    pub fn plural(self) -> &'static str {
        match self {
            Self::Login => "Logins",
            Self::SecureNote => "Secure notes",
            Self::Card => "Cards",
            Self::Identity => "Identities",
            Self::SshKey => "SSH keys",
        }
    }

    pub fn section(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SecureNote => "secureNote",
            Self::Card => "card",
            Self::Identity => "identity",
            Self::SshKey => "sshKey",
        }
    }

    pub fn fields(self) -> &'static [FieldSpec] {
        match self {
            Self::Login => LOGIN_FIELDS,
            Self::SecureNote => &[],
            Self::Card => CARD_FIELDS,
            Self::Identity => IDENTITY_FIELDS,
            Self::SshKey => SSH_FIELDS,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UriEntry {
    pub uri: String,
    pub match_type: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustomFieldKind {
    Text,
    Hidden,
    Boolean,
    Linked,
}

impl CustomFieldKind {
    fn from_code(code: u64) -> Self {
        match code {
            1 => Self::Hidden,
            2 => Self::Boolean,
            3 => Self::Linked,
            _ => Self::Text,
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Text => 0,
            Self::Hidden => 1,
            Self::Boolean => 2,
            Self::Linked => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    pub kind: CustomFieldKind,
    pub linked_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub id: String,
    pub file_name: String,
    pub size: u64,
}

pub struct AttachmentUpload {
    pub key: String,
    pub file_name: String,
    pub data: Vec<u8>,
}

impl AttachmentUpload {
    pub fn encrypt(item_key: &SymmetricKey, file_name: &str, data: &[u8]) -> Result<Self> {
        let attachment_key = SymmetricKey::generate();
        Ok(Self {
            key: item_key.encrypt_bytes(&attachment_key.to_bytes())?,
            file_name: item_key.encrypt_str(file_name)?,
            data: attachment_key.encrypt_file(data)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub last_used: String,
}

#[derive(Clone, Debug)]
pub struct VaultItem {
    pub id: String,
    pub kind: ItemKind,
    pub org_id: Option<String>,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub name: String,
    pub notes: String,
    pub favorite: bool,
    pub reprompt: bool,
    pub deleted: bool,
    pub archived_date: Option<String>,
    pub editable: bool,
    pub view_password: bool,
    pub revision_date: String,
    pub values: BTreeMap<String, String>,
    pub uris: Vec<UriEntry>,
    pub fields: Vec<CustomField>,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub attachments: Vec<Attachment>,
    pub passkey_count: usize,
    pub decrypt_failed: bool,
    search_text: String,
}

impl VaultItem {
    pub fn value(&self, key: &str) -> &str {
        self.values.get(key).map(String::as_str).unwrap_or("")
    }

    pub fn subtitle(&self) -> String {
        match self.kind {
            ItemKind::Login => self.value("username").to_string(),
            ItemKind::Card => {
                let number = self.value("number");
                let tail: String = number.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                match (self.value("brand"), tail.is_empty()) {
                    (brand, false) if !brand.is_empty() => format!("{brand}, *{tail}"),
                    (_, false) => format!("*{tail}"),
                    (brand, true) => brand.to_string(),
                }
            }
            ItemKind::Identity => {
                let parts = [self.value("firstName"), self.value("lastName")];
                parts.iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" ")
            }
            ItemKind::SshKey => self.value("keyFingerprint").to_string(),
            ItemKind::SecureNote => self.notes.lines().next().unwrap_or("").chars().take(60).collect(),
        }
    }

    pub fn matches(&self, query_lower: &str) -> bool {
        query_lower.is_empty() || query_lower.split_whitespace().all(|word| self.search_text.contains(word))
    }

    pub fn is_archived(&self) -> bool {
        self.archived_date.is_some()
    }

    pub fn primary_uri(&self) -> Option<&str> {
        self.uris.iter().map(|u| u.uri.as_str()).find(|u| !u.is_empty())
    }

    fn build_search_text(&mut self) {
        let mut text = format!("{} {}", self.name, self.subtitle());
        for uri in &self.uris {
            text.push(' ');
            text.push_str(&uri.uri);
        }
        for spec in self.kind.fields().iter().filter(|s| !s.secret) {
            text.push(' ');
            text.push_str(self.value(spec.key));
        }
        self.search_text = text.to_lowercase();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrgRole {
    Owner,
    Admin,
    User,
    Manager,
    Custom,
}

impl OrgRole {
    fn from_code(code: u64) -> Self {
        match code {
            0 => OrgRole::Owner,
            1 => OrgRole::Admin,
            3 => OrgRole::Manager,
            4 => OrgRole::Custom,
            _ => OrgRole::User,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub role: OrgRole,
    pub can_export: bool,
    pub can_manage_policies: bool,
    pub edit_any_collection: bool,
    pub use_policies: bool,
}

impl Organization {
    fn from_profile(raw: &Value, id: String) -> Self {
        let role = OrgRole::from_code(raw.get("type").and_then(Value::as_u64).unwrap_or(2));
        let admin = matches!(role, OrgRole::Owner | OrgRole::Admin);
        let permission =
            |key: &str| raw.get("permissions").and_then(|p| p.get(key)).and_then(Value::as_bool).unwrap_or(false);
        let use_policies = raw.get("usePolicies").and_then(Value::as_bool).unwrap_or(true);
        Self {
            id,
            name: str_field(raw, "name").unwrap_or_default(),
            role,
            can_export: admin || permission("accessImportExport"),
            can_manage_policies: (admin || permission("managePolicies")) && use_policies,
            edit_any_collection: admin || permission("editAnyCollection"),
            use_policies,
        }
    }

    pub fn is_admin(&self) -> bool {
        matches!(self.role, OrgRole::Owner | OrgRole::Admin)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collection {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub read_only: bool,
    pub manage: bool,
}

impl Collection {
    pub fn can_add_items(&self) -> bool {
        !self.read_only || self.manage
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemDraft {
    pub id: Option<String>,
    pub kind: ItemKind,
    pub name: String,
    pub notes: String,
    pub favorite: bool,
    pub reprompt: bool,
    pub folder_id: Option<String>,
    pub org_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub values: BTreeMap<String, String>,
    pub uris: Vec<UriEntry>,
    pub fields: Vec<CustomField>,
    pub password_history: Vec<PasswordHistoryEntry>,
    pub passkeys: Vec<Passkey>,
}

fn wipe_values(values: &mut BTreeMap<String, String>) {
    values.values_mut().for_each(Zeroize::zeroize);
}

impl Drop for UriEntry {
    fn drop(&mut self) {
        self.uri.zeroize();
    }
}

impl Drop for CustomField {
    fn drop(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

impl Drop for PasswordHistoryEntry {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Drop for VaultItem {
    fn drop(&mut self) {
        self.name.zeroize();
        self.notes.zeroize();
        self.search_text.zeroize();
        wipe_values(&mut self.values);
    }
}

impl Drop for ItemDraft {
    fn drop(&mut self) {
        self.name.zeroize();
        self.notes.zeroize();
        wipe_values(&mut self.values);
    }
}

impl ItemDraft {
    pub fn new(kind: ItemKind) -> Self {
        Self {
            id: None,
            kind,
            name: String::new(),
            notes: String::new(),
            favorite: false,
            reprompt: false,
            folder_id: None,
            org_id: None,
            collection_ids: Vec::new(),
            values: BTreeMap::new(),
            uris: Vec::new(),
            fields: Vec::new(),
            password_history: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    pub fn from_item(item: &VaultItem) -> Self {
        Self {
            id: Some(item.id.clone()),
            kind: item.kind,
            name: item.name.clone(),
            notes: item.notes.clone(),
            favorite: item.favorite,
            reprompt: item.reprompt,
            folder_id: item.folder_id.clone(),
            org_id: item.org_id.clone(),
            collection_ids: item.collection_ids.clone(),
            values: item.values.clone(),
            uris: item.uris.clone(),
            fields: item.fields.clone(),
            password_history: Vec::new(),
            passkeys: Vec::new(),
        }
    }

    pub fn clone_of(item: &VaultItem) -> Self {
        let mut draft = Self::from_item(item);
        draft.id = None;
        draft.name = format!("{} - Clone", item.name);
        draft.password_history = item.password_history.clone();
        draft
    }
}

pub struct Vault {
    user_key: SymmetricKey,
    org_keys: HashMap<String, SymmetricKey>,
    user_id: String,
    pub email: String,
    pub name: String,
    pub folders: Vec<Folder>,
    pub organizations: Vec<Organization>,
    pub collections: Vec<Collection>,
    pub items: Vec<VaultItem>,
    pub sends: Vec<SendItem>,
    pub policies: Policies,
    pub supports_archive: bool,
    raw_profile: Value,
    raw_folders: HashMap<String, Value>,
    raw_collections: Vec<Value>,
    raw_policies: Vec<Value>,
    raw_ciphers: HashMap<String, Value>,
    raw_sends: HashMap<String, Value>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault").field("items", &self.items.len()).finish_non_exhaustive()
    }
}

// A login holds one passkey, as in Bitwarden: a new one replaces it, a known one is updated in place.
fn with_passkey(stored: Option<&Value>, key: &SymmetricKey, passkey: &Passkey) -> Result<Value> {
    let entry = passkey.to_stored(|s| key.encrypt_str(s))?;
    let mut list = stored.and_then(Value::as_array).cloned().unwrap_or_default();
    let same = |raw: &Value| {
        str_field(raw, "credentialId")
            .and_then(|enc| key.decrypt_str(&enc).ok())
            .and_then(|id| credential_id_bytes(&id).ok())
            .is_some_and(|id| id == passkey.credential_id)
    };
    match list.iter().position(same) {
        Some(i) => list[i] = entry,
        None => list = vec![entry],
    }
    Ok(Value::Array(list))
}

fn now_iso() -> String {
    let now = jiff::Timestamp::now();
    now.round(jiff::Unit::Millisecond).unwrap_or(now).to_string()
}

fn sort_by_name<T>(items: &mut [T], name: impl Fn(&T) -> &str) {
    items.sort_by_cached_key(|t| name(t).to_lowercase());
}

impl Vault {
    pub fn from_sync(user_key: SymmetricKey, sync: &Value) -> Result<Self> {
        let profile = sync.get("profile").ok_or_else(|| Error::Protocol("sync response had no profile".into()))?;
        let mut org_keys = HashMap::new();
        let mut organizations = Vec::new();
        let orgs = profile.get("organizations").and_then(Value::as_array).cloned().unwrap_or_default();
        if !orgs.is_empty() {
            match str_field(profile, "privateKey").map(|pk| decrypt_private_key(&user_key, &pk)) {
                Some(Ok(private_key)) => {
                    for org in &orgs {
                        let (Some(id), Some(key)) = (str_field(org, "id"), str_field(org, "key")) else { continue };
                        match decrypt_org_key(&private_key, &key) {
                            Ok(k) => {
                                org_keys.insert(id.clone(), k);
                            }
                            Err(e) => log::warn!("organization {id}: {e}"),
                        }
                        organizations.push(Organization::from_profile(org, id));
                    }
                }
                Some(Err(e)) => log::warn!("private key: {e}"),
                None => log::warn!("account has organizations but no private key"),
            }
        }
        sort_by_name(&mut organizations, |o| &o.name);
        let raw_policies = sync.get("policies").and_then(Value::as_array).cloned().unwrap_or_default();
        let policies = Policies::from_sync(&raw_policies, &organizations);

        let mut vault = Vault {
            user_key,
            org_keys,
            user_id: str_field(profile, "id").unwrap_or_default(),
            email: str_field(profile, "email").unwrap_or_default(),
            name: str_field(profile, "name").unwrap_or_default(),
            folders: Vec::new(),
            organizations,
            collections: Vec::new(),
            items: Vec::new(),
            sends: Vec::new(),
            policies,
            supports_archive: false,
            raw_profile: profile.clone(),
            raw_folders: HashMap::new(),
            raw_collections: sync.get("collections").and_then(Value::as_array).cloned().unwrap_or_default(),
            raw_policies,
            raw_ciphers: HashMap::new(),
            raw_sends: HashMap::new(),
        };

        for folder in sync.get("folders").and_then(Value::as_array).into_iter().flatten() {
            vault.insert_raw_folder(folder);
        }
        sort_by_name(&mut vault.folders, |f| &f.name);
        for col in sync.get("collections").and_then(Value::as_array).into_iter().flatten() {
            let (Some(id), Some(org_id)) = (str_field(col, "id"), str_field(col, "organizationId")) else { continue };
            let name = match (vault.org_keys.get(&org_id), str_field(col, "name")) {
                (Some(key), Some(enc)) => key.decrypt_str(&enc).unwrap_or_else(|_| "[decryption failed]".into()),
                _ => "[locked]".into(),
            };
            let flag = |key: &str| col.get(key).and_then(Value::as_bool).unwrap_or(false);
            let (read_only, manage) = (flag("readOnly"), flag("manage"));
            vault.collections.push(Collection { id, org_id, name, read_only, manage });
        }
        sort_by_name(&mut vault.collections, |c| &c.name);

        for cipher in sync.get("ciphers").and_then(Value::as_array).into_iter().flatten() {
            let Some(id) = str_field(cipher, "id") else { continue };
            if let Some(item) = vault.decrypt_cipher(cipher) {
                vault.supports_archive |= cipher.get("archivedDate").is_some();
                vault.items.push(item);
                vault.raw_ciphers.insert(id, cipher.clone());
            }
        }
        for raw in sync.get("sends").and_then(Value::as_array).into_iter().flatten() {
            vault.insert_raw_send(raw.clone());
        }
        sort_by_name(&mut vault.sends, |s| &s.name);
        sort_by_name(&mut vault.items, |i| &i.name);
        Ok(vault)
    }

    pub fn crypto_clone(&self) -> Self {
        Self {
            user_key: self.user_key.clone(),
            org_keys: self.org_keys.clone(),
            user_id: self.user_id.clone(),
            email: self.email.clone(),
            name: self.name.clone(),
            folders: self.folders.clone(),
            organizations: Vec::new(),
            collections: Vec::new(),
            items: Vec::new(),
            sends: Vec::new(),
            policies: Policies::default(),
            supports_archive: self.supports_archive,
            raw_profile: Value::Null,
            raw_folders: HashMap::new(),
            raw_collections: Vec::new(),
            raw_policies: Vec::new(),
            raw_ciphers: HashMap::new(),
            raw_sends: HashMap::new(),
        }
    }

    pub fn user_key(&self) -> &SymmetricKey {
        &self.user_key
    }

    pub fn item(&self, id: &str) -> Option<&VaultItem> {
        self.items.iter().find(|i| i.id == id)
    }

    pub fn folder_name(&self, id: &str) -> Option<&str> {
        self.folders.iter().find(|f| f.id == id).map(|f| f.name.as_str())
    }

    pub fn org_name(&self, id: &str) -> Option<&str> {
        self.organization(id).map(|o| o.name.as_str())
    }

    pub fn organization(&self, id: &str) -> Option<&Organization> {
        self.organizations.iter().find(|o| o.id == id)
    }

    pub fn password_hint(&self) -> Option<String> {
        str_field(&self.raw_profile, "masterPasswordHint").filter(|h| !h.trim().is_empty())
    }

    pub fn has_org_key(&self, id: &str) -> bool {
        self.org_keys.contains_key(id)
    }

    pub fn writable_collections(&self, org_id: &str) -> Vec<&Collection> {
        let any = self.organization(org_id).is_some_and(|o| o.edit_any_collection);
        self.collections.iter().filter(|c| c.org_id == org_id && (any || c.can_add_items())).collect()
    }

    pub fn item_owners(&self) -> Vec<&Organization> {
        self.organizations
            .iter()
            .filter(|o| self.org_keys.contains_key(&o.id) && !self.writable_collections(&o.id).is_empty())
            .collect()
    }

    fn container_key(&self, org_id: Option<&str>) -> Result<&SymmetricKey> {
        match org_id {
            Some(org) => self.org_keys.get(org).ok_or_else(|| Error::Crypto(format!("no key for organization {org}"))),
            None => Ok(&self.user_key),
        }
    }

    fn cipher_key(&self, raw: &Value) -> Result<SymmetricKey> {
        let org_id = str_field(raw, "organizationId");
        let container = self.container_key(org_id.as_deref())?;
        match str_field(raw, "key") {
            Some(enc) => container.decrypt_key(&enc),
            None => Ok(container.clone()),
        }
    }

    fn decrypt_cipher(&self, raw: &Value) -> Option<VaultItem> {
        let kind = ItemKind::from_code(raw.get("type")?.as_u64()?)?;
        let id = str_field(raw, "id")?;
        let mut failed = false;
        let key = match self.cipher_key(raw) {
            Ok(k) => Some(k),
            Err(e) => {
                log::warn!("cipher {id}: {e}");
                failed = true;
                None
            }
        };
        let mut dec = |v: Option<&Value>| -> String {
            let Some(enc) = v.and_then(Value::as_str).filter(|s| !s.is_empty()) else { return String::new() };
            match key.as_ref().map(|k| k.decrypt_str(enc)) {
                Some(Ok(s)) => s,
                _ => {
                    failed = true;
                    "[decryption failed]".into()
                }
            }
        };

        let name = dec(raw.get("name"));
        let notes = dec(raw.get("notes"));
        let section = raw.get(kind.section());
        let mut values = BTreeMap::new();
        for spec in kind.fields() {
            let v = dec(section.and_then(|s| s.get(spec.key)));
            if !v.is_empty() {
                values.insert(spec.key.to_string(), v);
            }
        }
        let mut uris = Vec::new();
        if kind == ItemKind::Login {
            for u in section.and_then(|s| s.get("uris")).and_then(Value::as_array).into_iter().flatten() {
                let uri = dec(u.get("uri"));
                let match_type = u.get("match").and_then(Value::as_u64).map(|m| m as u8);
                uris.push(UriEntry { uri, match_type });
            }
        }
        let mut fields = Vec::new();
        for f in raw.get("fields").and_then(Value::as_array).into_iter().flatten() {
            fields.push(CustomField {
                name: dec(f.get("name")),
                value: dec(f.get("value")),
                kind: CustomFieldKind::from_code(f.get("type").and_then(Value::as_u64).unwrap_or(0)),
                linked_id: f.get("linkedId").and_then(Value::as_u64),
            });
        }
        let mut password_history = Vec::new();
        for h in raw.get("passwordHistory").and_then(Value::as_array).into_iter().flatten() {
            password_history.push(PasswordHistoryEntry {
                password: dec(h.get("password")),
                last_used: str_field(h, "lastUsedDate").unwrap_or_default(),
            });
        }
        let mut attachments = Vec::new();
        for a in raw.get("attachments").and_then(Value::as_array).into_iter().flatten() {
            let Some(id) = str_field(a, "id") else { continue };
            let size = match a.get("size") {
                Some(Value::String(s)) => s.parse().unwrap_or(0),
                Some(v) => v.as_u64().unwrap_or(0),
                None => 0,
            };
            attachments.push(Attachment { id, file_name: dec(a.get("fileName")), size });
        }
        let passkey_count =
            section.and_then(|s| s.get("fido2Credentials")).and_then(Value::as_array).map_or(0, Vec::len);

        let mut item = VaultItem {
            id,
            kind,
            org_id: str_field(raw, "organizationId"),
            folder_id: str_field(raw, "folderId"),
            collection_ids: raw
                .get("collectionIds")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default(),
            name: if name.is_empty() { "(no name)".into() } else { name },
            notes,
            favorite: raw.get("favorite").and_then(Value::as_bool).unwrap_or(false),
            reprompt: raw.get("reprompt").and_then(Value::as_u64).unwrap_or(0) == 1,
            deleted: raw.get("deletedDate").is_some_and(|v| !v.is_null()),
            archived_date: str_field(raw, "archivedDate"),
            editable: raw.get("edit").and_then(Value::as_bool).unwrap_or(true),
            view_password: raw.get("viewPassword").and_then(Value::as_bool).unwrap_or(true),
            revision_date: str_field(raw, "revisionDate").unwrap_or_default(),
            values,
            uris,
            fields,
            password_history,
            attachments,
            passkey_count,
            decrypt_failed: failed,
            search_text: String::new(),
        };
        item.build_search_text();
        Some(item)
    }

    fn raw_cipher(&self, item_id: &str) -> Result<&Value> {
        self.raw_ciphers.get(item_id).ok_or_else(|| Error::Protocol("This item is no longer in your vault.".into()))
    }

    pub fn attachment_key(&self, item_id: &str, attachment_id: &str) -> Result<SymmetricKey> {
        let raw = self.raw_cipher(item_id)?;
        let cipher_key = self.cipher_key(raw)?;
        let attachment = raw
            .get("attachments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|a| str_field(a, "id").as_deref() == Some(attachment_id))
            .ok_or_else(|| Error::Protocol("This attachment no longer exists. Sync and try again.".into()))?;
        match str_field(attachment, "key") {
            Some(enc) => cipher_key.decrypt_key(&enc),
            None => Ok(cipher_key),
        }
    }

    pub fn item_key(&self, item_id: &str) -> Result<SymmetricKey> {
        let raw = self.raw_cipher(item_id)?;
        if raw.get("data").is_some_and(|d| !d.is_null()) {
            return Err(Error::Crypto(
                "this item uses a newer encryption format that VaultDesk cannot edit yet".into(),
            ));
        }
        self.cipher_key(raw)
    }

    pub fn decrypt_detached(&self, raw: &Value) -> Option<VaultItem> {
        self.decrypt_cipher(raw)
    }

    #[cfg(test)]
    pub(crate) fn add_org_key(&mut self, org_id: &str, key: SymmetricKey) {
        self.org_keys.insert(org_id.into(), key);
    }

    pub fn decrypt_org_listing(
        &self,
        org_id: &str,
        collections: &[Value],
        ciphers: &[Value],
    ) -> Result<(Vec<Collection>, Vec<VaultItem>)> {
        let key = self.container_key(Some(org_id))?;
        let mut cols: Vec<Collection> = collections
            .iter()
            .filter_map(|c| {
                let name = str_field(c, "name")
                    .map(|enc| key.decrypt_str(&enc).unwrap_or_else(|_| "[decryption failed]".into()))
                    .unwrap_or_default();
                Some(Collection {
                    id: str_field(c, "id")?,
                    org_id: org_id.into(),
                    name,
                    read_only: false,
                    manage: false,
                })
            })
            .collect();
        sort_by_name(&mut cols, |c| &c.name);
        let mut items: Vec<VaultItem> = ciphers
            .iter()
            .filter(|c| str_field(c, "organizationId").as_deref() == Some(org_id))
            .filter_map(|c| self.decrypt_cipher(c))
            .collect();
        sort_by_name(&mut items, |i| &i.name);
        Ok((cols, items))
    }

    pub fn upsert_raw_cipher(&mut self, raw: Value) -> Option<String> {
        let id = str_field(&raw, "id")?;
        let item = self.decrypt_cipher(&raw)?;
        self.supports_archive |= raw.get("archivedDate").is_some();
        let needs_sort = match self.items.iter_mut().find(|i| i.id == id) {
            Some(existing) => {
                let changed = existing.name != item.name;
                *existing = item;
                changed
            }
            None => {
                self.items.push(item);
                true
            }
        };
        if needs_sort {
            sort_by_name(&mut self.items, |i| &i.name);
        }
        self.raw_ciphers.insert(id.clone(), raw);
        Some(id)
    }

    pub fn apply_archive(&mut self, id: &str, archived: bool, response: &Value) -> Option<String> {
        let raw = self.raw_ciphers.get_mut(id)?;
        // Bitwarden answers with a partial cipher, so merge instead of replacing to keep folder and favorite.
        if let (Some(target), Some(source)) = (raw.as_object_mut(), response.as_object()) {
            target.extend(source.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        if !archived {
            raw["archivedDate"] = Value::Null;
        } else if raw.get("archivedDate").is_none_or(Value::is_null) {
            raw["archivedDate"] = json!(now_iso());
        }
        let archived_date = str_field(raw, "archivedDate");
        let revision_date = str_field(raw, "revisionDate");
        let has_content = response
            .as_object()
            .is_some_and(|m| CONTENT_FIELDS.iter().any(|k| m.contains_key(*k)) || m.contains_key("key"));
        if !has_content && let Some(item) = self.items.iter_mut().find(|i| i.id == id) {
            self.supports_archive = true;
            item.archived_date = archived_date;
            if let Some(rev) = revision_date {
                item.revision_date = rev;
            }
            return Some(id.to_string());
        }
        let updated = raw.clone();
        self.upsert_raw_cipher(updated)
    }

    pub fn set_deleted(&mut self, id: &str, deleted: bool) {
        if let Some(raw) = self.raw_ciphers.get_mut(id) {
            raw["deletedDate"] = if deleted { Value::String(now_iso()) } else { Value::Null };
        }
        if let Some(item) = self.items.iter_mut().find(|i| i.id == id) {
            item.deleted = deleted;
        }
    }

    pub fn set_folder(&mut self, id: &str, folder_id: Option<&str>) {
        if let Some(raw) = self.raw_ciphers.get_mut(id) {
            raw["folderId"] = folder_id.map_or(Value::Null, |f| Value::String(f.into()));
        }
        if let Some(item) = self.items.iter_mut().find(|i| i.id == id) {
            item.folder_id = folder_id.map(String::from);
        }
    }

    pub fn remove_item(&mut self, id: &str) {
        self.items.retain(|i| i.id != id);
        self.raw_ciphers.remove(id);
    }

    fn insert_raw_folder(&mut self, raw: &Value) {
        let Some(id) = str_field(raw, "id") else { return };
        let name = str_field(raw, "name")
            .map(|enc| self.user_key.decrypt_str(&enc).unwrap_or_else(|_| "[decryption failed]".into()))
            .unwrap_or_default();
        self.raw_folders.insert(id.clone(), raw.clone());
        match self.folders.iter_mut().find(|f| f.id == id) {
            Some(f) => f.name = name,
            None => self.folders.push(Folder { id, name }),
        }
    }

    pub fn upsert_raw_folder(&mut self, raw: &Value) {
        self.insert_raw_folder(raw);
        sort_by_name(&mut self.folders, |f| &f.name);
    }

    pub fn to_cache(&self) -> Value {
        json!({
            "profile": self.raw_profile,
            "folders": self.raw_folders.values().collect::<Vec<_>>(),
            "collections": self.raw_collections,
            "policies": self.raw_policies,
            "ciphers": self.raw_ciphers.values().collect::<Vec<_>>(),
            "sends": self.raw_sends.values().collect::<Vec<_>>(),
        })
    }

    pub fn send(&self, id: &str) -> Option<&SendItem> {
        self.sends.iter().find(|s| s.id == id)
    }

    fn insert_raw_send(&mut self, raw: Value) -> Option<String> {
        let send = match SendItem::decrypt(&raw, &self.user_key) {
            Ok(send) => send,
            Err(e) => {
                log::warn!("skipping a Send: {e}");
                return None;
            }
        };
        let id = send.id.clone();
        self.raw_sends.insert(id.clone(), raw);
        match self.sends.iter_mut().find(|s| s.id == id) {
            Some(existing) => *existing = send,
            None => self.sends.push(send),
        }
        Some(id)
    }

    pub fn upsert_raw_send(&mut self, raw: Value) -> Option<String> {
        let id = self.insert_raw_send(raw)?;
        sort_by_name(&mut self.sends, |s| &s.name);
        Some(id)
    }

    pub fn remove_send(&mut self, id: &str) {
        self.raw_sends.remove(id);
        self.sends.retain(|s| s.id != id);
    }

    pub fn remove_folder(&mut self, id: &str) {
        self.raw_folders.remove(id);
        self.folders.retain(|f| f.id != id);
        for item in self.items.iter_mut().filter(|i| i.folder_id.as_deref() == Some(id)) {
            item.folder_id = None;
        }
        for raw in self.raw_ciphers.values_mut() {
            if raw.get("folderId").and_then(Value::as_str) == Some(id) {
                raw["folderId"] = Value::Null;
            }
        }
    }

    pub fn encrypt_folder_name(&self, name: &str) -> Result<String> {
        self.user_key.encrypt_str(name.trim())
    }

    pub fn build_cipher_request(&self, draft: &ItemDraft) -> Result<Value> {
        self.cipher_request(draft, None)
    }

    pub fn build_passkey_request(&self, draft: &ItemDraft, passkey: &Passkey) -> Result<Value> {
        if draft.kind != ItemKind::Login {
            return Err(Error::Protocol("passkeys can only be saved in a login".into()));
        }
        self.cipher_request(draft, Some(passkey))
    }

    pub fn decrypt_passkeys_from_raw(&self, raw: &Value) -> Vec<Passkey> {
        let Ok(key) = self.cipher_key(raw) else { return Vec::new() };
        let stored = raw.get("login").and_then(|l| l.get("fido2Credentials")).and_then(Value::as_array);
        stored
            .into_iter()
            .flatten()
            .filter_map(|entry| match Passkey::from_stored(entry, |s| key.decrypt_str(s)) {
                Ok(passkey) => Some(passkey),
                Err(e) => {
                    log::warn!("passkey decode failed: {e}");
                    None
                }
            })
            .collect()
    }

    pub fn item_passkeys(&self, item_id: &str) -> Vec<Passkey> {
        self.raw_ciphers.get(item_id).map(|raw| self.decrypt_passkeys_from_raw(raw)).unwrap_or_default()
    }

    pub fn passkeys(&self, rp_id: &str) -> Vec<(String, Passkey)> {
        let mut found = Vec::new();
        for item in self.items.iter().filter(|i| i.kind == ItemKind::Login && i.passkey_count > 0 && !i.deleted) {
            for passkey in self.item_passkeys(&item.id) {
                if passkey.rp_id.eq_ignore_ascii_case(rp_id) {
                    found.push((item.id.clone(), passkey));
                }
            }
        }
        found
    }

    fn cipher_request(&self, draft: &ItemDraft, passkey: Option<&Passkey>) -> Result<Value> {
        let existing = match &draft.id {
            Some(id) => Some(self.raw_ciphers.get(id).ok_or_else(|| Error::Protocol(format!("unknown item {id}")))?),
            None => None,
        };
        let old_item = draft.id.as_deref().and_then(|id| self.item(id));
        if existing.is_some_and(|raw| raw.get("data").is_some_and(|d| !d.is_null())) {
            return Err(Error::Crypto(
                "this item uses a newer encryption format that VaultDesk cannot edit yet".into(),
            ));
        }
        let (key, wrapped_new_key) = match existing {
            Some(raw) => (self.cipher_key(raw)?, None),
            None => {
                let cipher_key = SymmetricKey::generate();
                let wrapped = self.container_key(draft.org_id.as_deref())?.encrypt_bytes(&cipher_key.to_bytes())?;
                (cipher_key, Some(wrapped))
            }
        };
        let enc = |s: &str| -> Result<Value> {
            if s.is_empty() { Ok(Value::Null) } else { Ok(Value::String(key.encrypt_str(s)?)) }
        };

        let mut body: Map<String, Value> = Map::new();
        if let Some(raw) = existing {
            for k in ["organizationId", "key", "archivedDate", "login", "card", "identity", "secureNote", "sshKey"] {
                if let Some(v) = raw.get(k).filter(|v| !v.is_null()) {
                    body.insert(k.into(), v.clone());
                }
            }
            body.insert("lastKnownRevisionDate".into(), raw.get("revisionDate").cloned().unwrap_or(Value::Null));
        }
        if let Some(wrapped) = wrapped_new_key {
            body.insert("key".into(), Value::String(wrapped));
        }
        if !self.user_id.is_empty() {
            body.insert("encryptedFor".into(), Value::String(self.user_id.clone()));
        }
        body.insert("type".into(), json!(draft.kind.code()));
        body.insert("name".into(), enc(draft.name.trim())?);
        body.insert("notes".into(), enc(&draft.notes)?);
        body.insert("favorite".into(), json!(draft.favorite));
        body.insert("reprompt".into(), json!(if draft.reprompt { 1 } else { 0 }));
        body.insert("folderId".into(), draft.folder_id.clone().map_or(Value::Null, Value::String));
        let new_owner = if existing.is_none() { draft.org_id.clone() } else { None };
        body.entry("organizationId").or_insert(new_owner.map_or(Value::Null, Value::String));

        let section_name = draft.kind.section();
        let mut section = body.get(section_name).and_then(Value::as_object).cloned().unwrap_or_default();
        for spec in draft.kind.fields() {
            let value = draft.values.get(spec.key).map(String::as_str).unwrap_or("");
            section.insert(spec.key.into(), enc(value)?);
        }
        match draft.kind {
            ItemKind::Login => {
                section.remove("uri");
                let mut uris = Vec::new();
                for u in draft.uris.iter().filter(|u| !u.uri.trim().is_empty()) {
                    let uri = u.uri.trim();
                    let checksum = B64.encode(Sha256::digest(uri.as_bytes()));
                    uris.push(json!({
                        "uri": key.encrypt_str(uri)?,
                        "uriChecksum": key.encrypt_str(&checksum)?,
                        "match": u.match_type,
                    }));
                }
                section.insert("uris".into(), if uris.is_empty() { Value::Null } else { Value::Array(uris) });
                let old_password = old_item.map(|i| i.value("password").to_string()).unwrap_or_default();
                let new_password = draft.values.get("password").map(String::as_str).unwrap_or("");
                if old_item.is_some() && old_password != new_password {
                    section.insert("passwordRevisionDate".into(), json!(now_iso()));
                }
                if let Some(passkey) = passkey {
                    let list = with_passkey(section.get("fido2Credentials"), &key, passkey)?;
                    section.insert("fido2Credentials".into(), list);
                } else if !draft.passkeys.is_empty() {
                    let list = draft
                        .passkeys
                        .iter()
                        .map(|p| p.to_stored(|s| key.encrypt_str(s)))
                        .collect::<Result<Vec<_>>>()?;
                    section.insert("fido2Credentials".into(), Value::Array(list));
                }
            }
            ItemKind::SecureNote => {
                section.entry("type").or_insert(json!(0));
            }
            _ => {}
        }
        body.insert(section_name.into(), Value::Object(section));

        let mut fields = Vec::new();
        for f in draft.fields.iter().filter(|f| !f.name.trim().is_empty() || !f.value.is_empty()) {
            fields.push(json!({
                "name": enc(f.name.trim())?,
                "value": enc(&f.value)?,
                "type": f.kind.code(),
                "linkedId": f.linked_id,
            }));
        }
        body.insert("fields".into(), if fields.is_empty() { Value::Null } else { Value::Array(fields) });

        let mut history: Vec<Value> = match existing {
            Some(raw) => raw.get("passwordHistory").and_then(Value::as_array).cloned().unwrap_or_default(),
            None => draft
                .password_history
                .iter()
                .map(|h| Ok(json!({ "password": key.encrypt_str(&h.password)?, "lastUsedDate": h.last_used })))
                .collect::<Result<_>>()?,
        };
        if let (ItemKind::Login, Some(old)) = (draft.kind, old_item) {
            let old_password = old.value("password");
            let new_password = draft.values.get("password").map(String::as_str).unwrap_or("");
            if !old_password.is_empty() && old_password != new_password {
                history.insert(0, json!({ "password": key.encrypt_str(old_password)?, "lastUsedDate": now_iso() }));
            }
        }
        history.truncate(PASSWORD_HISTORY_LIMIT);
        body.insert("passwordHistory".into(), if history.is_empty() { Value::Null } else { Value::Array(history) });

        Ok(Value::Object(body))
    }

    pub fn build_share_request(&self, item_id: &str, org_id: &str) -> Result<Value> {
        let raw = self.raw_cipher(item_id)?;
        if raw.get("data").is_some_and(|d| !d.is_null()) {
            return Err(Error::Crypto(
                "this item uses a newer encryption format that VaultDesk cannot move yet".into(),
            ));
        }
        if str_field(raw, "organizationId").is_some() {
            return Err(Error::Protocol("This item already belongs to an organization.".into()));
        }
        let org_key = self.container_key(Some(org_id))?;
        let mut body = Map::new();
        for k in ["id", "type", "folderId", "favorite", "reprompt", "archivedDate"] {
            body.insert(k.into(), raw.get(k).cloned().unwrap_or(Value::Null));
        }
        for k in CONTENT_FIELDS {
            if let Some(v) = raw.get(k).filter(|v| !v.is_null()) {
                body.insert(k.into(), v.clone());
            }
        }
        let item_key = match str_field(raw, "key") {
            Some(enc) => self.user_key.decrypt_key(&enc)?,
            None => {
                let new_key = SymmetricKey::generate();
                for k in CONTENT_FIELDS {
                    if let Some(v) = body.get_mut(k) {
                        rekey(v, &self.user_key, &new_key)?;
                    }
                }
                let mut attachments = Map::new();
                for a in raw.get("attachments").and_then(Value::as_array).into_iter().flatten() {
                    let non_empty = |k: &str| a.get(k).filter(|v| v.as_str().is_some_and(|s| !s.is_empty())).cloned();
                    let (Some(id), Some(mut key), Some(mut file_name)) =
                        (str_field(a, "id"), non_empty("key"), non_empty("fileName"))
                    else {
                        return Err(Error::Unsupported(
                            "A file on this item uses an old format. Download it, delete it from the item, move the item, then attach the file again."
                                .into(),
                        ));
                    };
                    rekey(&mut key, &self.user_key, &new_key)?;
                    rekey(&mut file_name, &self.user_key, &new_key)?;
                    attachments.insert(id, json!({ "fileName": file_name, "key": key }));
                }
                if !attachments.is_empty() {
                    body.insert("attachments2".into(), Value::Object(attachments));
                }
                new_key
            }
        };
        body.insert("key".into(), Value::String(org_key.encrypt_bytes(&item_key.to_bytes())?));
        body.insert("organizationId".into(), Value::String(org_id.into()));
        body.insert("lastKnownRevisionDate".into(), raw.get("revisionDate").cloned().unwrap_or(Value::Null));
        if !self.user_id.is_empty() {
            body.insert("encryptedFor".into(), Value::String(self.user_id.clone()));
        }
        Ok(Value::Object(body))
    }
}

const CONTENT_FIELDS: [&str; 9] =
    ["name", "notes", "login", "card", "identity", "secureNote", "sshKey", "fields", "passwordHistory"];

fn rekey(value: &mut Value, from: &SymmetricKey, to: &SymmetricKey) -> Result<()> {
    match value {
        Value::String(s) => {
            if let Ok(enc) = EncString::parse(s)
                && matches!(enc.kind, 0 | 2)
            {
                *s = to.encrypt_bytes(&zeroize::Zeroizing::new(enc.decrypt_bytes(from)?))?;
            }
        }
        Value::Array(items) => items.iter_mut().try_for_each(|v| rekey(v, from, to))?,
        Value::Object(map) => map.values_mut().try_for_each(|v| rekey(v, from, to))?,
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sync_fixture(key: &SymmetricKey) -> Value {
        let e = |s: &str| key.encrypt_str(s).unwrap();
        json!({
            "profile": { "id": "u1", "email": "a@b.c", "name": "A", "organizations": [] },
            "folders": [ { "id": "f1", "name": e("Work") } ],
            "collections": [],
            "ciphers": [
                {
                    "id": "c1", "type": 1, "name": e("GitHub"), "notes": null, "favorite": true,
                    "folderId": "f1", "organizationId": null, "revisionDate": "2026-01-01T00:00:00Z",
                    "edit": true, "viewPassword": true, "deletedDate": null, "reprompt": 0,
                    "login": { "username": e("octo"), "password": e("old-pass"), "totp": null,
                               "uris": [ { "uri": e("https://github.com"), "match": null } ] },
                    "fields": [ { "name": e("PIN"), "value": e("1234"), "type": 1, "linkedId": null } ],
                    "passwordHistory": null
                },
                { "id": "c2", "type": 3, "name": e("Visa"), "card": { "brand": e("Visa"), "number": e("4111111111111111") } }
            ]
        })
    }

    #[test]
    fn decrypts_sync() {
        let key = SymmetricKey::generate();
        let vault = Vault::from_sync(key.clone(), &sync_fixture(&key)).unwrap();
        assert_eq!(vault.folders[0].name, "Work");
        let gh = vault.item("c1").unwrap();
        assert_eq!(gh.name, "GitHub");
        assert_eq!(gh.value("username"), "octo");
        assert_eq!(gh.primary_uri(), Some("https://github.com"));
        assert_eq!(gh.fields[0].kind, CustomFieldKind::Hidden);
        assert!(gh.matches("git octo"));
        assert!(!gh.matches("old-pass"));
        assert_eq!(vault.item("c2").unwrap().subtitle(), "Visa, *1111");
    }

    #[test]
    fn edit_moves_old_password_to_history() {
        let key = SymmetricKey::generate();
        let vault = Vault::from_sync(key.clone(), &sync_fixture(&key)).unwrap();
        let mut draft = ItemDraft::from_item(vault.item("c1").unwrap());
        draft.values.insert("password".into(), "new-pass".into());
        let body = vault.build_cipher_request(&draft).unwrap();
        assert_eq!(body["lastKnownRevisionDate"], "2026-01-01T00:00:00Z");
        assert_eq!(key.decrypt_str(body["login"]["password"].as_str().unwrap()).unwrap(), "new-pass");
        let hist = body["passwordHistory"].as_array().unwrap();
        assert_eq!(key.decrypt_str(hist[0]["password"].as_str().unwrap()).unwrap(), "old-pass");
        let checksum = key.decrypt_str(body["login"]["uris"][0]["uriChecksum"].as_str().unwrap()).unwrap();
        assert_eq!(checksum, B64.encode(Sha256::digest(b"https://github.com")));
    }

    #[test]
    fn new_item_uses_user_key() {
        let key = SymmetricKey::generate();
        let vault = Vault::from_sync(key.clone(), &sync_fixture(&key)).unwrap();
        let mut draft = ItemDraft::new(ItemKind::SecureNote);
        draft.name = "Note".into();
        draft.notes = "body".into();
        let body = vault.build_cipher_request(&draft).unwrap();
        assert_eq!(body["type"], 2);
        assert_eq!(body["secureNote"]["type"], 0);
        assert_eq!(body["encryptedFor"], "u1");
        let cipher_key = key.decrypt_key(body["key"].as_str().unwrap()).unwrap();
        assert_eq!(cipher_key.decrypt_str(body["notes"].as_str().unwrap()).unwrap(), "body");
        assert!(key.decrypt_str(body["notes"].as_str().unwrap()).is_err());
        assert!(body.get("lastKnownRevisionDate").is_none());

        let mut cache = vault.to_cache();
        let mut created = body.clone();
        created["id"] = json!("c3");
        cache["ciphers"].as_array_mut().unwrap().push(created);
        let reloaded = Vault::from_sync(key.clone(), &cache).unwrap();
        assert_eq!(reloaded.item("c3").unwrap().notes, "body");
    }

    #[test]
    fn reads_archive_state_and_keeps_it_on_edit() {
        let key = SymmetricKey::generate();
        let mut sync = sync_fixture(&key);
        assert!(!Vault::from_sync(key.clone(), &sync).unwrap().supports_archive);

        sync["ciphers"][0]["archivedDate"] = json!("2026-11-30T10:00:00Z");
        sync["ciphers"][1]["archivedDate"] = Value::Null;
        let vault = Vault::from_sync(key.clone(), &sync).unwrap();
        assert!(vault.supports_archive);
        assert!(vault.item("c1").unwrap().is_archived());
        assert!(!vault.item("c2").unwrap().is_archived());

        let body = vault.build_cipher_request(&ItemDraft::from_item(vault.item("c1").unwrap())).unwrap();
        assert_eq!(body["archivedDate"], "2026-11-30T10:00:00Z");
    }

    #[test]
    fn archive_response_keeps_fields_it_leaves_out() {
        let key = SymmetricKey::generate();
        let mut vault = Vault::from_sync(key.clone(), &sync_fixture(&key)).unwrap();
        let partial = json!({ "id": "c1", "revisionDate": "2026-12-01T00:00:00Z" });
        vault.apply_archive("c1", true, &partial).unwrap();
        let item = vault.item("c1").unwrap();
        assert!(item.is_archived());
        assert!(item.favorite);
        assert_eq!(item.folder_id.as_deref(), Some("f1"));
        assert_eq!(item.revision_date, "2026-12-01T00:00:00Z");

        let full = json!({ "id": "c1", "archivedDate": null });
        vault.apply_archive("c1", false, &full).unwrap();
        assert!(!vault.item("c1").unwrap().is_archived());
        assert!(vault.to_cache()["ciphers"].as_array().unwrap().iter().any(|c| c["archivedDate"].is_null()));
    }

    #[test]
    fn logins_store_one_passkey_and_update_it_in_place() {
        let key = SymmetricKey::generate();
        let mut vault = Vault::from_sync(key.clone(), &sync_fixture(&key)).unwrap();
        let save = |vault: &mut Vault, passkey: &Passkey| {
            let draft = ItemDraft::from_item(vault.item("c1").unwrap());
            let mut body = vault.build_passkey_request(&draft, passkey).unwrap();
            body["id"] = json!("c1");
            vault.upsert_raw_cipher(body);
        };
        let mut passkey = Passkey::create("github.com", "GitHub", b"user", "octo", "Octo").unwrap();
        save(&mut vault, &passkey);
        let found = vault.passkeys("GitHub.com");
        assert_eq!((found.len(), found[0].0.as_str()), (1, "c1"));
        assert_eq!(found[0].1.credential_id, passkey.credential_id);
        assert_eq!(vault.item("c1").unwrap().value("password"), "old-pass");
        assert!(vault.passkeys("gitlab.com").is_empty());

        passkey.counter = 3;
        save(&mut vault, &passkey);
        let found = vault.passkeys("github.com");
        assert_eq!((found.len(), found[0].1.counter), (1, 3));

        let other = Passkey::create("github.com", "GitHub", b"user-2", "octo2", "").unwrap();
        save(&mut vault, &other);
        let found = vault.passkeys("github.com");
        assert_eq!((found.len(), found[0].1.user_name.as_str()), (1, "octo2"));

        let card = ItemDraft::from_item(vault.item("c2").unwrap());
        assert!(vault.build_passkey_request(&card, &other).is_err());
    }
    #[test]
    fn clone_is_a_new_item_with_its_own_key() {
        let key = SymmetricKey::generate();
        let mut sync = sync_fixture(&key);
        sync["ciphers"][0]["passwordHistory"] =
            json!([ { "password": key.encrypt_str("older-pass").unwrap(), "lastUsedDate": "2025-01-01T00:00:00Z" } ]);
        sync["ciphers"][0]["login"]["fido2Credentials"] = json!([ { "credentialId": "x" } ]);
        let vault = Vault::from_sync(key.clone(), &sync).unwrap();

        let draft = ItemDraft::clone_of(vault.item("c1").unwrap());
        assert_eq!(draft.id, None);
        assert_eq!(draft.name, "GitHub - Clone");
        let body = vault.build_cipher_request(&draft).unwrap();
        assert!(body.get("lastKnownRevisionDate").is_none());
        assert!(body["login"].get("fido2Credentials").is_none());
        let cipher_key = key.decrypt_key(body["key"].as_str().unwrap()).unwrap();
        assert_eq!(cipher_key.decrypt_str(body["login"]["password"].as_str().unwrap()).unwrap(), "old-pass");
        let history = body["passwordHistory"].as_array().unwrap();
        assert_eq!(cipher_key.decrypt_str(history[0]["password"].as_str().unwrap()).unwrap(), "older-pass");
    }

    #[test]
    fn attachments_round_trip_with_and_without_their_own_key() {
        let key = SymmetricKey::generate();
        let item_key = SymmetricKey::generate();
        let mut sync = sync_fixture(&key);
        sync["ciphers"][0]["key"] = json!(key.encrypt_bytes(&item_key.to_bytes()).unwrap());
        for field in ["name", "login"] {
            sync["ciphers"][0][field] = json!(null);
        }
        let mut vault = Vault::from_sync(key.clone(), &sync).unwrap();

        let upload =
            AttachmentUpload::encrypt(&vault.item_key("c1").unwrap(), "recovery codes.txt", b"one two three").unwrap();
        assert_eq!(item_key.decrypt_str(&upload.file_name).unwrap(), "recovery codes.txt");
        let legacy = item_key.encrypt_file(b"legacy file").unwrap();
        let mut raw = vault.raw_ciphers["c1"].clone();
        raw["attachments"] = json!([
            { "id": "a1", "fileName": upload.file_name, "key": upload.key, "size": "13", "object": "attachment" },
            { "id": "a2", "fileName": item_key.encrypt_str("old.pdf").unwrap(), "key": null, "size": 11 }
        ]);
        vault.upsert_raw_cipher(raw);

        let item = vault.item("c1").unwrap();
        let names: Vec<_> = item.attachments.iter().map(|a| (a.file_name.as_str(), a.size)).collect();
        assert_eq!(names, [("recovery codes.txt", 13), ("old.pdf", 11)]);
        assert_eq!(vault.attachment_key("c1", "a1").unwrap().decrypt_file(&upload.data).unwrap(), b"one two three");
        assert_eq!(vault.attachment_key("c1", "a2").unwrap().decrypt_file(&legacy).unwrap(), b"legacy file");
        assert!(vault.attachment_key("c1", "a3").is_err());
        assert!(vault.attachment_key("c1", "a1").unwrap().decrypt_file(&legacy).is_err());
    }

    #[test]
    fn uri_checksum_matches_sdk_vector() {
        assert_eq!(B64.encode(Sha256::digest(b"https://test.com")), "OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w=");
    }

    fn org_sync(user_key: &SymmetricKey, org_key: &SymmetricKey) -> Value {
        use rsa::pkcs8::EncodePrivateKey;
        let private_key = rsa::PrivateKey::new(&mut rand::rng(), 1024).unwrap();
        let der = private_key.to_pkcs8_der().unwrap();
        let wrapped = private_key
            .to_public_key()
            .oaep_encrypt_with_rng::<sha1::Sha1, _>(&mut rand::rng(), &org_key.to_bytes())
            .unwrap();
        let mut sync = sync_fixture(user_key);
        sync["profile"]["privateKey"] = json!(user_key.encrypt_bytes(der.as_bytes()).unwrap());
        sync["profile"]["organizations"] = json!([{
            "id": "o1", "name": "Team", "key": format!("4.{}", B64.encode(wrapped)), "type": 2, "status": 2,
            "usePolicies": true, "permissions": { "accessImportExport": true }
        }]);
        sync["collections"] = json!([
            { "id": "col1", "organizationId": "o1", "name": org_key.encrypt_str("Shared").unwrap(), "readOnly": false },
            { "id": "col2", "organizationId": "o1", "name": org_key.encrypt_str("Look only").unwrap(), "readOnly": true }
        ]);
        sync["policies"] = json!([{ "organizationId": "o1", "type": 5, "enabled": true, "data": null }]);
        sync
    }

    #[test]
    fn reads_membership_collections_and_policies() {
        let (user_key, org_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let vault = Vault::from_sync(user_key.clone(), &org_sync(&user_key, &org_key)).unwrap();
        let org = vault.organization("o1").unwrap();
        assert_eq!((org.role, org.can_export, org.is_admin()), (OrgRole::User, true, false));
        let writable: Vec<_> = vault.writable_collections("o1").iter().map(|c| c.name.as_str()).collect();
        assert_eq!(writable, ["Shared"]);
        assert_eq!(vault.item_owners().len(), 1);
        assert!(vault.policies.personal_ownership);
        let cached = Vault::from_sync(user_key, &vault.to_cache()).unwrap();
        assert!(cached.policies.personal_ownership);
    }

    #[test]
    fn new_org_item_is_wrapped_with_the_org_key() {
        let (user_key, org_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let vault = Vault::from_sync(user_key.clone(), &org_sync(&user_key, &org_key)).unwrap();
        let mut draft = ItemDraft::new(ItemKind::SecureNote);
        draft.name = "Team wifi".into();
        draft.org_id = Some("o1".into());
        let body = vault.build_cipher_request(&draft).unwrap();
        assert_eq!(body["organizationId"], "o1");
        assert!(user_key.decrypt_key(body["key"].as_str().unwrap()).is_err());
        let item_key = org_key.decrypt_key(body["key"].as_str().unwrap()).unwrap();
        assert_eq!(item_key.decrypt_str(body["name"].as_str().unwrap()).unwrap(), "Team wifi");
    }

    #[test]
    fn moving_an_item_without_its_own_key_rekeys_everything() {
        let (user_key, org_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let mut sync = org_sync(&user_key, &org_key);
        let file_key = SymmetricKey::generate();
        let e = |s: &str| user_key.encrypt_str(s).unwrap();
        sync["ciphers"][0]["passwordHistory"] =
            json!([{ "password": e("older"), "lastUsedDate": "2025-01-01T00:00:00Z" }]);
        sync["ciphers"][0]["attachments"] = json!([{
            "id": "a1", "fileName": e("codes.txt"), "key": user_key.encrypt_bytes(&file_key.to_bytes()).unwrap(), "size": 5
        }]);
        let vault = Vault::from_sync(user_key.clone(), &sync).unwrap();

        let body = vault.build_share_request("c1", "o1").unwrap();
        let item_key = org_key.decrypt_key(body["key"].as_str().unwrap()).unwrap();
        let d = |v: &Value| item_key.decrypt_str(v.as_str().unwrap()).unwrap();
        assert_eq!(d(&body["name"]), "GitHub");
        assert_eq!(d(&body["login"]["password"]), "old-pass");
        assert_eq!(d(&body["login"]["uris"][0]["uri"]), "https://github.com");
        assert_eq!(d(&body["fields"][0]["value"]), "1234");
        assert_eq!(d(&body["passwordHistory"][0]["password"]), "older");
        assert_eq!(body["passwordHistory"][0]["lastUsedDate"], "2025-01-01T00:00:00Z");
        assert_eq!(d(&body["attachments2"]["a1"]["fileName"]), "codes.txt");
        let moved_file_key = item_key.decrypt_key(body["attachments2"]["a1"]["key"].as_str().unwrap()).unwrap();
        assert_eq!(moved_file_key.to_bytes(), file_key.to_bytes());
        assert_eq!((body["organizationId"].as_str(), body["folderId"].as_str()), (Some("o1"), Some("f1")));
        assert_eq!(body["encryptedFor"], "u1");
    }

    #[test]
    fn moving_an_item_with_its_own_key_only_rewraps_it() {
        let (user_key, org_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let mut sync = org_sync(&user_key, &org_key);
        let item_key = SymmetricKey::generate();
        sync["ciphers"][1]["key"] = json!(user_key.encrypt_bytes(&item_key.to_bytes()).unwrap());
        sync["ciphers"][1]["name"] = json!(item_key.encrypt_str("Visa").unwrap());
        sync["ciphers"][1]["card"] = json!({ "number": item_key.encrypt_str("4111").unwrap() });
        let vault = Vault::from_sync(user_key.clone(), &sync).unwrap();

        let body = vault.build_share_request("c2", "o1").unwrap();
        assert_eq!(body["name"], sync["ciphers"][1]["name"]);
        assert_eq!(body["card"], sync["ciphers"][1]["card"]);
        let rewrapped = org_key.decrypt_key(body["key"].as_str().unwrap()).unwrap();
        assert_eq!(rewrapped.to_bytes(), item_key.to_bytes());
        assert!(vault.build_share_request("c2", "nope").is_err());
    }

    #[test]
    fn moving_item_rejects_legacy_null_key_attachment() {
        let (user_key, org_key) = (SymmetricKey::generate(), SymmetricKey::generate());
        let mut sync = org_sync(&user_key, &org_key);
        sync["ciphers"][0]["attachments"] = json!([{
            "id": "a1", "fileName": user_key.encrypt_str("old.txt").unwrap(), "key": null, "size": 5
        }]);
        let vault = Vault::from_sync(user_key, &sync).unwrap();
        assert!(matches!(vault.build_share_request("c1", "o1"), Err(Error::Unsupported(_))));
    }
}
