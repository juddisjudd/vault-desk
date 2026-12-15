use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rand::Rng;
use serde_json::{Map, Value, json};

use crate::crypto::{KdfParams, derive_password_key};
use crate::error::{Error, Result};
use crate::importers::{self, host_of};
use crate::json::str_field;
use crate::passkey::Passkey;
use crate::vault::{
    Collection, CustomField, CustomFieldKind, Folder, ItemDraft, ItemKind, PasswordHistoryEntry, UriEntry, Vault,
    VaultItem,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    EncryptedJson,
    Json,
    Csv,
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::EncryptedJson | ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
        }
    }
}

pub struct ImportItem {
    pub draft: ItemDraft,
    pub folder: Option<usize>,
}

pub struct ImportBundle {
    pub source: &'static str,
    pub folders: Vec<String>,
    pub items: Vec<ImportItem>,
    pub skipped: usize,
    pub plain_text: bool,
}

pub enum Parsed {
    Ready(ImportBundle),
    NeedsPassword,
}

pub struct ExportSet {
    org_id: Option<String>,
    folders: Vec<Folder>,
    collections: Vec<Collection>,
    items: Vec<VaultItem>,
    passkeys: HashMap<String, Vec<Passkey>>,
    pub skipped: usize,
}

impl ExportSet {
    pub fn personal(vault: &Vault) -> Self {
        let active: Vec<&VaultItem> = vault.items.iter().filter(|i| i.org_id.is_none() && !i.deleted).collect();
        let skipped = active.iter().filter(|i| i.decrypt_failed).count();
        let items: Vec<VaultItem> = active.into_iter().filter(|i| !i.decrypt_failed).cloned().collect();
        let passkeys = items
            .iter()
            .filter(|i| i.passkey_count > 0)
            .map(|i| (i.id.clone(), vault.item_passkeys(&i.id)))
            .filter(|(_, p)| !p.is_empty())
            .collect();
        Self { org_id: None, folders: vault.folders.clone(), collections: Vec::new(), items, passkeys, skipped }
    }

    pub fn organization(vault: &Vault, org_id: &str, response: &Value) -> Result<Self> {
        let list = |key: &str| -> Vec<Value> {
            let v = response.get(key);
            v.and_then(|v| v.get("data")).or(v).and_then(Value::as_array).cloned().unwrap_or_default()
        };
        let raw_ciphers = list("ciphers");
        let (collections, all_items) = vault.decrypt_org_listing(org_id, &list("collections"), &raw_ciphers)?;
        let active: Vec<VaultItem> = all_items.into_iter().filter(|i| !i.deleted).collect();
        let skipped = active.iter().filter(|i| i.decrypt_failed).count();
        let items: Vec<VaultItem> = active.into_iter().filter(|i| !i.decrypt_failed).collect();
        let passkeys = raw_ciphers
            .iter()
            .filter(|c| str_field(c, "organizationId").as_deref() == Some(org_id))
            .filter_map(|c| {
                let id = str_field(c, "id")?;
                let list = vault.decrypt_passkeys_from_raw(c);
                (!list.is_empty()).then_some((id, list))
            })
            .collect();
        Ok(Self { org_id: Some(org_id.into()), folders: Vec::new(), collections, items, passkeys, skipped })
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

fn opt(s: &str) -> Value {
    if s.is_empty() { Value::Null } else { Value::String(s.to_string()) }
}

fn item_to_json(item: &VaultItem, org_id: Option<&str>, passkeys: &[Passkey]) -> Value {
    let mut obj = Map::new();
    obj.insert("id".into(), json!(item.id));
    obj.insert("organizationId".into(), json!(org_id));
    let folder = if org_id.is_some() { None } else { item.folder_id.clone() };
    obj.insert("folderId".into(), folder.map_or(Value::Null, Value::String));
    obj.insert("type".into(), json!(item.kind.code()));
    obj.insert("reprompt".into(), json!(if item.reprompt { 1 } else { 0 }));
    obj.insert("name".into(), json!(item.name));
    obj.insert("notes".into(), opt(&item.notes));
    obj.insert("favorite".into(), json!(item.favorite));
    let mut section = Map::new();
    for spec in item.kind.fields() {
        section.insert(spec.key.into(), opt(item.value(spec.key)));
    }
    match item.kind {
        ItemKind::Login => {
            let uris: Vec<Value> = item.uris.iter().map(|u| json!({ "match": u.match_type, "uri": u.uri })).collect();
            section.insert("uris".into(), Value::Array(uris));
            let creds: Vec<Value> = passkeys.iter().map(Passkey::to_plain_json).collect();
            section.insert("fido2Credentials".into(), Value::Array(creds));
        }
        ItemKind::SecureNote => {
            section.insert("type".into(), json!(0));
        }
        _ => {}
    }
    obj.insert(item.kind.section().into(), Value::Object(section));
    if !item.fields.is_empty() {
        let fields: Vec<Value> = item
            .fields
            .iter()
            .map(|f| json!({ "name": f.name, "value": f.value, "type": custom_code(f.kind), "linkedId": f.linked_id }))
            .collect();
        obj.insert("fields".into(), Value::Array(fields));
    }
    let history: Vec<Value> =
        item.password_history.iter().map(|h| json!({ "lastUsedDate": h.last_used, "password": h.password })).collect();
    obj.insert("passwordHistory".into(), if history.is_empty() { Value::Null } else { Value::Array(history) });
    obj.insert("revisionDate".into(), opt(&item.revision_date));
    obj.insert("deletedDate".into(), Value::Null);
    obj.insert("collectionIds".into(), if org_id.is_some() { json!(item.collection_ids) } else { Value::Null });
    Value::Object(obj)
}

fn custom_code(kind: CustomFieldKind) -> u8 {
    match kind {
        CustomFieldKind::Text => 0,
        CustomFieldKind::Hidden => 1,
        CustomFieldKind::Boolean => 2,
        CustomFieldKind::Linked => 3,
    }
}

fn custom_kind(code: u64) -> CustomFieldKind {
    match code {
        1 => CustomFieldKind::Hidden,
        2 => CustomFieldKind::Boolean,
        3 => CustomFieldKind::Linked,
        _ => CustomFieldKind::Text,
    }
}

pub fn export_json_value(set: &ExportSet) -> Value {
    let org_id = set.org_id.as_deref();
    let items: Vec<Value> =
        set.items.iter().map(|i| item_to_json(i, org_id, set.passkeys.get(&i.id).map_or(&[], Vec::as_slice))).collect();
    match org_id {
        Some(org_id) => {
            let collections: Vec<Value> = set
                .collections
                .iter()
                .map(|c| json!({ "id": c.id, "organizationId": org_id, "name": c.name, "externalId": null }))
                .collect();
            json!({ "encrypted": false, "collections": collections, "items": items })
        }
        None => {
            let folders: Vec<Value> = set.folders.iter().map(|f| json!({ "id": f.id, "name": f.name })).collect();
            json!({ "encrypted": false, "folders": folders, "items": items })
        }
    }
}

pub fn export_csv(set: &ExportSet) -> Result<String> {
    let mut w = csv::Writer::from_writer(Vec::new());
    let csv_err = |e: csv::Error| Error::Storage(e.to_string());
    let org = set.org_id.is_some();
    let place = if org { "collections" } else { "folder" };
    let mut header = vec![place];
    if !org {
        header.push("favorite");
    }
    header.extend([
        "type",
        "name",
        "notes",
        "fields",
        "reprompt",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ]);
    w.write_record(&header).map_err(csv_err)?;
    for item in set.items.iter().filter(|i| matches!(i.kind, ItemKind::Login | ItemKind::SecureNote)) {
        let place = if org {
            let names = item.collection_ids.iter().filter_map(|id| set.collections.iter().find(|c| &c.id == id));
            names.map(|c| c.name.as_str()).collect::<Vec<_>>().join(",")
        } else {
            let folder = item.folder_id.as_deref().and_then(|id| set.folders.iter().find(|f| f.id == id));
            folder.map(|f| f.name.clone()).unwrap_or_default()
        };
        let fields: Vec<String> = item.fields.iter().map(|f| format!("{}: {}", f.name, f.value)).collect();
        let uris: Vec<&str> = item.uris.iter().map(|u| u.uri.as_str()).collect();
        let login = item.kind == ItemKind::Login;
        let fields = fields.join("\n");
        let uris = uris.join(",");
        let mut record = vec![place.as_str()];
        if !org {
            record.push(if item.favorite { "1" } else { "" });
        }
        record.extend([
            if login { "login" } else { "note" },
            &item.name,
            &item.notes,
            &fields,
            if item.reprompt { "1" } else { "0" },
            &uris,
            if login { item.value("username") } else { "" },
            if login { item.value("password") } else { "" },
            if login { item.value("totp") } else { "" },
        ]);
        w.write_record(&record).map_err(csv_err)?;
    }
    let bytes = w.into_inner().map_err(|e| Error::Storage(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| Error::Storage(e.to_string()))
}

pub fn encrypt_export(plain_json: &str, password: &str, kdf: &KdfParams) -> Result<String> {
    let mut salt = [0u8; 16];
    rand::rng().fill_bytes(&mut salt);
    let salt = B64.encode(salt);
    let key = derive_password_key(password, &salt, kdf)?;
    let file = json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": salt,
        "kdfType": kdf.kdf,
        "kdfIterations": kdf.iterations,
        "kdfMemory": kdf.memory,
        "kdfParallelism": kdf.parallelism,
        "encKeyValidation_DO_NOT_EDIT": key.encrypt_str(&uuid::Uuid::new_v4().to_string())?,
        "data": key.encrypt_str(plain_json)?,
    });
    Ok(serde_json::to_string_pretty(&file)?)
}

pub fn export(set: &ExportSet, format: ExportFormat, file_password: Option<&str>, kdf: &KdfParams) -> Result<String> {
    match format {
        ExportFormat::Csv => export_csv(set),
        ExportFormat::Json => Ok(serde_json::to_string_pretty(&export_json_value(set))?),
        ExportFormat::EncryptedJson => {
            let password = file_password
                .filter(|p| !p.is_empty())
                .ok_or_else(|| Error::Protocol("Choose a password for the encrypted export.".into()))?;
            encrypt_export(&serde_json::to_string(&export_json_value(set))?, password, kdf)
        }
    }
}

fn scalar(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn draft_from_json(item: &Value) -> Option<ItemDraft> {
    let kind = ItemKind::from_code(item.get("type")?.as_u64()?)?;
    let mut d = ItemDraft::new(kind);
    d.name = scalar(item.get("name"));
    if d.name.trim().is_empty() {
        d.name = "(no name)".into();
    }
    d.notes = scalar(item.get("notes"));
    d.favorite = item.get("favorite").and_then(Value::as_bool).unwrap_or(false);
    d.reprompt = item.get("reprompt").and_then(Value::as_u64) == Some(1);
    let section = item.get(kind.section());
    for spec in kind.fields() {
        let v = scalar(section.and_then(|s| s.get(spec.key)));
        if !v.is_empty() {
            d.values.insert(spec.key.into(), v);
        }
    }
    if kind == ItemKind::Login {
        for u in section.and_then(|s| s.get("uris")).and_then(Value::as_array).into_iter().flatten() {
            let uri = scalar(u.get("uri"));
            if !uri.is_empty() {
                d.uris.push(UriEntry { uri, match_type: u.get("match").and_then(Value::as_u64).map(|m| m as u8) });
            }
        }
        for p in section.and_then(|s| s.get("fido2Credentials")).and_then(Value::as_array).into_iter().flatten() {
            if let Ok(passkey) = Passkey::from_plain_json(p) {
                d.passkeys.push(passkey);
            }
        }
    }
    for f in item.get("fields").and_then(Value::as_array).into_iter().flatten() {
        d.fields.push(CustomField {
            name: scalar(f.get("name")),
            value: scalar(f.get("value")),
            kind: custom_kind(f.get("type").and_then(Value::as_u64).unwrap_or(0)),
            linked_id: f.get("linkedId").and_then(Value::as_u64),
        });
    }
    for h in item.get("passwordHistory").and_then(Value::as_array).into_iter().flatten() {
        let password = scalar(h.get("password"));
        if !password.is_empty() {
            d.password_history.push(PasswordHistoryEntry { password, last_used: scalar(h.get("lastUsedDate")) });
        }
    }
    Some(d)
}

fn bundle_from_plain_json(root: &Value) -> ImportBundle {
    let mut folders = Vec::new();
    let mut folder_index: HashMap<String, usize> = HashMap::new();
    for f in root.get("folders").and_then(Value::as_array).into_iter().flatten() {
        let (Some(id), Some(name)) = (str_field(f, "id"), str_field(f, "name")) else { continue };
        folder_index.insert(id, folders.len());
        folders.push(name);
    }
    let mut items = Vec::new();
    let mut skipped = 0;
    for raw in root.get("items").and_then(Value::as_array).into_iter().flatten() {
        match draft_from_json(raw) {
            Some(draft) => {
                let folder = str_field(raw, "folderId").and_then(|id| folder_index.get(&id).copied());
                items.push(ImportItem { draft, folder });
            }
            None => skipped += 1,
        }
    }
    ImportBundle { source: "Bitwarden", folders, items, skipped, plain_text: true }
}

fn bundle_from_account_json(root: &Value, vault: &Vault) -> Result<ImportBundle> {
    let key = vault.user_key();
    let check = str_field(root, "encKeyValidation_DO_NOT_EDIT")
        .ok_or_else(|| Error::Protocol("the export has no key validation value".into()))?;
    if key.decrypt_str(&check).is_err() {
        return Err(Error::Protocol(
            "This export is encrypted for a different account. Export it again with a password instead.".into(),
        ));
    }
    let mut folders = Vec::new();
    let mut folder_index: HashMap<String, usize> = HashMap::new();
    for f in root.get("folders").and_then(Value::as_array).into_iter().flatten() {
        let (Some(id), Some(enc)) = (str_field(f, "id"), str_field(f, "name")) else { continue };
        if let Ok(name) = key.decrypt_str(&enc) {
            folder_index.insert(id, folders.len());
            folders.push(name);
        }
    }
    let mut items = Vec::new();
    let mut skipped = 0;
    for raw in root.get("items").and_then(Value::as_array).into_iter().flatten() {
        match vault.decrypt_detached(raw).filter(|i| !i.decrypt_failed && !i.deleted) {
            Some(item) => {
                let mut draft = ItemDraft::from_item(&item);
                draft.id = None;
                draft.password_history = item.password_history.clone();
                draft.passkeys = vault.decrypt_passkeys_from_raw(raw);
                let folder = item.folder_id.as_ref().and_then(|id| folder_index.get(id).copied());
                items.push(ImportItem { draft, folder });
            }
            None => skipped += 1,
        }
    }
    Ok(ImportBundle { source: "Bitwarden", folders, items, skipped, plain_text: false })
}

fn parse_json(root: Value, password: Option<&str>, vault: &Vault) -> Result<Parsed> {
    let encrypted = root.get("encrypted").and_then(Value::as_bool).unwrap_or(false);
    if !encrypted {
        return Ok(Parsed::Ready(bundle_from_plain_json(&root)));
    }
    if !root.get("passwordProtected").and_then(Value::as_bool).unwrap_or(false) {
        return bundle_from_account_json(&root, vault).map(Parsed::Ready);
    }
    let Some(password) = password.filter(|p| !p.is_empty()) else { return Ok(Parsed::NeedsPassword) };
    let kdf_type = u8::try_from(root.get("kdfType").and_then(Value::as_u64).unwrap_or(0))
        .map_err(|_| Error::Crypto("invalid KDF type in export".into()))?;
    let iterations = u32::try_from(root.get("kdfIterations").and_then(Value::as_u64).unwrap_or(600_000))
        .map_err(|_| Error::Crypto("invalid KDF iterations in export".into()))?;
    let memory = match root.get("kdfMemory").and_then(Value::as_u64) {
        Some(v) => Some(u32::try_from(v).map_err(|_| Error::Crypto("invalid Argon2 memory in export".into()))?),
        None => None,
    };
    let parallelism = match root.get("kdfParallelism").and_then(Value::as_u64) {
        Some(v) => Some(u32::try_from(v).map_err(|_| Error::Crypto("invalid Argon2 parallelism in export".into()))?),
        None => None,
    };
    let kdf = KdfParams { kdf: kdf_type, iterations, memory, parallelism };
    kdf.validate()?;
    let salt = str_field(&root, "salt").ok_or_else(|| Error::Protocol("the export has no salt".into()))?;
    let key = derive_password_key(password, &salt, &kdf)?;
    let check = str_field(&root, "encKeyValidation_DO_NOT_EDIT").unwrap_or_default();
    if key.decrypt_str(&check).is_err() {
        return Err(Error::WrongPassword);
    }
    let data = str_field(&root, "data").ok_or_else(|| Error::Protocol("the export has no data".into()))?;
    let plain: Value = serde_json::from_str(&key.decrypt_str(&data)?)?;
    Ok(Parsed::Ready(ImportBundle { plain_text: false, ..bundle_from_plain_json(&plain) }))
}

fn parse_csv(content: &str) -> Result<ImportBundle> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(content.as_bytes());
    let headers: Vec<String> = reader
        .headers()
        .map_err(|e| Error::Protocol(format!("not a valid CSV file: {e}")))?
        .iter()
        .map(|h| h.trim().to_lowercase())
        .collect();
    let col = |names: &[&str]| headers.iter().position(|h| names.contains(&h.as_str()));
    let c_type = col(&["type"]);
    let c_folder = col(&["folder", "grouping"]);
    let c_fav = col(&["favorite"]);
    let c_name = col(&["name", "title"]);
    let c_notes = col(&["notes", "note", "extra", "comments"]);
    let c_fields = col(&["fields"]);
    let c_reprompt = col(&["reprompt"]);
    let c_url = col(&["login_uri", "url", "website", "uri"]);
    let c_user = col(&["login_username", "username", "user name", "login", "email"]);
    let c_pass = col(&["login_password", "password"]);
    let c_totp = col(&["login_totp", "totp", "otpauth", "otp"]);
    if c_pass.is_none() && c_notes.is_none() {
        return Err(Error::Protocol("This CSV has no password or notes column VaultDesk recognizes.".into()));
    }

    let mut folders: Vec<String> = Vec::new();
    let mut items = Vec::new();
    let mut skipped = 0;
    for record in reader.records() {
        let Ok(record) = record else {
            skipped += 1;
            continue;
        };
        let get = |c: Option<usize>| c.and_then(|i| record.get(i)).unwrap_or("").to_string();
        let kind = match get(c_type).to_lowercase().as_str() {
            "note" | "securenote" => ItemKind::SecureNote,
            "" | "login" => ItemKind::Login,
            _ => {
                skipped += 1;
                continue;
            }
        };
        let mut d = ItemDraft::new(kind);
        let url = get(c_url);
        d.name = get(c_name);
        if d.name.trim().is_empty() {
            d.name = if url.is_empty() { "(no name)".into() } else { host_of(&url) };
        }
        d.notes = get(c_notes);
        d.favorite = matches!(get(c_fav).as_str(), "1" | "true" | "TRUE");
        d.reprompt = get(c_reprompt) == "1";
        if kind == ItemKind::Login {
            for (key, value) in [("username", get(c_user)), ("password", get(c_pass)), ("totp", get(c_totp))] {
                if !value.is_empty() {
                    d.values.insert(key.into(), value);
                }
            }
            for uri in url.split(',').map(str::trim).filter(|u| !u.is_empty()) {
                d.uris.push(UriEntry { uri: uri.to_string(), match_type: None });
            }
        }
        for line in get(c_fields).lines() {
            if let Some((name, value)) = line.split_once(": ") {
                d.fields.push(CustomField {
                    name: name.to_string(),
                    value: value.to_string(),
                    kind: CustomFieldKind::Text,
                    linked_id: None,
                });
            }
        }
        let folder_name = get(c_folder);
        let folder = (!folder_name.trim().is_empty()).then(|| match folders.iter().position(|f| *f == folder_name) {
            Some(i) => i,
            None => {
                folders.push(folder_name.clone());
                folders.len() - 1
            }
        });
        items.push(ImportItem { draft: d, folder });
    }
    Ok(ImportBundle { source: "CSV", folders, items, skipped, plain_text: true })
}

pub fn parse(content: &[u8], password: Option<&str>, vault: &Vault) -> Result<Parsed> {
    if content.starts_with(b"PK\x03\x04") {
        return importers::from_zip(content).map(Parsed::Ready);
    }
    let text = importers::decode_text(content);
    let text = text.trim_start();
    if text.starts_with('{') || text.starts_with('[') {
        let root: Value =
            serde_json::from_str(text).map_err(|e| Error::Protocol(format!("not a valid JSON export: {e}")))?;
        return match importers::from_json(&root) {
            Some(bundle) => bundle.map(Parsed::Ready),
            None => parse_json(root, password, vault),
        };
    }
    if text.starts_with('<') {
        return importers::from_xml(text).map(Parsed::Ready);
    }
    match importers::from_csv(text) {
        Some(bundle) => bundle.map(Parsed::Ready),
        None => parse_csv(text).map(Parsed::Ready),
    }
}

pub fn build_import_request(vault: &Vault, bundle: &ImportBundle) -> Result<Value> {
    let mut folders = Vec::new();
    for name in &bundle.folders {
        let enc = vault.encrypt_folder_name(name)?;
        match vault.folders.iter().find(|f| f.name == *name) {
            Some(existing) => folders.push(json!({ "id": existing.id, "name": enc })),
            None => folders.push(json!({ "name": enc })),
        }
    }
    let mut ciphers = Vec::with_capacity(bundle.items.len());
    let mut relationships = Vec::new();
    for (i, item) in bundle.items.iter().enumerate() {
        let mut draft = item.draft.clone();
        draft.id = None;
        draft.folder_id = None;
        ciphers.push(vault.build_cipher_request(&draft)?);
        if let Some(folder) = item.folder {
            relationships.push(json!({ "key": i, "value": folder }));
        }
    }
    Ok(json!({ "ciphers": ciphers, "folders": folders, "folderRelationships": relationships }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SymmetricKey;

    fn vault() -> (SymmetricKey, Vault) {
        let key = SymmetricKey::generate();
        let e = |s: &str| key.encrypt_str(s).unwrap();
        let sync = json!({
            "profile": { "id": "u1", "email": "a@b.c", "organizations": [] },
            "folders": [ { "id": "f1", "name": e("Work") } ],
            "collections": [],
            "ciphers": [
                { "id": "c1", "type": 1, "name": e("GitHub"), "folderId": "f1", "favorite": true,
                  "login": { "username": e("octo"), "password": e("pw-1"), "uris": [ { "uri": e("https://github.com"), "match": null } ] },
                  "fields": [ { "name": e("PIN"), "value": e("1234"), "type": 1, "linkedId": null } ],
                  "passwordHistory": [ { "password": e("old"), "lastUsedDate": "2026-01-01T00:00:00Z" } ] },
                { "id": "c2", "type": 3, "name": e("Visa"), "card": { "number": e("4111"), "code": e("123") } },
                { "id": "c3", "type": 2, "name": e("Note"), "notes": e("hello"), "secureNote": { "type": 0 } },
                { "id": "c4", "type": 1, "name": e("Gone"), "deletedDate": "2026-01-01T00:00:00Z", "login": {} }
            ]
        });
        let v = Vault::from_sync(key.clone(), &sync).unwrap();
        (key, v)
    }

    fn ready(p: Parsed) -> ImportBundle {
        match p {
            Parsed::Ready(b) => b,
            Parsed::NeedsPassword => panic!("expected a bundle"),
        }
    }

    #[test]
    fn json_roundtrip_keeps_fields_and_skips_trash() {
        let (_, v) = vault();
        let text = export(&ExportSet::personal(&v), ExportFormat::Json, None, &KdfParams::default()).unwrap();
        let bundle = ready(parse(text.as_bytes(), None, &v).unwrap());
        assert_eq!(bundle.items.len(), 3);
        assert_eq!(bundle.folders, vec!["Work".to_string()]);
        let gh = bundle.items.iter().find(|i| i.draft.name == "GitHub").unwrap();
        assert_eq!(gh.folder, Some(0));
        assert_eq!(gh.draft.values["password"], "pw-1");
        assert_eq!(gh.draft.uris[0].uri, "https://github.com");
        assert_eq!(gh.draft.fields[0].kind, CustomFieldKind::Hidden);
        assert_eq!(gh.draft.password_history[0].password, "old");
        let card = bundle.items.iter().find(|i| i.draft.kind == ItemKind::Card).unwrap();
        assert_eq!(card.draft.values["code"], "123");
    }

    #[test]
    fn encrypted_export_needs_the_right_password() {
        let (_, v) = vault();
        let kdf = KdfParams { kdf: KdfParams::PBKDF2, iterations: 5_000, memory: None, parallelism: None };
        let text = export(&ExportSet::personal(&v), ExportFormat::EncryptedJson, Some("file-pw"), &kdf).unwrap();
        assert!(!text.contains("pw-1"));
        assert!(matches!(parse(text.as_bytes(), None, &v).unwrap(), Parsed::NeedsPassword));
        assert!(matches!(parse(text.as_bytes(), Some("nope"), &v), Err(Error::WrongPassword)));
        let bundle = ready(parse(text.as_bytes(), Some("file-pw"), &v).unwrap());
        assert_eq!(bundle.items.len(), 3);
        assert!(!bundle.plain_text);
    }

    #[test]
    fn organization_export_lists_collections_not_folders() {
        let (_, mut v) = vault();
        let org_key = SymmetricKey::generate();
        v.add_org_key("o1", org_key.clone());
        let e = |s: &str| org_key.encrypt_str(s).unwrap();
        let response = json!({
            "collections": [ { "id": "col1", "organizationId": "o1", "name": e("Shared") } ],
            "ciphers": [
                { "id": "x1", "organizationId": "o1", "type": 1, "name": e("Router"), "folderId": "f1",
                  "collectionIds": ["col1"], "login": { "username": e("admin"), "password": e("pw") } },
                { "id": "x2", "organizationId": "o1", "type": 2, "name": e("Old"), "secureNote": { "type": 0 },
                  "deletedDate": "2026-01-01T00:00:00Z" },
                { "id": "x3", "organizationId": "o2", "type": 2, "name": "2.bad|bad|bad", "secureNote": { "type": 0 } }
            ]
        });
        let set = ExportSet::organization(&v, "o1", &response).unwrap();
        assert_eq!(set.len(), 1);
        let json = export_json_value(&set);
        assert!(json.get("folders").is_none());
        assert_eq!(json["collections"][0]["name"], "Shared");
        let item = &json["items"][0];
        assert_eq!((item["organizationId"].as_str(), item["folderId"].as_str()), (Some("o1"), None));
        assert_eq!(item["collectionIds"], json!(["col1"]));
        assert_eq!(item["login"]["password"], "pw");
        let csv = export_csv(&set).unwrap();
        assert!(csv.starts_with("collections,type,name,"));
        assert!(csv.contains("Shared,login,Router,"));
        assert!(ExportSet::organization(&v, "o2", &response).is_err());
    }

    #[test]
    fn bitwarden_csv_roundtrip() {
        let (_, v) = vault();
        let text = export(&ExportSet::personal(&v), ExportFormat::Csv, None, &KdfParams::default()).unwrap();
        let bundle = ready(parse(text.as_bytes(), None, &v).unwrap());
        assert_eq!(bundle.items.len(), 2);
        let gh = bundle.items.iter().find(|i| i.draft.name == "GitHub").unwrap();
        assert_eq!(bundle.folders[gh.folder.unwrap()], "Work");
        assert_eq!(gh.draft.values["username"], "octo");
        assert_eq!(gh.draft.fields[0].name, "PIN");
        assert!(gh.draft.favorite);
    }

    #[test]
    fn browser_csv_import() {
        let (_, v) = vault();
        let chrome = "name,url,username,password,note\nExample,https://www.example.com/login,me,secret,hi\n,https://bank.test,me2,s2,\n";
        let bundle = ready(parse(chrome.as_bytes(), None, &v).unwrap());
        assert_eq!(bundle.items.len(), 2);
        assert_eq!(bundle.items[0].draft.values["password"], "secret");
        assert_eq!(bundle.items[1].draft.name, "bank.test");
        let firefox = "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://a.test,u,p,,,{x},1,2,3\n";
        let bundle = ready(parse(firefox.as_bytes(), None, &v).unwrap());
        assert_eq!(bundle.items[0].draft.name, "a.test");
    }

    #[test]
    fn import_request_reuses_existing_folders() {
        let (key, v) = vault();
        let text = export(&ExportSet::personal(&v), ExportFormat::Json, None, &KdfParams::default()).unwrap();
        let bundle = ready(parse(text.as_bytes(), None, &v).unwrap());
        let req = build_import_request(&v, &bundle).unwrap();
        assert_eq!(req["folders"][0]["id"], "f1");
        assert_eq!(req["ciphers"].as_array().unwrap().len(), 3);
        assert_eq!(req["folderRelationships"][0]["value"], 0);
        assert!(req["ciphers"][0]["encryptedFor"].is_string());
        let cipher_key = key.decrypt_key(req["ciphers"][0]["key"].as_str().unwrap()).unwrap();
        assert!(cipher_key.decrypt_str(req["ciphers"][0]["name"].as_str().unwrap()).is_ok());
    }

    #[test]
    fn account_restricted_export_imports_into_same_account() {
        let (key, v) = vault();
        let cache = v.to_cache();
        let file = json!({
            "encrypted": true,
            "encKeyValidation_DO_NOT_EDIT": key.encrypt_str("check").unwrap(),
            "folders": cache["folders"],
            "items": cache["ciphers"],
        });
        let bundle = ready(parse(file.to_string().as_bytes(), None, &v).unwrap());
        assert_eq!(bundle.items.len(), 3);
        let other = Vault::from_sync(SymmetricKey::generate(), &json!({ "profile": {} })).unwrap();
        assert!(parse(file.to_string().as_bytes(), None, &other).is_err());
    }

    #[test]
    fn passkeys_survive_json_export_and_import() {
        let (key, mut v) = vault();
        let passkey = Passkey::create("github.com", "GitHub", b"u1", "octo", "Octo").unwrap();
        let draft = ItemDraft::from_item(v.item("c1").unwrap());
        let mut body = v.build_passkey_request(&draft, &passkey).unwrap();
        body["id"] = json!("c1");
        v.upsert_raw_cipher(body);

        let exported = export(&ExportSet::personal(&v), ExportFormat::Json, None, &KdfParams::default()).unwrap();
        let bundle = ready(parse(exported.as_bytes(), None, &v).unwrap());
        let gh = bundle.items.iter().find(|i| i.draft.name == "GitHub").unwrap();
        assert_eq!(gh.draft.passkeys.len(), 1);
        assert_eq!(gh.draft.passkeys[0].credential_id, passkey.credential_id);

        let req = build_import_request(&v, &bundle).unwrap();
        let raw_gh = req["ciphers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| {
                let ck = key.decrypt_key(c["key"].as_str().unwrap()).unwrap();
                ck.decrypt_str(c["name"].as_str().unwrap()).ok().as_deref() == Some("GitHub")
            })
            .unwrap();
        assert_eq!(raw_gh["login"]["fido2Credentials"].as_array().unwrap().len(), 1);
    }
}
