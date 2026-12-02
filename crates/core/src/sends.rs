use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use jiff::{SignedDuration, Timestamp};
use rand::Rng;
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::crypto::{EncString, SymmetricKey};
use crate::error::{Error, Result};
use crate::json::str_field;

pub const MAX_LIFETIME_DAYS: i64 = 31;
const SEED_LEN: usize = 16;
const PASSWORD_ITERATIONS: u32 = 100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendKind {
    Text,
    File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendStatus {
    Active,
    Disabled,
    Expired,
    MaxAccessReached,
    PendingDeletion,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendFile {
    pub id: String,
    pub name: String,
    pub size: u64,
}

#[derive(Clone)]
pub struct SendItem {
    pub id: String,
    pub access_id: String,
    pub kind: SendKind,
    pub name: String,
    pub notes: String,
    pub text: String,
    pub hidden: bool,
    pub file: Option<SendFile>,
    pub max_access_count: Option<u32>,
    pub access_count: u32,
    pub has_password: bool,
    pub disabled: bool,
    pub hide_email: bool,
    pub deletion_date: String,
    pub expiration_date: Option<String>,
    pub revision_date: String,
    seed: Vec<u8>,
}

impl std::fmt::Debug for SendItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendItem").field("id", &self.id).field("kind", &self.kind).finish_non_exhaustive()
    }
}

impl Drop for SendItem {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.name.zeroize();
        self.notes.zeroize();
        self.text.zeroize();
    }
}

fn send_key(seed: &[u8]) -> Result<SymmetricKey> {
    let mut out = [0u8; 64];
    Hkdf::<Sha256>::new(Some(b"bitwarden-send"), seed)
        .expand(b"send", &mut out)
        .map_err(|_| Error::Crypto("could not derive the Send key".into()))?;
    let key = SymmetricKey::from_bytes(&out);
    out.zeroize();
    key
}

fn password_hash(password: &str, seed: &[u8]) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), seed, PASSWORD_ITERATIONS, &mut out);
    let hash = B64.encode(out);
    out.zeroize();
    hash
}

// .NET servers reject more than seven fractional digits, and jiff prints nine.
fn api_time(t: Timestamp) -> String {
    t.round(jiff::Unit::Millisecond).unwrap_or(t).to_string()
}

fn parse_time(value: &str) -> Option<Timestamp> {
    value.parse().ok()
}

impl SendItem {
    pub fn decrypt(raw: &Value, user_key: &SymmetricKey) -> Result<Self> {
        let missing = |what: &str| Error::Protocol(format!("a Send has no {what}"));
        let id = str_field(raw, "id").ok_or_else(|| missing("id"))?;
        let seed = EncString::parse(&str_field(raw, "key").ok_or_else(|| missing("key"))?)?.decrypt_bytes(user_key)?;
        let key = send_key(&seed)?;
        let open = |enc: Option<String>| enc.map_or(Ok(String::new()), |e| key.decrypt_str(&e));
        let kind = if raw.get("type").and_then(Value::as_u64) == Some(1) { SendKind::File } else { SendKind::Text };
        let text = raw.get("text").filter(|t| t.is_object());
        let file = match raw.get("file").filter(|f| f.is_object()) {
            Some(f) => Some(SendFile {
                id: str_field(f, "id").unwrap_or_default(),
                name: open(str_field(f, "fileName"))?,
                size: match f.get("size") {
                    Some(Value::String(s)) => s.parse().unwrap_or(0),
                    Some(v) => v.as_u64().unwrap_or(0),
                    None => 0,
                },
            }),
            None => None,
        };
        let count = |field: &str| raw.get(field).and_then(Value::as_u64).map(|n| n.min(u32::MAX as u64) as u32);
        Ok(Self {
            access_id: str_field(raw, "accessId").unwrap_or_default(),
            kind,
            name: open(str_field(raw, "name"))?,
            notes: open(str_field(raw, "notes"))?,
            text: open(text.and_then(|t| str_field(t, "text")))?,
            hidden: text.and_then(|t| t.get("hidden")).and_then(Value::as_bool).unwrap_or(false),
            file,
            max_access_count: count("maxAccessCount"),
            access_count: count("accessCount").unwrap_or(0),
            has_password: str_field(raw, "password").is_some(),
            disabled: raw.get("disabled").and_then(Value::as_bool).unwrap_or(false),
            hide_email: raw.get("hideEmail").and_then(Value::as_bool).unwrap_or(false),
            deletion_date: str_field(raw, "deletionDate").unwrap_or_default(),
            expiration_date: str_field(raw, "expirationDate"),
            revision_date: str_field(raw, "revisionDate").unwrap_or_default(),
            id,
            seed,
        })
    }

    pub fn status(&self, now: Timestamp) -> SendStatus {
        let passed = |date: &str| parse_time(date).is_some_and(|t| t <= now);
        if self.disabled {
            SendStatus::Disabled
        } else if passed(&self.deletion_date) {
            SendStatus::PendingDeletion
        } else if self.expiration_date.as_deref().is_some_and(passed) {
            SendStatus::Expired
        } else if self.max_access_count.is_some_and(|max| self.access_count >= max) {
            SendStatus::MaxAccessReached
        } else {
            SendStatus::Active
        }
    }

    pub fn link(&self, server_url: &str) -> String {
        let prefix = match server_url.trim_end_matches('/') {
            "https://vault.bitwarden.com" => "https://send.bitwarden.com/#".to_string(),
            base => format!("{base}/#/send/"),
        };
        format!("{prefix}{}/{}", self.access_id, URL_SAFE_NO_PAD.encode(&self.seed))
    }

    pub fn matches(&self, query: &str) -> bool {
        query.is_empty()
            || self.name.to_lowercase().contains(query)
            || self.file.as_ref().is_some_and(|f| f.name.to_lowercase().contains(query))
    }
}

#[derive(Clone, Debug)]
pub struct SendDraft {
    pub kind: SendKind,
    pub name: String,
    pub notes: String,
    pub text: String,
    pub hidden: bool,
    pub file_name: String,
    pub max_access_count: Option<u32>,
    pub password: Option<String>,
    pub disabled: bool,
    pub hide_email: bool,
    pub deletion_date: Timestamp,
    pub expiration_date: Option<Timestamp>,
}

pub struct SendUpload {
    pub file_name: String,
    pub data: Vec<u8>,
}

pub struct PreparedSend {
    pub body: Value,
    pub upload: Option<SendUpload>,
}

impl SendDraft {
    pub fn new(kind: SendKind) -> Self {
        Self {
            kind,
            name: String::new(),
            notes: String::new(),
            text: String::new(),
            hidden: false,
            file_name: String::new(),
            max_access_count: None,
            password: None,
            disabled: false,
            hide_email: false,
            deletion_date: Timestamp::now() + SignedDuration::from_hours(24 * 7),
            expiration_date: None,
        }
    }

    pub fn from_send(send: &SendItem) -> Self {
        Self {
            kind: send.kind,
            name: send.name.clone(),
            notes: send.notes.clone(),
            text: send.text.clone(),
            hidden: send.hidden,
            file_name: send.file.as_ref().map(|f| f.name.clone()).unwrap_or_default(),
            max_access_count: send.max_access_count,
            password: None,
            disabled: send.disabled,
            hide_email: send.hide_email,
            deletion_date: parse_time(&send.deletion_date).unwrap_or_else(Timestamp::now),
            expiration_date: send.expiration_date.as_deref().and_then(parse_time),
        }
    }

    pub fn validate(&self, now: Timestamp) -> std::result::Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Give the Send a name.".into());
        }
        if self.kind == SendKind::Text && self.text.is_empty() {
            return Err("Write the text to send.".into());
        }
        if self.deletion_date <= now {
            return Err("The deletion date must be in the future.".into());
        }
        if self.deletion_date > now + SignedDuration::from_hours(24 * MAX_LIFETIME_DAYS) {
            return Err(format!("The deletion date can be at most {MAX_LIFETIME_DAYS} days away."));
        }
        if self.expiration_date.is_some_and(|e| e > self.deletion_date) {
            return Err("The Send cannot expire after its deletion date.".into());
        }
        if self.max_access_count == Some(0) {
            return Err("The access limit must be at least 1.".into());
        }
        Ok(())
    }

    // For a file Send, `file` holds the file's bytes when it is created; an edit never sends the file again.
    pub fn encrypt(
        &self,
        user_key: &SymmetricKey,
        existing: Option<&SendItem>,
        file: Option<&[u8]>,
    ) -> Result<PreparedSend> {
        let seed = match existing {
            Some(send) => send.seed.clone(),
            None => {
                let mut seed = vec![0u8; SEED_LEN];
                rand::rng().fill_bytes(&mut seed);
                seed
            }
        };
        let key = send_key(&seed)?;
        let seal = |text: &str| key.encrypt_str(text);
        let optional = |text: &str| -> Result<Value> {
            if text.is_empty() { Ok(Value::Null) } else { seal(text).map(Value::String) }
        };
        let mut body = json!({
            "type": if self.kind == SendKind::File { 1 } else { 0 },
            "key": user_key.encrypt_bytes(&seed)?,
            "name": seal(self.name.trim())?,
            "notes": optional(&self.notes)?,
            "maxAccessCount": self.max_access_count,
            "deletionDate": api_time(self.deletion_date),
            "expirationDate": self.expiration_date.map(api_time),
            "disabled": self.disabled,
            "hideEmail": self.hide_email,
            "password": self.password.as_deref().filter(|p| !p.is_empty()).map(|p| password_hash(p, &seed)),
            "text": Value::Null,
            "file": Value::Null,
        });
        if let Some(send) = existing {
            body["id"] = Value::String(send.id.clone());
        }
        let mut upload = None;
        match self.kind {
            SendKind::Text => body["text"] = json!({ "text": seal(&self.text)?, "hidden": self.hidden }),
            SendKind::File if existing.is_none() => {
                let data = file.ok_or_else(|| Error::Protocol("a file Send needs a file".into()))?;
                let file_name = seal(&self.file_name)?;
                let data = key.encrypt_file(data)?;
                body["file"] = json!({ "fileName": file_name });
                body["fileLength"] = json!(data.len());
                upload = Some(SendUpload { file_name, data });
            }
            SendKind::File => {}
        }
        Ok(PreparedSend { body, upload })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decrypt_body(body: &Value, user_key: &SymmetricKey, id: &str) -> SendItem {
        let mut raw = body.clone();
        raw["id"] = json!(id);
        raw["accessId"] = json!("access");
        raw["revisionDate"] = json!("2026-12-01T00:00:00Z");
        if raw["file"].is_object() {
            raw["file"]["id"] = json!("file-1");
            raw["file"]["size"] = json!("42");
        }
        SendItem::decrypt(&raw, user_key).unwrap()
    }

    #[test]
    fn text_send_round_trip() {
        let user_key = SymmetricKey::generate();
        let mut draft = SendDraft::new(SendKind::Text);
        draft.name = "Wifi".into();
        draft.text = "correct horse".into();
        draft.hidden = true;
        draft.password = Some("open sesame".into());
        draft.max_access_count = Some(3);
        let prepared = draft.encrypt(&user_key, None, None).unwrap();
        assert!(prepared.upload.is_none());
        let send = decrypt_body(&prepared.body, &user_key, "s1");
        assert_eq!((send.name.as_str(), send.text.as_str(), send.hidden), ("Wifi", "correct horse", true));
        assert_eq!(send.max_access_count, Some(3));
        assert!(send.has_password);
        assert_eq!(send.seed.len(), SEED_LEN);
        assert_eq!(prepared.body["password"], json!(password_hash("open sesame", &send.seed)));

        let mut edit = SendDraft::from_send(&send);
        edit.text = "battery staple".into();
        let again = edit.encrypt(&user_key, Some(&send), None).unwrap();
        assert_eq!(again.body["id"], json!("s1"));
        assert!(again.body["password"].is_null());
        let edited = decrypt_body(&again.body, &user_key, "s1");
        assert_eq!(edited.text, "battery staple");
        assert_eq!(edited.link("https://vault.example.com"), send.link("https://vault.example.com"));
    }

    #[test]
    fn file_send_encrypts_name_and_data() {
        let user_key = SymmetricKey::generate();
        let mut draft = SendDraft::new(SendKind::File);
        draft.name = "Report".into();
        draft.file_name = "report.pdf".into();
        let prepared = draft.encrypt(&user_key, None, Some(b"%PDF-1.7")).unwrap();
        let upload = prepared.upload.unwrap();
        assert_eq!(prepared.body["file"]["fileName"], json!(upload.file_name));
        assert_eq!(prepared.body["fileLength"], json!(upload.data.len()));
        let send = decrypt_body(&prepared.body, &user_key, "s2");
        let file = send.file.clone().unwrap();
        assert_eq!((file.name.as_str(), file.size), ("report.pdf", 42));
        assert_eq!(send_key(&send.seed).unwrap().decrypt_file(&upload.data).unwrap(), b"%PDF-1.7");
        let edit = SendDraft::from_send(&send).encrypt(&user_key, Some(&send), None).unwrap();
        assert!(edit.upload.is_none() && edit.body["file"].is_null());
    }

    #[test]
    fn links_status_and_limits() {
        let user_key = SymmetricKey::generate();
        let mut draft = SendDraft::new(SendKind::Text);
        draft.name = "n".into();
        draft.text = "t".into();
        let mut send = decrypt_body(&draft.encrypt(&user_key, None, None).unwrap().body, &user_key, "s3");
        let key = URL_SAFE_NO_PAD.encode(&send.seed);
        assert_eq!(send.link("https://vault.example.com/"), format!("https://vault.example.com/#/send/access/{key}"));
        assert_eq!(send.link("https://vault.bitwarden.com"), format!("https://send.bitwarden.com/#access/{key}"));

        let now = Timestamp::now();
        assert_eq!(send.status(now), SendStatus::Active);
        send.max_access_count = Some(2);
        send.access_count = 2;
        assert_eq!(send.status(now), SendStatus::MaxAccessReached);
        send.expiration_date = Some((now - SignedDuration::from_secs(60)).to_string());
        assert_eq!(send.status(now), SendStatus::Expired);
        send.disabled = true;
        assert_eq!(send.status(now), SendStatus::Disabled);

        assert!(draft.validate(now).is_ok());
        draft.deletion_date = now + SignedDuration::from_hours(24 * 32);
        assert!(draft.validate(now).is_err());
        draft.deletion_date = now + SignedDuration::from_hours(24);
        draft.expiration_date = Some(now + SignedDuration::from_hours(48));
        assert!(draft.validate(now).is_err());
    }

    // Vectors from the Bitwarden SDK's derive_shareable_key tests; send_key is the same scheme with name and info "send".
    #[test]
    fn shareable_key_derivation_matches_bitwarden() {
        let derive = |seed: &[u8], info: &[u8]| {
            let mut out = [0u8; 64];
            Hkdf::<Sha256>::new(Some(b"bitwarden-test_key"), seed).expand(info, &mut out).unwrap();
            B64.encode(out)
        };
        assert_eq!(
            derive(b"&/$%F1a895g67HlX", b""),
            "4PV6+PcmF2w7YHRatvyMcVQtI7zvCyssv/wFWmzjiH6Iv9altjmDkuBD1aagLVaLezbthbSe+ktR+U6qswxNnQ=="
        );
        assert_eq!(
            derive(b"67t9b5g67$%Dh89n", b"test"),
            "F9jVQmrACGx9VUPjuzfMYDjr726JtL300Y3Yg+VYUnVQtQ1s8oImJ5xtp1KALC9h2nav04++1LDW4iFD+infng=="
        );
    }
}
