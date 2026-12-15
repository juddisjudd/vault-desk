use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64URL};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const AAGUID: [u8; 16] =
    [0x5a, 0xf7, 0x6d, 0xf7, 0xe2, 0xc4, 0x4a, 0xe8, 0x9e, 0xd4, 0x73, 0xca, 0x11, 0x09, 0x5c, 0xc6];

const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const ATTESTED_DATA: u8 = 0x40;

#[derive(Clone, PartialEq, Eq)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub counter: u32,
    pub discoverable: bool,
    pub created: String,
    key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkey")
            .field("rp_id", &self.rp_id)
            .field("user_name", &self.user_name)
            .finish_non_exhaustive()
    }
}

pub struct Assertion {
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Passkey {
    pub fn create(
        rp_id: &str,
        rp_name: &str,
        user_handle: &[u8],
        user_name: &str,
        user_display_name: &str,
    ) -> Result<Self> {
        let key = SigningKey::generate_from_rng(&mut rand::rng());
        let der = key.to_pkcs8_der().map_err(|e| Error::Crypto(format!("could not encode the passkey: {e}")))?;
        Ok(Self {
            credential_id: uuid::Uuid::new_v4().as_bytes().to_vec(),
            rp_id: rp_id.to_ascii_lowercase(),
            rp_name: rp_name.into(),
            user_handle: user_handle.to_vec(),
            user_name: user_name.into(),
            user_display_name: user_display_name.into(),
            counter: 0,
            discoverable: true,
            created: jiff::Timestamp::now().to_string(),
            key: Zeroizing::new(der.as_bytes().to_vec()),
        })
    }

    pub fn from_stored(raw: &Value, decrypt: impl Fn(&str) -> Result<String>) -> Result<Self> {
        let field = |name: &str| -> Result<String> {
            match raw.get(name).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                Some(enc) => decrypt(enc),
                None => Ok(String::new()),
            }
        };
        let (algorithm, curve) = (field("keyAlgorithm")?, field("keyCurve")?);
        if algorithm != "ECDSA" || curve != "P-256" {
            return Err(Error::Crypto(format!("unsupported passkey type {algorithm} {curve}")));
        }
        let key = Zeroizing::new(base64url(&field("keyValue")?)?);
        SigningKey::from_pkcs8_der(&key).map_err(|e| Error::Crypto(format!("invalid passkey: {e}")))?;
        Ok(Self {
            credential_id: credential_id_bytes(&field("credentialId")?)?,
            rp_id: field("rpId")?,
            rp_name: field("rpName")?,
            user_handle: base64url(&field("userHandle")?)?,
            user_name: field("userName")?,
            user_display_name: field("userDisplayName")?,
            counter: field("counter")?.parse().unwrap_or(0),
            discoverable: field("discoverable")? != "false",
            created: raw.get("creationDate").and_then(Value::as_str).unwrap_or_default().into(),
            key,
        })
    }

    pub fn to_stored(&self, encrypt: impl Fn(&str) -> Result<String>) -> Result<Value> {
        let enc =
            |s: &str| -> Result<Value> { if s.is_empty() { Ok(Value::Null) } else { Ok(Value::String(encrypt(s)?)) } };
        let mut out = Map::new();
        out.insert("credentialId".into(), enc(&self.credential_id_text())?);
        out.insert("keyType".into(), enc("public-key")?);
        out.insert("keyAlgorithm".into(), enc("ECDSA")?);
        out.insert("keyCurve".into(), enc("P-256")?);
        out.insert("keyValue".into(), enc(&Zeroizing::new(B64URL.encode(&*self.key)))?);
        out.insert("rpId".into(), enc(&self.rp_id)?);
        out.insert("rpName".into(), enc(&self.rp_name)?);
        out.insert("userHandle".into(), enc(&B64URL.encode(&self.user_handle))?);
        out.insert("userName".into(), enc(&self.user_name)?);
        out.insert("userDisplayName".into(), enc(&self.user_display_name)?);
        out.insert("counter".into(), enc(&self.counter.to_string())?);
        out.insert("discoverable".into(), enc(if self.discoverable { "true" } else { "false" })?);
        out.insert("creationDate".into(), Value::String(self.created.clone()));
        Ok(Value::Object(out))
    }

    pub fn from_plain_json(raw: &Value) -> Result<Self> {
        Self::from_stored(raw, |s| Ok(s.to_string()))
    }

    pub fn to_plain_json(&self) -> Value {
        self.to_stored(|s| Ok(s.to_string())).expect("infallible plain passkey serialization")
    }

    pub fn credential_id_text(&self) -> String {
        match uuid::Uuid::from_slice(&self.credential_id) {
            Ok(id) => id.to_string(),
            Err(_) => format!("b64.{}", B64URL.encode(&self.credential_id)),
        }
    }

    pub fn registration_data(&self, user_verified: bool) -> Result<Vec<u8>> {
        let id_len =
            u16::try_from(self.credential_id.len()).map_err(|_| Error::Crypto("credential ID too long".into()))?;
        let mut data = self.authenticator_data(user_verified, ATTESTED_DATA);
        data.extend_from_slice(&AAGUID);
        data.extend_from_slice(&id_len.to_be_bytes());
        data.extend_from_slice(&self.credential_id);
        data.extend_from_slice(&cose_public_key(&self.signing_key()?));
        Ok(data)
    }

    pub fn assert(&mut self, client_data_hash: &[u8], user_verified: bool) -> Result<Assertion> {
        if self.counter > 0 {
            self.counter = self.counter.wrapping_add(1).max(1);
        }
        let authenticator_data = self.authenticator_data(user_verified, 0);
        let mut message = authenticator_data.clone();
        message.extend_from_slice(client_data_hash);
        let signature: Signature = self.signing_key()?.sign(&message);
        Ok(Assertion { authenticator_data, signature: signature.to_der().as_bytes().to_vec() })
    }

    fn authenticator_data(&self, user_verified: bool, extra_flags: u8) -> Vec<u8> {
        let mut flags = USER_PRESENT | BACKUP_ELIGIBLE | BACKED_UP | extra_flags;
        if user_verified {
            flags |= USER_VERIFIED;
        }
        let mut data = Sha256::digest(self.rp_id.to_ascii_lowercase().as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&self.counter.to_be_bytes());
        data
    }

    fn signing_key(&self) -> Result<SigningKey> {
        SigningKey::from_pkcs8_der(&self.key).map_err(|e| Error::Crypto(format!("invalid passkey: {e}")))
    }
}

// A passkey for example.com also serves its subdomains, as WebAuthn allows.
pub fn uri_serves(uri: &str, rp_id: &str) -> bool {
    let rest = uri.split_once("://").map_or(uri, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default().split(':').next().unwrap_or_default();
    let (host, rp_id) = (host.to_ascii_lowercase(), rp_id.to_ascii_lowercase());
    !rp_id.is_empty() && (host == rp_id || host.strip_suffix(&rp_id).is_some_and(|prefix| prefix.ends_with('.')))
}

pub fn credential_id_bytes(text: &str) -> Result<Vec<u8>> {
    match text.strip_prefix("b64.") {
        Some(encoded) => base64url(encoded),
        None => uuid::Uuid::try_parse(text)
            .map(|id| id.as_bytes().to_vec())
            .map_err(|_| Error::Crypto(format!("invalid passkey ID {text}"))),
    }
}

fn base64url(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim().trim_end_matches('=');
    B64URL
        .decode(trimmed)
        .or_else(|_| STANDARD.decode(text.trim()))
        .map_err(|_| Error::Crypto("invalid base64 in a passkey".into()))
}

fn cose_public_key(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_sec1_point(false);
    let xy = &point.as_bytes()[1..];
    let mut out = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    out.extend_from_slice(&xy[..32]);
    out.extend_from_slice(&[0x22, 0x58, 0x20]);
    out.extend_from_slice(&xy[32..]);
    out
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    use super::{AAGUID, Passkey, uri_serves};
    use crate::crypto::SymmetricKey;

    fn stored_roundtrip(passkey: &Passkey) -> (SymmetricKey, Value, Passkey) {
        let key = SymmetricKey::generate();
        let stored = passkey.to_stored(|s| key.encrypt_str(s)).unwrap();
        let back = Passkey::from_stored(&stored, |s| key.decrypt_str(s)).unwrap();
        (key, stored, back)
    }

    #[test]
    fn stored_form_matches_bitwarden_and_round_trips() {
        let passkey = Passkey::create("example.com", "Example", b"user-1", "me@example.com", "Me").unwrap();
        let (_, stored, back) = stored_roundtrip(&passkey);
        assert!(stored["creationDate"].as_str().unwrap().ends_with('Z'));
        assert!(stored["keyValue"].as_str().unwrap().starts_with("2."));
        assert_eq!(back.credential_id, passkey.credential_id);
        assert_eq!(back.credential_id_text().len(), 36);
        assert_eq!((back.rp_id.as_str(), back.user_handle.as_slice()), ("example.com", &b"user-1"[..]));
        assert_eq!((back.counter, back.discoverable), (0, true));
        assert_eq!(back.registration_data(true).unwrap()[37..], passkey.registration_data(true).unwrap()[37..]);
    }

    #[test]
    fn registration_data_carries_the_public_key() {
        let passkey = Passkey::create("example.com", "", b"u", "", "").unwrap();
        let data = passkey.registration_data(false).unwrap();
        assert_eq!(&data[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(data[32], 0x01 | 0x08 | 0x10 | 0x40);
        assert_eq!(&data[33..37], &[0, 0, 0, 0]);
        assert_eq!(&data[37..53], &AAGUID);
        assert_eq!(u16::from_be_bytes([data[53], data[54]]), 16);
        assert_eq!(&data[55..71], passkey.credential_id.as_slice());
        let cose = &data[71..];
        assert_eq!(cose.len(), 77);
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&cose[10..42]);
        sec1.extend_from_slice(&cose[45..77]);
        let public = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        assert_eq!(public, passkey.signing_key().unwrap().verifying_key().clone());
    }

    #[test]
    fn assertion_signature_verifies_and_counter_moves_only_when_used() {
        let mut passkey = Passkey::create("example.com", "", b"u", "", "").unwrap();
        let public = *passkey.signing_key().unwrap().verifying_key();
        let client_data_hash = Sha256::digest(b"client data");
        let assertion = passkey.assert(&client_data_hash, true).unwrap();
        assert_eq!(assertion.authenticator_data.len(), 37);
        assert_eq!(assertion.authenticator_data[32], 0x01 | 0x04 | 0x08 | 0x10);
        let mut message = assertion.authenticator_data.clone();
        message.extend_from_slice(&client_data_hash);
        let signature = Signature::from_der(&assertion.signature).unwrap();
        public.verify(&message, &signature).unwrap();
        assert_eq!(passkey.counter, 0);

        passkey.counter = 5;
        let assertion = passkey.assert(&client_data_hash, false).unwrap();
        assert_eq!(passkey.counter, 6);
        assert_eq!(&assertion.authenticator_data[33..37], &6u32.to_be_bytes());
    }

    #[test]
    fn sites_match_their_own_domain_and_subdomains() {
        assert!(uri_serves("https://github.com/login", "github.com"));
        assert!(uri_serves("https://user@Accounts.GitHub.com:443/x", "github.com"));
        assert!(uri_serves("github.com", "github.com"));
        assert!(!uri_serves("https://notgithub.com", "github.com"));
        assert!(!uri_serves("https://github.com.evil.io", "github.com"));
        assert!(!uri_serves("https://github.com", ""));
    }
    #[test]
    fn reads_imported_ids_and_rejects_other_key_types() {
        let mut passkey = Passkey::create("example.com", "", b"u", "", "").unwrap();
        passkey.credential_id = vec![1, 2, 3];
        assert_eq!(passkey.credential_id_text(), "b64.AQID");
        let (key, mut stored, back) = stored_roundtrip(&passkey);
        assert_eq!(back.credential_id, vec![1, 2, 3]);
        stored["keyAlgorithm"] = Value::String(key.encrypt_str("EdDSA").unwrap());
        stored["keyCurve"] = Value::String(key.encrypt_str("Ed25519").unwrap());
        let error = Passkey::from_stored(&stored, |s| key.decrypt_str(s)).err().unwrap();
        assert!(error.to_string().contains("unsupported passkey type EdDSA Ed25519"));
    }
}
