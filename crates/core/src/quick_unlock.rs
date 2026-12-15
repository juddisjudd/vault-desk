use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{EncString, SymmetricKey, derive_master_key, stretch_secret};
use crate::error::{Error, Result};
use crate::store::{AccountState, Store};

pub const MIN_PIN_LENGTH: usize = 4;
pub const MAX_PIN_ATTEMPTS: u32 = 5;
pub(crate) const PIN_SECRET: &str = "pin-user-key";
pub(crate) const HELLO_SECRET: &str = "hello-unlock";
const HELLO_CONTEXT: &[u8] = b"VaultDesk Windows Hello unlock v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinSetup {
    pub protected_pin: String,
    pub ask_on_start: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloUnlock {
    pub challenge: String,
    pub wrapped_key: String,
}

pub fn pin_setup(user_key: &SymmetricKey, pin: &str, ask_on_start: bool) -> Result<PinSetup> {
    Ok(PinSetup { protected_pin: user_key.encrypt_str(pin)?, ask_on_start })
}

pub fn wrap_with_pin(user_key: &SymmetricKey, pin: &str, account: &AccountState) -> Result<String> {
    derive_master_key(pin, &account.email, &account.kdf)?.stretch().encrypt_bytes(&user_key.to_bytes())
}

pub fn rewrap_saved_pin(user_key: &SymmetricKey, account: &AccountState) -> Result<Option<String>> {
    let Some(setup) = &account.pin else { return Ok(None) };
    let pin = Zeroizing::new(user_key.decrypt_str(&setup.protected_pin)?);
    wrap_with_pin(user_key, &pin, account).map(Some)
}

pub fn unwrap_with_pin(pin: &str, account: &AccountState, wrapped: &str) -> Result<SymmetricKey> {
    match derive_master_key(pin, &account.email, &account.kdf)?.decrypt_user_key(wrapped) {
        Err(Error::MacMismatch | Error::Crypto(_)) => Err(Error::WrongPassword),
        other => other,
    }
}

pub fn new_hello_challenge() -> Vec<u8> {
    let mut challenge = vec![0u8; 32];
    rand::rng().fill_bytes(&mut challenge);
    challenge
}

fn hello_key(signature: &[u8]) -> SymmetricKey {
    let mut digest: [u8; 32] = Sha256::new().chain_update(HELLO_CONTEXT).chain_update(signature).finalize().into();
    let key = stretch_secret(digest);
    digest.zeroize();
    key
}

impl HelloUnlock {
    pub fn new(user_key: &SymmetricKey, challenge: &[u8], signature: &[u8]) -> Result<Self> {
        Ok(Self {
            challenge: B64.encode(challenge),
            wrapped_key: hello_key(signature).encrypt_bytes(&user_key.to_bytes())?,
        })
    }

    pub fn challenge(&self) -> Result<Vec<u8>> {
        B64.decode(&self.challenge).map_err(|_| Error::Protocol("the saved Windows Hello data is damaged".into()))
    }

    pub fn unwrap(&self, signature: &[u8]) -> Result<SymmetricKey> {
        let bytes = Zeroizing::new(EncString::parse(&self.wrapped_key)?.decrypt_bytes(&hello_key(signature))?);
        SymmetricKey::from_bytes(&bytes)
    }
}

impl Store {
    pub fn pin_key(&self) -> Option<String> {
        self.get_secret(PIN_SECRET).ok().flatten()
    }

    pub fn save_pin_key(&self, wrapped: Option<&str>) -> Result<()> {
        match wrapped {
            Some(w) => self.set_secret(PIN_SECRET, w),
            None => self.delete_secret(PIN_SECRET),
        }
    }

    pub fn hello_unlock(&self) -> Option<HelloUnlock> {
        self.get_secret(HELLO_SECRET).ok().flatten().and_then(|s| serde_json::from_str(&s).ok())
    }

    pub fn save_hello_unlock(&self, hello: Option<&HelloUnlock>) -> Result<()> {
        match hello {
            Some(h) => self.set_secret(HELLO_SECRET, &serde_json::to_string(h)?),
            None => self.delete_secret(HELLO_SECRET),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;

    fn account() -> AccountState {
        AccountState {
            server_url: "https://vault.example.com".into(),
            email: "a@b.c".into(),
            kdf: KdfParams { kdf: KdfParams::PBKDF2, iterations: 5_000, memory: None, parallelism: None },
            protected_user_key: String::new(),
            last_sync: None,
            pin: None,
            pin_failures: 0,
        }
    }

    #[test]
    fn pin_round_trip_and_wrong_pin() {
        let user_key = SymmetricKey::generate();
        let mut account = account();
        account.pin = Some(pin_setup(&user_key, "4821", true).unwrap());

        let wrapped = wrap_with_pin(&user_key, "4821", &account).unwrap();
        assert_eq!(unwrap_with_pin("4821", &account, &wrapped).unwrap().to_bytes(), user_key.to_bytes());
        assert!(matches!(unwrap_with_pin("4822", &account, &wrapped), Err(Error::WrongPassword)));

        let rewrapped = rewrap_saved_pin(&user_key, &account).unwrap().unwrap();
        assert_ne!(rewrapped, wrapped);
        assert_eq!(unwrap_with_pin("4821", &account, &rewrapped).unwrap().to_bytes(), user_key.to_bytes());
        account.pin = None;
        assert_eq!(rewrap_saved_pin(&user_key, &account).unwrap(), None);
    }

    #[test]
    fn hello_needs_the_same_signature() {
        let user_key = SymmetricKey::generate();
        let challenge = new_hello_challenge();
        let hello = HelloUnlock::new(&user_key, &challenge, b"signature-bytes").unwrap();
        assert_eq!(hello.challenge().unwrap(), challenge);
        assert_eq!(hello.unwrap(b"signature-bytes").unwrap().to_bytes(), user_key.to_bytes());
        assert!(hello.unwrap(b"other-signature").is_err());
    }

    #[test]
    fn older_account_files_have_no_pin() {
        let json = r#"{"serverUrl":"https://x","email":"a@b.c","kdf":{"kdf":0,"iterations":600000},
            "protectedUserKey":"2.x|y|z","lastSync":null}"#;
        let account: AccountState = serde_json::from_str(json).unwrap();
        assert_eq!(account.pin, None);
        assert!(!serde_json::to_string(&account).unwrap().contains("pin"));
    }
}
