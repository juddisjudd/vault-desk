use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use rand::RngExt;
use rsa::PrivateKey;
use rsa::pkcs8::EncodePublicKey;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::api::ApiClient;
use crate::crypto::{EncString, MasterKey, SymmetricKey};
use crate::error::{Error, Result};

const WAIT_LIMIT: Duration = Duration::from_secs(15 * 60);
const ACCESS_CODE_CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
// Five words from the 7,776-word list give the 64 bits Bitwarden's fingerprint phrase requires.
const PHRASE_WORDS: usize = 5;

pub enum ApprovedKey {
    User(SymmetricKey),
    Master(MasterKey),
}

pub struct AuthRequest {
    pub id: String,
    pub access_code: String,
    pub fingerprint: String,
    private_key: PrivateKey,
}

pub fn fingerprint_phrase(material: &str, public_key: &[u8]) -> String {
    let prk = Sha256::digest(public_key);
    let hk = Hkdf::<Sha256>::from_prk(&prk).expect("32-byte PRK is valid");
    let mut number = [0u8; 32];
    hk.expand(material.as_bytes(), &mut number).expect("32 bytes is a valid HKDF length");
    let words = crate::generator::words();
    (0..PHRASE_WORDS).map(|_| words[div_rem(&mut number, words.len() as u32) as usize]).collect::<Vec<_>>().join("-")
}

fn div_rem(number: &mut [u8], divisor: u32) -> u32 {
    let mut rem = 0u32;
    for byte in number.iter_mut() {
        let cur = (rem << 8) | u32::from(*byte);
        *byte = (cur / divisor) as u8;
        rem = cur % divisor;
    }
    rem
}

fn access_code() -> String {
    let mut rng = rand::rng();
    (0..25).map(|_| ACCESS_CODE_CHARS[rng.random_range(0..ACCESS_CODE_CHARS.len())] as char).collect()
}

// Vaultwarden allows a burst of about 50 anonymous requests per address, then one a minute.
fn poll_interval(elapsed: Duration) -> Duration {
    if elapsed < Duration::from_secs(60) { Duration::from_secs(4) } else { Duration::from_secs(10) }
}

impl AuthRequest {
    pub fn create(api: &ApiClient, email: &str) -> Result<Self> {
        if !api.is_known_device(email)? {
            return Err(Error::Unsupported(
                "This computer has not logged in to this account before. Log in with your master password once, then you can log in with a device."
                    .into(),
            ));
        }
        let private_key = PrivateKey::new(&mut rand::rng(), 2048)
            .map_err(|e| Error::Crypto(format!("could not make a key pair: {e}")))?;
        let public_key = private_key
            .to_public_key()
            .to_public_key_der()
            .map_err(|e| Error::Crypto(format!("could not encode the public key: {e}")))?;
        let access_code = access_code();
        let fingerprint = fingerprint_phrase(&email.trim().to_lowercase(), public_key.as_bytes());
        let id = api.create_auth_request(email, &B64.encode(public_key.as_bytes()), &access_code)?;
        Ok(Self { id, access_code, fingerprint, private_key })
    }

    pub fn wait_for_approval(&self, api: &ApiClient, cancel: &AtomicBool) -> Result<ApprovedKey> {
        let start = Instant::now();
        let mut next = start;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Unsupported("The login request was cancelled.".into()));
            }
            if start.elapsed() > WAIT_LIMIT {
                return Err(Error::Unsupported("The login request expired. Send a new one.".into()));
            }
            if Instant::now() >= next {
                next = Instant::now() + poll_interval(start.elapsed());
                match api.auth_request_response(&self.id, &self.access_code) {
                    Ok(resp) => match resp.get("requestApproved").and_then(Value::as_bool) {
                        Some(true) => return self.approved_key(&resp),
                        Some(false) => {
                            return Err(Error::Unsupported("The login was denied on your other device.".into()));
                        }
                        None => {}
                    },
                    Err(Error::Server { status: 429, .. }) => next = Instant::now() + Duration::from_secs(60),
                    // Vaultwarden deletes a denied request instead of marking it.
                    Err(Error::Server { status: 400 | 404, .. }) => {
                        return Err(Error::Unsupported(
                            "The login was denied on your other device, or the request expired. Send a new one.".into(),
                        ));
                    }
                    Err(Error::Network(_)) => next = Instant::now() + Duration::from_secs(10),
                    Err(e) => return Err(e),
                }
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn approved_key(&self, resp: &Value) -> Result<ApprovedKey> {
        let enc = resp
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Protocol("the approval came without a key".into()))?;
        let bytes = Zeroizing::new(EncString::parse(enc)?.decrypt_with_private_key(&self.private_key)?);
        // Older approving apps send the master key, not the vault key.
        match bytes.len() {
            32 => MasterKey::from_bytes(&bytes).map(ApprovedKey::Master),
            _ => SymmetricKey::from_bytes(&bytes).map(ApprovedKey::User),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_matches_bitwarden() {
        let key: &[u8] = &[
            48, 130, 1, 34, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0, 3, 130, 1, 15, 0, 48, 130, 1, 10,
            2, 130, 1, 1, 0, 187, 38, 44, 241, 110, 205, 89, 253, 25, 191, 126, 84, 121, 202, 61, 223, 189, 244, 118,
            212, 74, 139, 130, 97, 115, 164, 167, 106, 191, 188, 233, 218, 196, 250, 187, 146, 125, 160, 150, 49, 198,
            224, 176, 10, 0, 143, 99, 230, 232, 160, 51, 104, 154, 211, 33, 80, 170, 4, 68, 80, 219, 115, 167, 114,
            156, 227, 125, 193, 128, 123, 39, 254, 191, 124, 63, 129, 44, 63, 18, 56, 161, 48, 158, 0, 27, 146, 2, 99,
            136, 75, 21, 135, 6, 118, 12, 26, 251, 184, 172, 249, 53, 78, 210, 46, 143, 17, 104, 202, 65, 173, 229,
            219, 233, 144, 163, 101, 216, 238, 152, 54, 158, 1, 195, 50, 203, 21, 226, 12, 82, 170, 175, 170, 160, 21,
            247, 248, 80, 97, 123, 0, 152, 116, 229, 126, 221, 199, 155, 194, 192, 51, 207, 177, 240, 160, 84, 241, 41,
            88, 176, 53, 111, 28, 173, 177, 232, 158, 22, 79, 133, 152, 31, 32, 12, 196, 147, 58, 57, 50, 252, 208,
            131, 150, 179, 132, 178, 150, 234, 251, 143, 125, 163, 144, 20, 46, 71, 168, 252, 164, 86, 120, 124, 56,
            252, 206, 210, 236, 212, 139, 127, 189, 236, 40, 46, 2, 238, 13, 216, 40, 48, 85, 133, 229, 181, 155, 176,
            217, 241, 154, 153, 213, 112, 222, 72, 219, 197, 3, 219, 56, 77, 109, 47, 72, 251, 131, 36, 240, 96, 169,
            31, 82, 93, 166, 242, 3, 33, 213, 2, 3, 1, 0, 1,
        ];
        assert_eq!(
            fingerprint_phrase("a09726a0-9590-49d1-a5f5-afe300b6a515", key),
            "turban-deftly-anime-chatroom-unselfish"
        );
    }

    #[test]
    fn access_codes_are_long_and_plain() {
        let code = access_code();
        assert_eq!(code.len(), 25);
        assert!(code.bytes().all(|b| ACCESS_CODE_CHARS.contains(&b)));
        assert_ne!(code, access_code());
    }
}
