use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use rsa::PrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    pub kdf: u8,
    pub iterations: u32,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
}

impl KdfParams {
    pub const PBKDF2: u8 = 0;
    pub const ARGON2ID: u8 = 1;
    pub const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
    pub const MIN_ARGON2_MEMORY_MIB: u32 = 15;
    pub const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
    pub const MAX_ARGON2_ITERATIONS: u32 = 100;
    pub const MAX_ARGON2_PARALLELISM: u32 = 16;

    pub fn validate(&self) -> Result<()> {
        match self.kdf {
            Self::PBKDF2 => {
                if self.iterations == 0 || self.iterations > Self::MAX_PBKDF2_ITERATIONS {
                    return Err(Error::Crypto(format!("invalid PBKDF2 iterations: {}", self.iterations)));
                }
            }
            Self::ARGON2ID => {
                let memory = self.memory.ok_or_else(|| Error::Crypto("Argon2 memory missing".into()))?;
                let parallelism = self.parallelism.ok_or_else(|| Error::Crypto("Argon2 parallelism missing".into()))?;
                if !(Self::MIN_ARGON2_MEMORY_MIB..=Self::MAX_ARGON2_MEMORY_MIB).contains(&memory) {
                    return Err(Error::Crypto(format!("invalid Argon2 memory: {memory} MiB")));
                }
                if self.iterations == 0 || self.iterations > Self::MAX_ARGON2_ITERATIONS {
                    return Err(Error::Crypto(format!("invalid Argon2 iterations: {}", self.iterations)));
                }
                if parallelism == 0 || parallelism > Self::MAX_ARGON2_PARALLELISM {
                    return Err(Error::Crypto(format!("invalid Argon2 parallelism: {parallelism}")));
                }
            }
            other => return Err(Error::Crypto(format!("unsupported KDF type {other}"))),
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { kdf: Self::PBKDF2, iterations: 600_000, memory: None, parallelism: None }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    enc: [u8; 32],
    mac: Option<[u8; 32]>,
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymmetricKey(..)")
    }
}

pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

pub fn derive_master_key(password: &str, email: &str, kdf: &KdfParams) -> Result<MasterKey> {
    derive_with_salt(password, &normalize_email(email), kdf)
}

pub fn derive_password_key(password: &str, salt: &str, kdf: &KdfParams) -> Result<SymmetricKey> {
    Ok(derive_with_salt(password, salt, kdf)?.stretch())
}

fn derive_with_salt(password: &str, email: &str, kdf: &KdfParams) -> Result<MasterKey> {
    kdf.validate()?;
    let mut out = [0u8; 32];
    match kdf.kdf {
        KdfParams::PBKDF2 => {
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), email.as_bytes(), kdf.iterations, &mut out);
        }
        KdfParams::ARGON2ID => {
            let memory_kib = kdf
                .memory
                .and_then(|m| m.checked_mul(1024))
                .ok_or_else(|| Error::Crypto("invalid Argon2 memory".into()))?;
            let parallelism = kdf.parallelism.ok_or_else(|| Error::Crypto("Argon2 parallelism missing".into()))?;
            let salt = Sha256::digest(email.as_bytes());
            let params = argon2::Params::new(memory_kib, kdf.iterations, parallelism, Some(32))
                .map_err(|e| Error::Crypto(format!("invalid Argon2 parameters: {e}")))?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(password.as_bytes(), &salt, &mut out)
                .map_err(|e| Error::Crypto(format!("Argon2 failed: {e}")))?;
        }
        other => return Err(Error::Crypto(format!("unsupported KDF type {other}"))),
    }
    Ok(MasterKey(out))
}

pub fn stretch_secret(secret: [u8; 32]) -> SymmetricKey {
    MasterKey(secret).stretch()
}

impl MasterKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let key: [u8; 32] =
            bytes.try_into().map_err(|_| Error::Crypto(format!("unexpected master key length {}", bytes.len())))?;
        Ok(MasterKey(key))
    }

    pub fn password_hash(&self, password: &str) -> String {
        let mut out = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(&self.0, password.as_bytes(), 1, &mut out);
        B64.encode(out)
    }

    pub fn stretch(&self) -> SymmetricKey {
        let hk = Hkdf::<Sha256>::from_prk(&self.0).expect("32-byte PRK is valid");
        let mut enc = [0u8; 32];
        let mut mac = [0u8; 32];
        hk.expand(b"enc", &mut enc).expect("32 bytes is a valid HKDF length");
        hk.expand(b"mac", &mut mac).expect("32 bytes is a valid HKDF length");
        SymmetricKey { enc, mac: Some(mac) }
    }

    pub fn as_legacy_key(&self) -> SymmetricKey {
        SymmetricKey { enc: self.0, mac: None }
    }

    pub fn decrypt_user_key(&self, protected: &str) -> Result<SymmetricKey> {
        let enc = EncString::parse(protected)?;
        let bytes = Zeroizing::new(match enc.kind {
            0 => enc.decrypt_bytes(&self.as_legacy_key())?,
            _ => enc.decrypt_bytes(&self.stretch())?,
        });
        SymmetricKey::from_bytes(&bytes).map_err(|_| Error::WrongPassword)
    }
}

impl SymmetricKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        match bytes.len() {
            64 => {
                let mut enc = [0u8; 32];
                let mut mac = [0u8; 32];
                enc.copy_from_slice(&bytes[..32]);
                mac.copy_from_slice(&bytes[32..]);
                Ok(Self { enc, mac: Some(mac) })
            }
            32 => {
                let mut enc = [0u8; 32];
                enc.copy_from_slice(bytes);
                Ok(Self { enc, mac: None })
            }
            n => Err(Error::Crypto(format!("unexpected key length {n}"))),
        }
    }

    pub fn generate() -> Self {
        let mut bytes = [0u8; 64];
        rand::rng().fill_bytes(&mut bytes);
        let key = Self::from_bytes(&bytes).expect("64 bytes");
        bytes.zeroize();
        key
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = self.enc.to_vec();
        if let Some(mac) = &self.mac {
            v.extend_from_slice(mac);
        }
        Zeroizing::new(v)
    }

    fn encrypt_parts(&self, plaintext: &[u8]) -> Result<([u8; 16], Vec<u8>, Vec<u8>)> {
        let mac_key = self.mac.ok_or_else(|| Error::Crypto("cannot encrypt with a key that has no MAC key".into()))?;
        let mut iv = [0u8; 16];
        rand::rng().fill_bytes(&mut iv);
        let ct = Aes256CbcEnc::new(&self.enc.into(), &iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext);
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&mac_key).expect("HMAC accepts any key length");
        mac.update(&iv);
        mac.update(&ct);
        Ok((iv, ct, mac.finalize().into_bytes().to_vec()))
    }

    pub fn encrypt_bytes(&self, plaintext: &[u8]) -> Result<String> {
        let (iv, ct, tag) = self.encrypt_parts(plaintext)?;
        Ok(format!("2.{}|{}|{}", B64.encode(iv), B64.encode(ct), B64.encode(tag)))
    }

    pub fn encrypt_file(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (iv, ct, tag) = self.encrypt_parts(plaintext)?;
        let mut out = Vec::with_capacity(1 + iv.len() + tag.len() + ct.len());
        out.push(2);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt_file(&self, data: &[u8]) -> Result<Vec<u8>> {
        let bad = || Error::Crypto("the file is not a valid encrypted attachment".into());
        let (&kind, rest) = data.split_first().ok_or_else(bad)?;
        let enc = match kind {
            0 if rest.len() > 16 => EncString { kind, iv: rest[..16].to_vec(), data: rest[16..].to_vec(), mac: None },
            2 if rest.len() > 48 => {
                EncString { kind, iv: rest[..16].to_vec(), mac: Some(rest[16..48].to_vec()), data: rest[48..].to_vec() }
            }
            _ => return Err(bad()),
        };
        enc.decrypt_bytes(self)
    }

    pub fn encrypt_str(&self, plaintext: &str) -> Result<String> {
        self.encrypt_bytes(plaintext.as_bytes())
    }

    pub fn decrypt_str(&self, enc: &str) -> Result<String> {
        EncString::parse(enc)?.decrypt_string(self)
    }

    pub fn decrypt_key(&self, enc: &str) -> Result<SymmetricKey> {
        let bytes = Zeroizing::new(EncString::parse(enc)?.decrypt_bytes(self)?);
        SymmetricKey::from_bytes(&bytes)
    }
}

#[derive(Debug, Clone)]
pub struct EncString {
    pub kind: u8,
    iv: Vec<u8>,
    data: Vec<u8>,
    mac: Option<Vec<u8>>,
}

impl EncString {
    pub fn parse(s: &str) -> Result<Self> {
        let bad = || Error::Crypto("malformed encrypted string".into());
        let (kind, rest) = match s.split_once('.') {
            Some((k, rest)) => (k.parse::<u8>().map_err(|_| bad())?, rest),
            None => (if s.split('|').count() == 3 { 1 } else { 0 }, s),
        };
        let parts: Vec<&str> = rest.split('|').collect();
        let decode = |p: &str| B64.decode(p).map_err(|_| bad());
        match kind {
            0 if parts.len() == 2 => Ok(Self { kind, iv: decode(parts[0])?, data: decode(parts[1])?, mac: None }),
            1 | 2 if parts.len() == 3 => {
                Ok(Self { kind, iv: decode(parts[0])?, data: decode(parts[1])?, mac: Some(decode(parts[2])?) })
            }
            3 | 4 if parts.len() == 1 => Ok(Self { kind, iv: vec![], data: decode(parts[0])?, mac: None }),
            5 | 6 if parts.len() == 2 => {
                Ok(Self { kind, iv: vec![], data: decode(parts[0])?, mac: Some(decode(parts[1])?) })
            }
            _ => Err(bad()),
        }
    }

    pub fn decrypt_bytes(&self, key: &SymmetricKey) -> Result<Vec<u8>> {
        if !matches!(self.kind, 0 | 2) {
            return Err(Error::Crypto(format!("encryption type {} needs a private key", self.kind)));
        }
        if self.iv.len() != 16 {
            return Err(Error::Crypto("invalid IV length".into()));
        }
        match (self.kind, &self.mac, &key.mac) {
            (2, Some(tag), Some(mac_key)) => {
                let mut mac = <HmacSha256 as KeyInit>::new_from_slice(mac_key).expect("HMAC accepts any key length");
                mac.update(&self.iv);
                mac.update(&self.data);
                mac.verify_slice(tag).map_err(|_| Error::MacMismatch)?;
            }
            (0, None, None) => {}
            (0, _, Some(_)) => {
                return Err(Error::Crypto("unauthenticated ciphertext rejected for authenticated key".into()));
            }
            _ => {
                return Err(Error::Crypto("missing MAC for authenticated encryption".into()));
            }
        }
        let iv: [u8; 16] = self.iv.as_slice().try_into().expect("checked length");
        Aes256CbcDec::new(&key.enc.into(), &iv.into())
            .decrypt_padded_vec::<Pkcs7>(&self.data)
            .map_err(|_| Error::Crypto("bad padding".into()))
    }

    pub fn decrypt_string(&self, key: &SymmetricKey) -> Result<String> {
        String::from_utf8(self.decrypt_bytes(key)?).map_err(|_| Error::Crypto("decrypted text is not UTF-8".into()))
    }

    pub fn decrypt_with_private_key(&self, private_key: &PrivateKey) -> Result<Vec<u8>> {
        let result = match self.kind {
            3 | 5 => private_key.oaep_decrypt::<Sha256>(&self.data),
            4 | 6 => private_key.oaep_decrypt::<sha1::Sha1>(&self.data),
            k => return Err(Error::Crypto(format!("encryption type {k} is not asymmetric"))),
        };
        result.map_err(|e| Error::Crypto(format!("RSA decryption failed: {e}")))
    }
}

pub fn decrypt_private_key(user_key: &SymmetricKey, protected: &str) -> Result<PrivateKey> {
    let der = Zeroizing::new(EncString::parse(protected)?.decrypt_bytes(user_key)?);
    PrivateKey::from_pkcs8_der(&der).map_err(|e| Error::Crypto(format!("invalid private key: {e}")))
}

pub fn decrypt_org_key(private_key: &PrivateKey, enc: &str) -> Result<SymmetricKey> {
    let bytes = Zeroizing::new(EncString::parse(enc)?.decrypt_with_private_key(private_key)?);
    SymmetricKey::from_bytes(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = SymmetricKey::generate();
        let enc = key.encrypt_str("hunter2 ✓").unwrap();
        assert!(enc.starts_with("2."));
        assert_eq!(key.decrypt_str(&enc).unwrap(), "hunter2 ✓");
    }

    #[test]
    fn tampered_mac_is_rejected() {
        let key = SymmetricKey::generate();
        let enc = key.encrypt_str("secret").unwrap();
        let mut parts: Vec<String> = enc.split('|').map(String::from).collect();
        parts[2] = B64.encode([0u8; 32]);
        assert!(matches!(key.decrypt_str(&parts.join("|")), Err(Error::MacMismatch)));
    }

    #[test]
    fn file_roundtrip_and_layout() {
        let key = SymmetricKey::generate();
        let plain: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let enc = key.encrypt_file(&plain).unwrap();
        assert_eq!(enc[0], 2);
        assert_eq!(enc.len(), 1 + 16 + 32 + 1008);
        assert_eq!(key.decrypt_file(&enc).unwrap(), plain);

        let mut tampered = enc.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(key.decrypt_file(&tampered), Err(Error::MacMismatch)));
        assert!(key.decrypt_file(&enc[..40]).is_err());
        assert!(SymmetricKey::generate().decrypt_file(&enc).is_err());
    }

    fn pbkdf2(iterations: u32) -> KdfParams {
        KdfParams { kdf: KdfParams::PBKDF2, iterations, memory: None, parallelism: None }
    }

    #[test]
    fn sdk_pbkdf2_password_hash() {
        for email in ["test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com"] {
            let mk = derive_master_key("asdfasdf", email, &pbkdf2(100_000)).unwrap();
            assert_eq!(mk.password_hash("asdfasdf"), "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=");
        }
    }

    #[test]
    fn sdk_argon2id_password_hash() {
        let kdf = KdfParams { kdf: KdfParams::ARGON2ID, iterations: 4, memory: Some(32), parallelism: Some(2) };
        let mk = derive_master_key("asdfasdf", "test_salt", &kdf).unwrap();
        assert_eq!(mk.password_hash("asdfasdf"), "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=");
    }

    #[test]
    fn sdk_master_key_and_stretch() {
        let mk = derive_master_key("67t9b5g67$%Dh89n", "test_key", &pbkdf2(10_000)).unwrap();
        assert_eq!(B64.encode(mk.0), "H09o4pZHsVrCUKzREYGEUYqnRaf+lQIbJ8VAKhbDVks=");
        let stretched = mk.stretch();
        assert_eq!(B64.encode(stretched.enc), "bx+yLe6YJXKP13xTh63DF46GePk9hKO2ccW9zLwV7WA=");
        assert_eq!(B64.encode(stretched.mac.unwrap()), "3X/O6mUbyiZWNCIcThy5EDA9f6bR98JX6BowVcH5s5s=");
    }

    #[test]
    fn sdk_enc_string_vector() {
        let key_bytes = B64
            .decode("sJnO8rVi0dTwND43n0T9x7665s8mVUYNAaJ4nm7gx1iia1I7947URL60nwfIHaf9QJePO4VkNN0oT9jh4iC6aA==")
            .unwrap();
        let key = SymmetricKey::from_bytes(&key_bytes).unwrap();
        let enc = "2.fkvl0+sL1lwtiOn1eewsvQ==|dT0TynLl8YERZ8x7dxC+DQ==|cWhiRSYHOi/AA2LiV/JBJWbO9C7pbUpOM6TMAcV47hE=";
        assert_eq!(key.decrypt_str(enc).unwrap(), "Hello, World!");
    }

    #[test]
    fn sdk_test_account_unlocks() {
        let mk = derive_master_key("asdfasdfasdf", "test@bitwarden.com", &pbkdf2(600_000)).unwrap();
        assert_eq!(mk.password_hash("asdfasdfasdf"), "8HT+qrqqhBaGEIHp9mwuv1ivoW9r6yaauAkOCYbe+SM=");
        let protected = "2.Q/2PhzcC7GdeiMHhWguYAQ==|GpqzVdr0go0ug5cZh1n+uixeBC3oC90CIe0hd/HWA/pTRDZ8ane4fmsEIcuc8eMKUt55Y2q/fbNzsYu41YTZzzsJUSeqVjT8/iTQtgnNdpo=|dwI+uyvZ1h/iZ03VQ+/wrGEFYVewBUUl/syYgjsNMbE=";
        let user_key = mk.decrypt_user_key(protected).unwrap();
        assert_eq!(
            B64.encode(user_key.to_bytes()),
            "bYCsk857hl8QJJtxyRK65tjUrbxKC4aDifJpsml+NIv4W9cVgFvi3qVD+yJTUU2T4UwNKWYtt9pqWf7Q+2WCCg=="
        );
        let wrong = derive_master_key("wrong", "test@bitwarden.com", &pbkdf2(600_000)).unwrap();
        assert!(wrong.decrypt_user_key(protected).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let enc = SymmetricKey::generate().encrypt_str("secret").unwrap();
        assert!(SymmetricKey::generate().decrypt_str(&enc).is_err());
    }

    #[test]
    fn rejects_mac_downgrade_and_extreme_kdf() {
        let key = SymmetricKey::generate();
        let enc = key.encrypt_str("secret").unwrap();
        let parts: Vec<&str> = enc.strip_prefix("2.").unwrap().split('|').collect();
        let downgraded = format!("0.{}|{}", parts[0], parts[1]);
        assert!(key.decrypt_str(&downgraded).is_err());

        let overflow =
            KdfParams { kdf: KdfParams::ARGON2ID, iterations: 3, memory: Some(4_194_304), parallelism: Some(4) };
        assert!(overflow.validate().is_err());
        let huge_pbkdf2 = KdfParams { kdf: KdfParams::PBKDF2, iterations: 10_000_000, memory: None, parallelism: None };
        assert!(huge_pbkdf2.validate().is_err());
    }
}
