use signature::Signer;
use ssh_key::encoding::Encode;
use ssh_key::private::KeypairData;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};

use crate::error::{Error, Result};
use crate::vault::{ItemKind, VaultItem};

const FAILURE: u8 = 5;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const RSA_SHA2_256: u32 = 2;
const RSA_SHA2_512: u32 = 4;
const USERAUTH_REQUEST: u8 = 50;
pub const MAX_MESSAGE: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    List,
    Sign { key: Vec<u8>, data: Vec<u8>, flags: u32 },
    Other(u8),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Purpose {
    Login { user: String },
    Git,
    Sign { namespace: String },
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub item_id: String,
    pub name: String,
    pub blob: Vec<u8>,
    pub reprompt: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyText {
    pub private_key: String,
    pub public_key: String,
    pub fingerprint: String,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > self.0.len() {
            return None;
        }
        let (s, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(s)
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn frame(body: Vec<u8>) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend(body);
    out
}

fn key_error(e: impl std::fmt::Display) -> Error {
    Error::Crypto(format!("SSH key: {e}"))
}

pub fn parse_request(message: &[u8]) -> Result<Request> {
    let bad = || Error::Protocol("malformed SSH agent request".into());
    let mut r = Reader(message);
    match r.byte().ok_or_else(bad)? {
        REQUEST_IDENTITIES => Ok(Request::List),
        SIGN_REQUEST => {
            let key = r.string().ok_or_else(bad)?.to_vec();
            let data = r.string().ok_or_else(bad)?.to_vec();
            Ok(Request::Sign { key, data, flags: r.u32().unwrap_or(0) })
        }
        other => Ok(Request::Other(other)),
    }
}

pub fn failure() -> Vec<u8> {
    frame(vec![FAILURE])
}

pub fn identities_answer(identities: &[Identity]) -> Vec<u8> {
    let mut body = vec![IDENTITIES_ANSWER];
    body.extend_from_slice(&(identities.len() as u32).to_be_bytes());
    for identity in identities {
        put_string(&mut body, &identity.blob);
        put_string(&mut body, identity.name.as_bytes());
    }
    frame(body)
}

fn public_blob(public_key: &str, private_key: &str) -> Option<Vec<u8>> {
    let public = match PublicKey::from_openssh(public_key.trim()) {
        Ok(key) => key,
        Err(_) => PrivateKey::from_openssh(private_key.trim()).ok()?.public_key().clone(),
    };
    public.to_bytes().ok()
}

pub fn identities<'a>(items: impl IntoIterator<Item = &'a VaultItem>) -> Vec<Identity> {
    let mut out: Vec<Identity> = Vec::new();
    for item in items {
        if item.kind != ItemKind::SshKey || item.deleted || item.is_archived() || item.decrypt_failed {
            continue;
        }
        let Some(blob) = public_blob(item.value("publicKey"), item.value("privateKey")) else { continue };
        if out.iter().all(|i| i.blob != blob) {
            out.push(Identity { item_id: item.id.clone(), name: item.name.clone(), blob, reprompt: item.reprompt });
        }
    }
    out
}

pub fn sign(private_key: &str, key_blob: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
    let key = PrivateKey::from_openssh(private_key.trim()).map_err(key_error)?;
    if key.is_encrypted() {
        return Err(Error::Unsupported(
            "This SSH key has a passphrase. VaultDesk can only use keys without one.".into(),
        ));
    }
    if key.public_key().to_bytes().map_err(key_error)? != key_blob {
        return Err(Error::Crypto("The SSH private key does not match its public key.".into()));
    }
    let signature = match key.key_data() {
        KeypairData::Rsa(rsa) => {
            let hash = if flags & RSA_SHA2_512 != 0 {
                HashAlg::Sha512
            } else if flags & RSA_SHA2_256 != 0 {
                HashAlg::Sha256
            } else {
                return Err(Error::Unsupported("SHA-1 RSA signatures are not supported.".into()));
            };
            (rsa, Some(hash)).try_sign(data)
        }
        _ => key.try_sign(data),
    }
    .map_err(key_error)?;
    let mut body = vec![SIGN_RESPONSE];
    put_string(&mut body, &signature.encode_vec().map_err(key_error)?);
    Ok(frame(body))
}

pub fn purpose(data: &[u8]) -> Purpose {
    if let Some(rest) = data.strip_prefix(b"SSHSIG") {
        let namespace = Reader(rest).string().map(|n| String::from_utf8_lossy(n).into_owned()).unwrap_or_default();
        return if namespace == "git" { Purpose::Git } else { Purpose::Sign { namespace } };
    }
    let mut r = Reader(data);
    let user = (|| {
        r.string()?;
        (r.byte()? == USERAUTH_REQUEST).then_some(())?;
        r.string()
    })();
    match user {
        Some(user) => Purpose::Login { user: String::from_utf8_lossy(user).into_owned() },
        None => Purpose::Unknown,
    }
}

fn key_text(key: &PrivateKey) -> Result<KeyText> {
    Ok(KeyText {
        private_key: key.to_openssh(LineEnding::LF).map_err(key_error)?.to_string(),
        public_key: key.public_key().to_openssh().map_err(key_error)?,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
    })
}

pub fn generate_ed25519() -> Result<KeyText> {
    key_text(&PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).map_err(key_error)?)
}

pub fn describe_private_key(private_key: &str) -> Result<KeyText> {
    let key = PrivateKey::from_openssh(private_key.trim()).map_err(|_| {
        Error::Unsupported(
            "This is not an OpenSSH private key. It starts with -----BEGIN OPENSSH PRIVATE KEY-----.".into(),
        )
    })?;
    if key.is_encrypted() {
        return Err(Error::Unsupported("This SSH key has a passphrase. Remove it first with ssh-keygen -p.".into()));
    }
    key_text(&key)
}

// Fixed DER header of an unencrypted Ed25519 PKCS#8 key; the 32-byte seed follows it.
const ED25519_PKCS8_PREFIX: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

pub fn import_private_key(text: &str) -> Option<KeyText> {
    if let Ok(key) = describe_private_key(text) {
        return Some(key);
    }
    use base64::Engine as _;
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body).ok()?;
    let seed: [u8; 32] = der.strip_prefix(&ED25519_PKCS8_PREFIX)?.try_into().ok()?;
    let pair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    key_text(&PrivateKey::new(KeypairData::from(pair), "").ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use signature::Verifier;
    use ssh_key::Signature;
    use ssh_key::encoding::Decode;

    fn sign_request(key: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut msg = vec![SIGN_REQUEST];
        put_string(&mut msg, key);
        put_string(&mut msg, data);
        msg.extend_from_slice(&flags.to_be_bytes());
        msg
    }

    fn verify(private_key: &str, data: &[u8], flags: u32) -> String {
        let public = PrivateKey::from_openssh(private_key).unwrap().public_key().clone();
        let blob = public.to_bytes().unwrap();
        let Request::Sign { key, data: signed, flags } = parse_request(&sign_request(&blob, data, flags)).unwrap()
        else {
            panic!("expected a sign request");
        };
        let response = sign(private_key, &key, &signed, flags).unwrap();
        assert_eq!(u32::from_be_bytes(response[..4].try_into().unwrap()) as usize, response.len() - 4);
        assert_eq!(response[4], SIGN_RESPONSE);
        let mut r = Reader(&response[5..]);
        let signature = Signature::decode(&mut r.string().unwrap()).unwrap();
        Verifier::verify(public.key_data(), data, &signature).expect("signature verifies");
        signature.algorithm().to_string()
    }

    #[test]
    fn imports_ed25519_pkcs8_keys() {
        use base64::Engine as _;
        let seed = [7u8; 32];
        let der: Vec<u8> = ED25519_PKCS8_PREFIX.iter().chain(&seed).copied().collect();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        );
        let imported = import_private_key(&pem).unwrap();
        let expected =
            PrivateKey::new(KeypairData::from(ssh_key::private::Ed25519Keypair::from_seed(&seed)), "").unwrap();
        assert_eq!(imported.public_key, expected.public_key().to_openssh().unwrap());
        assert!(imported.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(import_private_key("not a key").is_none());
    }

    #[test]
    fn signs_with_ed25519_ecdsa_and_rsa() {
        let ed = generate_ed25519().unwrap();
        assert!(ed.public_key.starts_with("ssh-ed25519 ") && ed.fingerprint.starts_with("SHA256:"));
        assert_eq!(describe_private_key(&ed.private_key).unwrap(), ed);
        assert_eq!(verify(&ed.private_key, b"challenge", 0), "ssh-ed25519");
        let ecdsa = PrivateKey::random(&mut rand::rng(), Algorithm::new("ecdsa-sha2-nistp256").unwrap()).unwrap();
        let ecdsa = describe_private_key(&ecdsa.to_openssh(LineEnding::LF).unwrap()).unwrap();
        assert_eq!(verify(&ecdsa.private_key, b"challenge", 0), "ecdsa-sha2-nistp256");
        let rsa = ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048).unwrap();
        let rsa = PrivateKey::new(KeypairData::Rsa(rsa), "").unwrap().to_openssh(LineEnding::LF).unwrap();
        assert_eq!(verify(&rsa, b"challenge", RSA_SHA2_256), "rsa-sha2-256");
        assert_eq!(verify(&rsa, b"challenge", RSA_SHA2_512 | RSA_SHA2_256), "rsa-sha2-512");
        let blob = PrivateKey::from_openssh(&rsa).unwrap().public_key().to_bytes().unwrap();
        assert!(sign(&rsa, &blob, b"challenge", 0).is_err(), "no SHA-1");
        assert!(sign(&ed.private_key, &blob, b"challenge", 0).is_err(), "key must match the request");
    }

    #[test]
    fn answers_identities_and_reads_requests() {
        let ed = generate_ed25519().unwrap();
        let blob = public_blob(&ed.public_key, "").unwrap();
        assert_eq!(public_blob("", &ed.private_key), Some(blob.clone()));
        assert_eq!(public_blob("garbage", "garbage"), None);
        let identity = Identity { item_id: "i".into(), name: "GitHub".into(), blob: blob.clone(), reprompt: false };
        let answer = identities_answer(&[identity]);
        let mut r = Reader(&answer[4..]);
        assert_eq!((r.byte(), r.u32()), (Some(IDENTITIES_ANSWER), Some(1)));
        assert_eq!((r.string(), r.string()), (Some(&blob[..]), Some(&b"GitHub"[..])));
        assert_eq!(parse_request(&[REQUEST_IDENTITIES]).unwrap(), Request::List);
        assert_eq!(parse_request(&[27, 0, 0]).unwrap(), Request::Other(27));
        assert!(parse_request(&[SIGN_REQUEST, 0, 0, 0, 9]).is_err());
        assert_eq!(failure(), [0, 0, 0, 1, FAILURE]);
        assert!(describe_private_key("-----BEGIN RSA PRIVATE KEY-----").is_err());
    }

    #[test]
    fn tells_logins_from_git_signatures() {
        let mut login = Vec::new();
        put_string(&mut login, b"session id");
        login.push(USERAUTH_REQUEST);
        put_string(&mut login, b"git");
        put_string(&mut login, b"ssh-connection");
        assert_eq!(purpose(&login), Purpose::Login { user: "git".into() });
        let mut sig = b"SSHSIG".to_vec();
        put_string(&mut sig, b"git");
        assert_eq!(purpose(&sig), Purpose::Git);
        let mut file = b"SSHSIG".to_vec();
        put_string(&mut file, b"file");
        assert_eq!(purpose(&file), Purpose::Sign { namespace: "file".into() });
        assert_eq!(purpose(b"\x00\x00"), Purpose::Unknown);
    }
}
