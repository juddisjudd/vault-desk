use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::Value;

use crate::error::{Error, Result};

const MAX_INSTALLER: u64 = 300 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: semver::Version,
    pub notes: String,
    pub page_url: String,
    pub installer_name: String,
    pub installer_url: String,
    pub signature_url: String,
}

fn safe_installer_name(name: &str) -> bool {
    name.ends_with("-setup-x64.exe")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains(':')
        && !name.contains("..")
        && std::path::Path::new(name).file_name().and_then(|f| f.to_str()) == Some(name)
}

fn https_url(url: &str) -> bool {
    url.starts_with("https://")
}

fn agent() -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(300)))
        .user_agent(format!("VaultDesk-updater/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn parse_version(tag: &str) -> Option<semver::Version> {
    semver::Version::parse(tag.trim().trim_start_matches('v')).ok()
}

fn parse_release(body: &Value, current: &semver::Version) -> Option<Release> {
    if body.get("draft").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let version = parse_version(body.get("tag_name")?.as_str()?)?;
    if version <= *current {
        return None;
    }
    let assets = body.get("assets")?.as_array()?;
    let url_of = |name: &str| {
        assets
            .iter()
            .find(|a| a.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|a| a.get("browser_download_url"))
            .and_then(Value::as_str)
            .map(String::from)
    };
    let installer_name = assets
        .iter()
        .filter_map(|a| a.get("name").and_then(Value::as_str))
        .find(|n| safe_installer_name(n))?
        .to_string();
    let installer_url = url_of(&installer_name).filter(|u| https_url(u))?;
    let signature_url = url_of(&format!("{installer_name}.sig")).filter(|u| https_url(u))?;
    let page_url =
        body.get("html_url").and_then(Value::as_str).filter(|u| https_url(u)).unwrap_or_default().to_string();
    Some(Release {
        installer_url,
        signature_url,
        installer_name,
        notes: body.get("body").and_then(Value::as_str).unwrap_or_default().to_string(),
        page_url,
        version,
    })
}

pub fn check(repo: &str, current_version: &str) -> Result<Option<Release>> {
    let current = parse_version(current_version).ok_or_else(|| Error::Protocol("bad current version".into()))?;
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let mut resp = agent()
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .call()
        .map_err(|e| Error::Network(e.to_string()))?;
    let body: Value = resp.body_mut().read_json().map_err(|e| Error::Network(e.to_string()))?;
    Ok(parse_release(&body, &current))
}

pub fn parse_public_key(b64: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] = B64
        .decode(b64.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Crypto("the update public key is not 32 bytes of base64".into()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| Error::Crypto(format!("invalid update public key: {e}")))
}

pub fn verify(installer: &[u8], signature_b64: &str, key: &VerifyingKey) -> Result<()> {
    let bytes: [u8; 64] = B64
        .decode(signature_b64.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Crypto("the update signature is malformed".into()))?;
    key.verify_strict(installer, &Signature::from_bytes(&bytes))
        .map_err(|_| Error::Crypto("the update signature does not match; the download was not installed".into()))
}

pub fn download_verified(release: &Release, public_key_b64: &str, dir: &Path) -> Result<PathBuf> {
    if !safe_installer_name(&release.installer_name) {
        return Err(Error::Protocol("the release installer name is invalid".into()));
    }
    if !https_url(&release.installer_url) || !https_url(&release.signature_url) {
        return Err(Error::Protocol("the release download URLs must use https://".into()));
    }
    let key = parse_public_key(public_key_b64)?;
    let agent = agent();
    let signature = agent
        .get(&release.signature_url)
        .call()
        .map_err(|e| Error::Network(e.to_string()))?
        .body_mut()
        .read_to_string()
        .map_err(|e| Error::Network(e.to_string()))?;
    let mut installer = Vec::new();
    agent
        .get(&release.installer_url)
        .call()
        .map_err(|e| Error::Network(e.to_string()))?
        .body_mut()
        .as_reader()
        .take(MAX_INSTALLER)
        .read_to_end(&mut installer)?;
    verify(&installer, &signature, &key)?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(&release.installer_name);
    std::fs::write(&path, &installer)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn release_json(tag: &str) -> Value {
        json!({
            "tag_name": tag,
            "draft": false,
            "html_url": "https://github.com/o/r/releases/tag/v0.2.0",
            "body": "Notes",
            "assets": [
                { "name": "VaultDesk-0.2.0-setup-x64.exe", "browser_download_url": "https://x/setup.exe" },
                { "name": "VaultDesk-0.2.0-setup-x64.exe.sig", "browser_download_url": "https://x/setup.exe.sig" }
            ]
        })
    }

    #[test]
    fn only_newer_releases_are_offered() {
        let current = semver::Version::parse("0.1.0").unwrap();
        let r = parse_release(&release_json("v0.2.0"), &current).unwrap();
        assert_eq!(r.version.to_string(), "0.2.0");
        assert_eq!(r.signature_url, "https://x/setup.exe.sig");
        assert!(parse_release(&release_json("v0.1.0"), &current).is_none());
        assert!(parse_release(&release_json("v0.0.9"), &current).is_none());
        assert!(parse_release(&release_json("nightly"), &current).is_none());
    }

    // Run with VAULTDESK_SIG_FILE, VAULTDESK_SIG and VAULTDESK_SIG_PUBKEY set to check OpenSSL-made signatures.
    #[test]
    #[ignore]
    fn openssl_signature_verifies() {
        let file = std::env::var("VAULTDESK_SIG_FILE").expect("VAULTDESK_SIG_FILE");
        let sig = std::fs::read_to_string(std::env::var("VAULTDESK_SIG").expect("VAULTDESK_SIG")).unwrap();
        let key = parse_public_key(&std::env::var("VAULTDESK_SIG_PUBKEY").expect("VAULTDESK_SIG_PUBKEY")).unwrap();
        let bytes = std::fs::read(&file).unwrap();
        verify(&bytes, &sig, &key).unwrap();
        let mut tampered = bytes.clone();
        tampered[0] ^= 1;
        assert!(verify(&tampered, &sig, &key).is_err());
    }

    #[test]
    fn signature_must_match_the_bytes() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let public = B64.encode(signing.verifying_key().to_bytes());
        let key = parse_public_key(&public).unwrap();
        let data = b"installer bytes";
        let sig = B64.encode(signing.sign(data).to_bytes());
        assert!(verify(data, &sig, &key).is_ok());
        assert!(verify(b"tampered bytes", &sig, &key).is_err());
        assert!(verify(data, "not-base64", &key).is_err());
    }
}
