use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::vault::{ItemKind, VaultItem};

const ICON_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const MISSING_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
pub const MAX_ICON_BYTES: u64 = 512 * 1024;

const PRIVATE_SUFFIXES: [&str; 12] = [
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".intranet",
    ".corp",
    ".localdomain",
    ".arpa",
    ".test",
    ".example",
    ".invalid",
    ".localhost",
];

pub fn icon_host(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let rest = match uri.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") => rest,
        Some(_) => return None,
        None => uri,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if host_port.starts_with('[') {
        return None;
    }
    let host = host_port.split_once(':').map_or(host_port, |(host, _)| host).trim_end_matches('.').to_ascii_lowercase();
    let well_formed = host.contains('.')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && !host.split('.').any(str::is_empty);
    let is_ip = host.chars().all(|c| c.is_ascii_digit() || c == '.');
    let private = PRIVATE_SUFFIXES.iter().any(|suffix| host.ends_with(suffix));
    (well_formed && !is_ip && !private).then_some(host)
}

pub fn item_icon_host(item: &VaultItem) -> Option<String> {
    if item.kind != ItemKind::Login || item.deleted {
        return None;
    }
    item.uris.iter().find_map(|u| icon_host(&u.uri))
}

pub fn looks_like_image(bytes: &[u8]) -> bool {
    const SIGNATURES: [&[u8]; 4] = [b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"\x00\x00\x01\x00"];
    if SIGNATURES.iter().any(|s| bytes.starts_with(s)) {
        return true;
    }
    if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        return true;
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).to_ascii_lowercase();
    let head = head.trim_start();
    head.starts_with("<svg") || (head.starts_with("<?xml") && head.contains("<svg"))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Cached {
    Fresh(PathBuf),
    Missing,
    Stale(Option<PathBuf>),
}

#[derive(Clone, Debug)]
pub struct IconCache {
    dir: PathBuf,
}

impl IconCache {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn file(&self, host: &str, ext: &str) -> PathBuf {
        self.dir.join(format!("{host}.{ext}"))
    }

    pub fn lookup(&self, host: &str) -> Cached {
        let age = |p: &Path| {
            std::fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|t| SystemTime::now().duration_since(t).ok())
        };
        let icon = self.file(host, "icon");
        if let Some(age) = age(&icon) {
            return if age < ICON_TTL { Cached::Fresh(icon) } else { Cached::Stale(Some(icon)) };
        }
        match age(&self.file(host, "none")) {
            Some(age) if age < MISSING_TTL => Cached::Missing,
            _ => Cached::Stale(None),
        }
    }

    pub fn save(&self, host: &str, bytes: Option<&[u8]>) -> std::io::Result<Option<PathBuf>> {
        std::fs::create_dir_all(&self.dir)?;
        let (icon, none) = (self.file(host, "icon"), self.file(host, "none"));
        let Some(bytes) = bytes else {
            std::fs::write(&none, b"")?;
            let _ = std::fs::remove_file(&icon);
            return Ok(None);
        };
        let tmp = self.file(host, "tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &icon)?;
        let _ = std::fs::remove_file(&none);
        Ok(Some(icon))
    }

    pub fn clear(&self) -> std::io::Result<()> {
        match std::fs::remove_dir_all(&self.dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_public_hosts_only() {
        let cases = [
            ("https://github.com/login", Some("github.com")),
            ("HTTPS://User:pw@Dash.Cloudflare.com:443/x?y#z", Some("dash.cloudflare.com")),
            ("store.steampowered.com", Some("store.steampowered.com")),
            ("https://example.com.", Some("example.com")),
            ("192.168.1.1", None),
            ("http://10.0.0.1:8006", None),
            ("https://[::1]/", None),
            ("http://tower.local", None),
            ("https://pve.home.arpa:8006", None),
            ("https://bankofthepines.example", None),
            ("http://localhost:8080", None),
            ("androidapp://com.example.app", None),
            ("ftp://files.example.org", None),
            ("intranet", None),
            ("https://bad_host.com", None),
            ("", None),
        ];
        for (uri, expected) in cases {
            assert_eq!(icon_host(uri).as_deref(), expected, "{uri}");
        }
    }

    #[test]
    fn recognises_image_bytes() {
        assert!(looks_like_image(b"\x89PNG\r\n\x1a\nrest"));
        assert!(looks_like_image(b"\x00\x00\x01\x00\x01\x00"));
        assert!(looks_like_image(b"RIFF\x10\x00\x00\x00WEBPVP8 "));
        assert!(looks_like_image(b"  <svg xmlns=\"http://www.w3.org/2000/svg\"/>"));
        assert!(looks_like_image(b"<?xml version=\"1.0\"?>\n<svg/>"));
        assert!(!looks_like_image(b"<!doctype html><html>Not found</html>"));
        assert!(!looks_like_image(b"RIFF\x10\x00\x00\x00WAVEfmt "));
        assert!(!looks_like_image(b""));
    }

    #[test]
    fn cache_round_trip_and_clear() {
        let dir = std::env::temp_dir().join(format!("vaultdesk-icons-{}", uuid::Uuid::new_v4()));
        let cache = IconCache::new(dir.clone());
        assert_eq!(cache.lookup("github.com"), Cached::Stale(None));

        let path = cache.save("github.com", Some(b"\x89PNG")).unwrap().unwrap();
        assert_eq!(cache.lookup("github.com"), Cached::Fresh(path.clone()));
        assert_eq!(std::fs::read(&path).unwrap(), b"\x89PNG");

        assert_eq!(cache.save("github.com", None).unwrap(), None);
        assert_eq!(cache.lookup("github.com"), Cached::Missing);
        assert!(!path.exists());

        cache.clear().unwrap();
        assert!(!dir.exists());
        cache.clear().unwrap();
    }
}
