use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::Rng as _;
use sha2::{Digest, Sha256};

use crate::api::{ApiClient, CLIENT_NAME};
use crate::error::{Error, Result};
use crate::two_factor::query_param;

// Vaultwarden and Bitwarden accept only these loopback addresses as the desktop app's SSO return address.
pub const CALLBACK_PORTS: std::ops::RangeInclusive<u16> = 8065..=8070;
const WAIT_LIMIT: Duration = Duration::from_secs(10 * 60);

const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>VaultDesk</title>\
<body style=\"font-family:system-ui,sans-serif;margin:3rem\"><h1>You are signed in</h1>\
<p>Close this tab and go back to VaultDesk.</p></body>";
const FAILED_PAGE: &str = "<!doctype html><meta charset=utf-8><title>VaultDesk</title>\
<body style=\"font-family:system-ui,sans-serif;margin:3rem\"><h1>Sign-in did not finish</h1>\
<p>Go back to VaultDesk to see what went wrong.</p></body>";

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub struct SsoRequest {
    pub authorize_url: String,
    pub redirect_uri: String,
    pub code_verifier: String,
    state: String,
    listeners: Vec<TcpListener>,
}

impl SsoRequest {
    pub fn start(api: &ApiClient, identifier: &str) -> Result<Self> {
        let sso_token = api.sso_prevalidate(identifier)?;
        let (port, listeners) = CALLBACK_PORTS
            .clone()
            .find_map(|port| {
                let v4 = TcpListener::bind(("127.0.0.1", port)).ok()?;
                let v6 = match TcpListener::bind(("::1", port)) {
                    Ok(listener) => Some(listener),
                    Err(e) if e.kind() == ErrorKind::AddrNotAvailable => None,
                    Err(_) => return None,
                };
                Some((port, std::iter::once(v4).chain(v6).collect::<Vec<_>>()))
            })
            .ok_or_else(|| {
                Error::Unsupported("Ports 8065 to 8070 are all in use, so the SSO sign-in cannot return here.".into())
            })?;
        for listener in &listeners {
            listener.set_nonblocking(true)?;
        }
        let redirect_uri = format!("http://localhost:{port}");
        let code_verifier = random_token(48);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
        let state = random_token(24);
        let authorize_url = format!(
            "{}/identity/connect/authorize?client_id={CLIENT_NAME}&redirect_uri={}&response_type=code\
             &scope=api%20offline_access&state={state}&code_challenge={challenge}&code_challenge_method=S256\
             &response_mode=query&domain_hint={}&ssoToken={}",
            api.base_url(),
            url_encode(&redirect_uri),
            url_encode(identifier.trim()),
            url_encode(&sso_token),
        );
        Ok(Self { authorize_url, redirect_uri, code_verifier, state, listeners })
    }

    pub fn wait_for_code(&self, cancel: &AtomicBool) -> Result<String> {
        let deadline = Instant::now() + WAIT_LIMIT;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Unsupported("SSO sign-in was cancelled.".into()));
            }
            if Instant::now() > deadline {
                return Err(Error::Unsupported("The SSO sign-in took too long. Try again.".into()));
            }
            for listener in &self.listeners {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Some(result) = self.answer(stream) {
                            return result;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn answer(&self, mut stream: TcpStream) -> Option<Result<String>> {
        stream.set_nonblocking(false).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).ok()?;
        let request = String::from_utf8_lossy(&buf[..n]);
        let target = request.lines().next()?.split_whitespace().nth(1)?.to_string();
        let reply = |status: &str, body: &str| {
            let mut stream = &stream;
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        };
        if query_param(&target, "state").as_deref() != Some(self.state.as_str()) {
            reply("404 Not Found", "");
            return None;
        }
        match query_param(&target, "code").filter(|c| !c.is_empty()) {
            Some(code) => {
                reply("200 OK", DONE_PAGE);
                Some(Ok(code))
            }
            None => {
                reply("200 OK", FAILED_PAGE);
                let reason = query_param(&target, "error_description")
                    .or_else(|| query_param(&target, "error"))
                    .unwrap_or_else(|| "no reason given".into());
                Some(Err(Error::Unsupported(format!("The SSO sign-in failed: {reason}"))))
            }
        }
    }
}

pub fn token_email(access_token: &str) -> Option<String> {
    let payload = access_token.split('.').nth(1)?;
    let claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    claims.get("email").and_then(serde_json::Value::as_str).map(String::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(listeners: Vec<TcpListener>) -> SsoRequest {
        SsoRequest {
            authorize_url: String::new(),
            redirect_uri: String::new(),
            code_verifier: String::new(),
            state: "st4te".into(),
            listeners,
        }
    }

    fn get(port: u16, path: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn callback_ignores_strangers_and_returns_the_code() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let req = request(vec![listener]);
        let client = std::thread::spawn(move || {
            let favicon = get(port, "/favicon.ico");
            let page = get(port, "/?code=abc%3D&state=st4te&iss=x");
            (favicon, page)
        });
        let code = req.wait_for_code(&AtomicBool::new(false)).unwrap();
        let (favicon, page) = client.join().unwrap();
        assert_eq!(code, "abc=");
        assert!(favicon.starts_with("HTTP/1.1 404"));
        assert!(page.contains("You are signed in"));
    }

    #[test]
    fn callback_reports_provider_errors_and_cancel() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let req = request(vec![listener]);
        let client = std::thread::spawn(move || get(port, "/?state=st4te&error=access_denied"));
        let err = req.wait_for_code(&AtomicBool::new(false)).unwrap_err();
        client.join().unwrap();
        assert!(err.to_string().contains("access_denied"));
        assert!(req.wait_for_code(&AtomicBool::new(true)).is_err());
    }

    #[test]
    fn reads_email_from_access_token() {
        let payload = URL_SAFE_NO_PAD.encode(br#"{"email":"sso@example.com","sub":"1"}"#);
        assert_eq!(token_email(&format!("h.{payload}.s")).as_deref(), Some("sso@example.com"));
        assert_eq!(url_encode("http://localhost:8065"), "http%3A%2F%2Flocalhost%3A8065");
    }
}
