use std::io::{ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rmpv::Value as Mp;
use rustls_platform_verifier::BuilderVerifierExt;
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::{Message, WebSocket};

use crate::api::ApiClient;
use crate::error::{Error, Result};

const HANDSHAKE: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";
const SIGNALR_PING: [u8; 3] = [0x02, 0x91, 0x06];
const PING_EVERY: Duration = Duration::from_secs(15);
const READ_TICK: Duration = Duration::from_secs(1);
const SILENCE_LIMIT: Duration = Duration::from_secs(70);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_BACKOFF: u64 = 300;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubEvent {
    Connected { reconnect: bool },
    CipherChanged(String),
    CipherDeleted(String),
    SyncNeeded,
}

pub fn hub_url(base: &str) -> String {
    match base {
        "https://vault.bitwarden.com" => "wss://notifications.bitwarden.com/hub".into(),
        "https://vault.bitwarden.eu" => "wss://notifications.bitwarden.eu/hub".into(),
        _ => {
            let ws = base.strip_prefix("https://").map(|rest| format!("wss://{rest}"));
            let ws = ws.or_else(|| base.strip_prefix("http://").map(|rest| format!("ws://{rest}")));
            format!("{}/notifications/hub", ws.unwrap_or_else(|| base.to_string()))
        }
    }
}

pub fn run(api: &ApiClient, stop: &AtomicBool, mut emit: impl FnMut(HubEvent)) {
    let mut failures = 0u32;
    let mut connected_once = false;
    let mut force_refresh = false;
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        match listen(api, stop, &mut emit, &mut connected_once, force_refresh) {
            Ok(()) => return,
            Err(e) => {
                log::info!("live sync disconnected: {e}");
                force_refresh = matches!(e, Error::SessionExpired);
            }
        }
        failures = if started.elapsed() > Duration::from_secs(120) { 0 } else { failures + 1 };
        let wait = (5u64 << failures.min(6)).min(MAX_BACKOFF);
        for _ in 0..wait {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

fn listen(
    api: &ApiClient,
    stop: &AtomicBool,
    emit: &mut impl FnMut(HubEvent),
    connected_once: &mut bool,
    force_refresh: bool,
) -> Result<()> {
    let token = api.access_token(force_refresh)?;
    let (mut ws, socket) = open(api, &token)?;
    ws.send(Message::text(HANDSHAKE)).map_err(ws_error)?;
    let asked = Instant::now();
    // Vaultwarden pings as soon as the socket opens, often before its handshake reply.
    let reply = loop {
        match ws.read().map_err(ws_error)? {
            Message::Text(text) => break text.as_bytes().to_vec(),
            Message::Binary(data) => break data.to_vec(),
            Message::Close(_) => return Err(Error::Network("the notification hub closed the connection".into())),
            _ if asked.elapsed() > CONNECT_TIMEOUT => break Vec::new(),
            _ => {}
        }
    };
    let Some(end) = reply.iter().position(|&b| b == 0x1e) else {
        return Err(Error::Protocol("the notification hub did not answer the handshake".into()));
    };
    if String::from_utf8_lossy(&reply[..end]).contains("error") {
        return Err(Error::Protocol("the notification hub refused the connection".into()));
    }
    log::info!("live sync connected");
    emit(HubEvent::Connected { reconnect: *connected_once });
    *connected_once = true;
    let own_device = api.device_identifier().to_string();
    for event in parse_frames(&reply[end + 1..], &own_device) {
        emit(event);
    }

    socket.set_read_timeout(Some(READ_TICK))?;
    let (mut last_ping, mut last_heard) = (Instant::now(), Instant::now());
    loop {
        if stop.load(Ordering::Relaxed) {
            let _ = ws.close(None);
            let _ = ws.flush();
            return Ok(());
        }
        if last_heard.elapsed() > SILENCE_LIMIT {
            return Err(Error::Network("the notification hub stopped answering".into()));
        }
        if last_ping.elapsed() >= PING_EVERY {
            ws.send(Message::binary(SIGNALR_PING.to_vec())).map_err(ws_error)?;
            last_ping = Instant::now();
        }
        match ws.read() {
            Ok(Message::Binary(data)) => {
                last_heard = Instant::now();
                let events = parse_frames(&data, &own_device);
                log::debug!("live sync received {} bytes: {events:?}", data.len());
                for event in events {
                    emit(event);
                }
            }
            Ok(Message::Close(_)) => return Err(Error::Network("the notification hub closed the connection".into())),
            Ok(_) => last_heard = Instant::now(),
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                let _ = ws.flush();
            }
            Err(e) => return Err(ws_error(e)),
        }
    }
}

trait Transport: Read + Write + Send {}
impl<T: Read + Write + Send> Transport for T {}

fn tls_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let tls_error = |e: rustls::Error| Error::Network(format!("TLS setup failed: {e}"));
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_platform_verifier()
        .map_err(tls_error)?
        .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

fn open(api: &ApiClient, token: &str) -> Result<(WebSocket<Box<dyn Transport>>, TcpStream)> {
    let url = hub_url(api.base_url());
    let mut request = format!("{url}?access_token={token}").into_client_request().map_err(ws_error)?;
    let header = |v: &str| HeaderValue::from_str(v).map_err(|_| Error::Protocol("invalid header value".into()));
    request.headers_mut().insert("Authorization", header(&format!("Bearer {token}"))?);
    // Cloudflare Access headers belong to the user's own server only, never to bitwarden.com's notification hosts.
    if url.ends_with("/notifications/hub") {
        for h in api.custom_headers() {
            let name = tungstenite::http::HeaderName::from_bytes(h.name.trim().as_bytes())
                .map_err(|_| Error::Protocol(format!("invalid header name {}", h.name)))?;
            request.headers_mut().insert(name, header(h.value.trim())?);
        }
    }
    let uri = request.uri().clone();
    let host = uri.host().ok_or_else(|| Error::Protocol("the server URL has no host".into()))?.to_string();
    let secure = uri.scheme_str() == Some("wss");
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });

    let mut last_error = None;
    let mut socket = None;
    for addr in (host.as_str(), port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => {
                socket = Some(s);
                break;
            }
            Err(e) => last_error = Some(e),
        }
    }
    let socket = socket.ok_or_else(|| {
        Error::Network(last_error.map_or_else(|| format!("could not resolve {host}"), |e| e.to_string()))
    })?;
    socket.set_nodelay(true)?;
    socket.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    socket.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    let handle = socket.try_clone()?;

    let stream: Box<dyn Transport> = if secure {
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| Error::Protocol(format!("invalid host name {host}")))?;
        let conn = rustls::ClientConnection::new(tls_config()?, name)
            .map_err(|e| Error::Network(format!("TLS setup failed: {e}")))?;
        Box::new(rustls::StreamOwned::new(conn, socket))
    } else {
        Box::new(socket)
    };
    let (ws, _) = tungstenite::client(request, stream).map_err(|e| match e {
        tungstenite::HandshakeError::Failure(e) => ws_error(e),
        tungstenite::HandshakeError::Interrupted(_) => Error::Network("the notification hub timed out".into()),
    })?;
    Ok((ws, handle))
}

fn ws_error(e: tungstenite::Error) -> Error {
    match e {
        tungstenite::Error::Http(resp) => {
            let location = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or_default();
            if location.contains("cloudflareaccess.com") || location.contains("/cdn-cgi/access/") {
                return Error::CloudflareAccess;
            }
            match resp.status().as_u16() {
                401 => Error::SessionExpired,
                status => Error::Server { status, message: "The notification hub refused the connection.".into() },
            }
        }
        other => Error::Network(other.to_string()),
    }
}

fn read_length(data: &[u8]) -> Option<(usize, usize)> {
    let mut length = 0usize;
    for (i, &b) in data.iter().take(5).enumerate() {
        length |= usize::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Some((length, i + 1));
        }
    }
    None
}

fn parse_frames(mut data: &[u8], own_device: &str) -> Vec<HubEvent> {
    let mut events = Vec::new();
    while let Some((length, prefix)) = read_length(data) {
        let Some(end) = prefix.checked_add(length) else { break };
        let Some(body) = data.get(prefix..end) else { break };
        events.extend(decode(body, own_device));
        data = &data[end..];
    }
    events
}

fn field<'a>(map: &'a [(Mp, Mp)], key: &str) -> Option<&'a Mp> {
    map.iter().find(|(k, _)| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(key))).map(|(_, v)| v)
}

fn decode(mut body: &[u8], own_device: &str) -> Option<HubEvent> {
    let message = rmpv::decode::read_value(&mut body).ok()?;
    let parts = message.as_array()?;
    if parts.first()?.as_u64()? != 1 || parts.get(3)?.as_str()? != "ReceiveMessage" {
        return None;
    }
    let update = parts.get(4)?.as_array()?.first()?.as_map()?;
    if field(update, "ContextId").and_then(Mp::as_str) == Some(own_device) {
        return None;
    }
    let id = field(update, "Payload").and_then(Mp::as_map).and_then(|p| field(p, "Id")).and_then(Mp::as_str);
    let id = id.map(String::from);
    match field(update, "Type")?.as_u64()? {
        0 | 1 => Some(id.map_or(HubEvent::SyncNeeded, HubEvent::CipherChanged)),
        2 | 9 => Some(id.map_or(HubEvent::SyncNeeded, HubEvent::CipherDeleted)),
        3..=8 | 10..=14 => Some(HubEvent::SyncNeeded),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(update_type: i64, context: Option<&str>, payload: Vec<(Mp, Mp)>) -> Vec<u8> {
        let message = Mp::Array(vec![
            1.into(),
            Mp::Map(vec![]),
            Mp::Nil,
            "ReceiveMessage".into(),
            Mp::Array(vec![Mp::Map(vec![
                ("ContextId".into(), context.map_or(Mp::Nil, Mp::from)),
                ("Type".into(), update_type.into()),
                ("Payload".into(), Mp::Map(payload)),
            ])]),
        ]);
        let mut body = Vec::new();
        rmpv::encode::write_value(&mut body, &message).unwrap();
        let mut out = Vec::new();
        let mut size = body.len();
        loop {
            let byte = (size & 0x7f) as u8;
            size >>= 7;
            out.push(if size > 0 { byte | 0x80 } else { byte });
            if size == 0 {
                break;
            }
        }
        out.extend(body);
        out
    }

    fn cipher(id: &str) -> Vec<(Mp, Mp)> {
        vec![("Id".into(), id.into()), ("UserId".into(), "u1".into()), ("RevisionDate".into(), "2026-12-02".into())]
    }

    #[test]
    fn reads_vaultwarden_updates() {
        let mut data = frame(0, Some("other-device"), cipher("c1"));
        data.extend(frame(1, None, cipher("c2")));
        data.extend(frame(9, None, cipher("c3")));
        data.extend(frame(8, None, vec![("Id".into(), "f1".into())]));
        data.extend(frame(5, None, vec![("UserId".into(), "u1".into())]));
        data.extend(frame(12, None, cipher("send")));
        data.extend(SIGNALR_PING);
        assert_eq!(
            parse_frames(&data, "this-device"),
            [
                HubEvent::CipherChanged("c1".into()),
                HubEvent::CipherChanged("c2".into()),
                HubEvent::CipherDeleted("c3".into()),
                HubEvent::SyncNeeded,
                HubEvent::SyncNeeded,
                HubEvent::SyncNeeded,
            ]
        );
    }

    #[test]
    fn skips_own_changes_and_long_frames_parse() {
        assert!(parse_frames(&frame(0, Some("this-device"), cipher("c1")), "this-device").is_empty());
        let long_id = "x".repeat(300);
        assert_eq!(parse_frames(&frame(0, None, cipher(&long_id)), "this-device"), [HubEvent::CipherChanged(long_id)]);
        assert!(parse_frames(&[0x85], "d").is_empty());
        assert!(parse_frames(&[0x05, 0x91], "d").is_empty());
    }

    // Reaches Bitwarden's public notification hub with a made-up token.
    #[test]
    #[ignore]
    fn public_hub_rejects_a_bad_token() {
        let device = crate::api::DeviceInfo::for_this_platform("test".into());
        let api = ApiClient::new("https://vault.bitwarden.com", Vec::new(), device).unwrap();
        let err = open(&api, "not-a-real-token").err().expect("the hub must refuse");
        assert!(matches!(err, Error::SessionExpired | Error::Server { .. }), "{err:?}");
    }

    #[test]
    fn hub_urls() {
        assert_eq!(hub_url("https://vault.example.com"), "wss://vault.example.com/notifications/hub");
        assert_eq!(hub_url("http://10.0.0.5:8080/vw"), "ws://10.0.0.5:8080/vw/notifications/hub");
        assert_eq!(hub_url("https://vault.bitwarden.com"), "wss://notifications.bitwarden.com/hub");
        assert_eq!(hub_url("https://vault.bitwarden.eu"), "wss://notifications.bitwarden.eu/hub");
    }
}
