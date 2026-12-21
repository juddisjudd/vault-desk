use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use vault_desk_core::store::Store;

const LOCK_FILE: &str = "instance.lock";
const SOCKET_FILE: &str = "instance.sock";

pub struct Instance {
    _lock: Option<File>,
}

// Holds the lock file for the life of the process; a second launch hands over its link and shows this one.
// The lock and the socket sit in the data folder, which only this user can open.
pub fn claim_single_instance(
    profile: Option<&str>,
    link: Option<String>,
    messages: mpsc::Sender<Option<String>>,
) -> Option<Instance> {
    let unguarded = Some(Instance { _lock: None });
    let dir = match Store::open_profile(profile) {
        Ok(store) => store.dir().to_path_buf(),
        Err(e) => {
            log::error!("single instance: {e}");
            return unguarded;
        }
    };
    let lock = match File::options().create(true).append(true).open(dir.join(LOCK_FILE)) {
        Ok(lock) => lock,
        Err(e) => {
            log::error!("single instance: cannot open the lock file: {e}");
            return unguarded;
        }
    };
    let socket = dir.join(SOCKET_FILE);
    match lock.try_lock() {
        Ok(()) => {
            let _ = std::fs::remove_file(&socket);
            match UnixListener::bind(&socket) {
                Ok(listener) => {
                    let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600));
                    std::thread::spawn(move || serve(listener, messages));
                }
                Err(e) => log::error!("single instance: cannot listen for a second launch: {e}"),
            }
            Some(Instance { _lock: Some(lock) })
        }
        Err(TryLockError::WouldBlock) => {
            notify(&socket, link.as_deref().unwrap_or_default());
            None
        }
        Err(TryLockError::Error(e)) => {
            log::error!("single instance: cannot lock: {e}");
            unguarded
        }
    }
}

fn notify(socket: &Path, link: &str) {
    for _ in 0..10 {
        if let Ok(mut stream) = UnixStream::connect(socket) {
            let _ = stream.write_all(link.as_bytes());
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    log::error!("could not reach the running VaultDesk");
}

fn serve(listener: UnixListener, messages: mpsc::Sender<Option<String>>) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::new();
        let _ = stream.take(4096).read_to_end(&mut buf);
        let link = String::from_utf8_lossy(&buf).trim().to_string();
        if messages.send((!link.is_empty()).then_some(link)).is_err() {
            return;
        }
    }
}
