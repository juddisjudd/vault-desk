use std::path::PathBuf;

use vault_desk_core::passkey_ipc::{Request, Response};

pub struct PasskeyRequest {
    pub ask: Request,
    pub reply: async_channel::Sender<Response>,
}

pub fn pipe_name() -> String {
    vault_desk_core::passkey_ipc::pipe_name(&crate::platform::user_sid().unwrap_or_default())
}

pub const NO_HELPER: &str = "This copy of VaultDesk has no passkey helper. Reinstall VaultDesk.";

pub fn helper_path() -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?.with_file_name("vault-desk-passkeys.exe");
    path.is_file().then_some(path)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderState {
    Missing,
    Disabled,
    Enabled,
}

pub fn provider_state() -> Result<ProviderState, String> {
    match run_helper("status")?.trim() {
        "enabled" => Ok(ProviderState::Enabled),
        "disabled" => Ok(ProviderState::Disabled),
        _ => Ok(ProviderState::Missing),
    }
}

pub fn register_provider(on: bool) -> Result<(), String> {
    run_helper(if on { "register" } else { "unregister" }).map(drop)
}

fn run_helper(command: &str) -> Result<String, String> {
    let helper = helper_path().ok_or(NO_HELPER)?;
    let output = std::process::Command::new(helper)
        .arg(command)
        .output()
        .map_err(|e| format!("VaultDesk could not run its passkey helper: {e}"))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
    }
    let error = String::from_utf8_lossy(&output.stderr).trim().to_string();
    log::error!("passkey helper {command}: {error}");
    Err(if error.contains("0x80073D54") {
        "Windows has not registered VaultDesk's passkey package. Reinstall VaultDesk.".to_string()
    } else {
        format!("Windows refused: {error}")
    })
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use vault_desk_core::passkey_ipc::{Refusal, Request, Response, read_message, write_message};
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    use super::PasskeyRequest;
    pub use crate::pipe_server::Server;
    use crate::pipe_server::{self, StartError};

    const ANSWER_TIMEOUT: Duration = Duration::from_secs(300);

    pub fn start(pipe: &str, helper: &Path, requests: async_channel::Sender<PasskeyRequest>) -> Result<Server, String> {
        let helper = helper.canonicalize().map_err(|_| super::NO_HELPER.to_string())?;
        pipe_server::start(pipe, move |file| serve(file, &helper, &requests)).map_err(|e| match e {
            StartError::InUse => "Another copy of VaultDesk already handles passkeys.".to_string(),
            StartError::Insecure => "VaultDesk could not secure the passkey pipe.".to_string(),
            StartError::Windows(code) => format!("VaultDesk could not start passkey support (Windows error {code})."),
        })
    }

    fn serve(mut pipe: File, helper: &Path, requests: &async_channel::Sender<PasskeyRequest>) {
        // Any program of this Windows user can open the pipe, so only VaultDesk's own helper may ask for a passkey.
        if client_path(&pipe).as_deref() != Some(helper) {
            log::warn!("passkeys: refused a client that is not the VaultDesk helper");
            return;
        }
        let ask = match read_message::<Request>(&mut pipe) {
            Ok(ask) => ask,
            Err(e) => {
                log::warn!("passkeys: {e}");
                return;
            }
        };
        let (reply, answer) = async_channel::bounded(1);
        let response = if requests.send_blocking(PasskeyRequest { ask, reply }).is_ok() {
            let deadline = Instant::now() + ANSWER_TIMEOUT;
            loop {
                match answer.try_recv() {
                    Ok(resp) => break resp,
                    Err(async_channel::TryRecvError::Closed) => break Response::Refused { reason: Refusal::Cancelled },
                    Err(async_channel::TryRecvError::Empty) => {
                        if Instant::now() >= deadline {
                            break Response::Refused { reason: Refusal::Cancelled };
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        } else {
            Response::Refused { reason: Refusal::Failed("VaultDesk is closing.".into()) }
        };
        if let Err(e) = write_message(&mut pipe, &response) {
            log::warn!("passkeys: {e}");
        }
    }

    fn client_path(pipe: &File) -> Option<PathBuf> {
        let mut pid = 0u32;
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut pid) } == 0 {
            return None;
        }
        crate::platform::process_path(pid)?.canonicalize().ok()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::PasskeyRequest;

    pub struct Server;

    pub fn start(_: &str, _: &std::path::Path, _: async_channel::Sender<PasskeyRequest>) -> Result<Server, String> {
        Err("Passkeys work on Windows only.".into())
    }
}

pub use imp::*;

pub const SUPPORTED: bool = cfg!(windows);

#[cfg(all(test, windows))]
mod tests {
    use std::path::Path;

    use vault_desk_core::passkey_ipc::{Request, Response, read_message, write_message};

    use super::start;

    fn ask_status(pipe: &str) -> Option<Response> {
        let mut client = std::fs::OpenOptions::new().read(true).write(true).open(pipe).unwrap();
        write_message(&mut client, &Request::Status).unwrap();
        read_message(&mut client).ok()
    }

    #[test]
    fn answers_the_helper_and_ignores_other_programs() {
        let pipe = format!(r"\\.\pipe\vaultdesk-passkey-test-{}", std::process::id());
        let (requests, incoming) = async_channel::unbounded();
        let this_exe = std::env::current_exe().unwrap();
        let server = start(&pipe, &this_exe, requests.clone()).unwrap();
        let answering = std::thread::spawn(move || {
            let request = incoming.recv_blocking().unwrap();
            assert_eq!(request.ask, Request::Status);
            request.reply.try_send(Response::Status { unlocked: true }).unwrap();
        });
        assert_eq!(ask_status(&pipe), Some(Response::Status { unlocked: true }));
        answering.join().unwrap();
        drop(server);

        let other = format!("{pipe}-other");
        let _server = start(&other, Path::new(r"C:\Windows\System32\cmd.exe"), requests).unwrap();
        assert_eq!(ask_status(&other), None);
    }
}
