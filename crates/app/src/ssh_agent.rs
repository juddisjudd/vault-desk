pub enum Ask {
    List,
    Sign { key: Vec<u8>, data: Vec<u8>, flags: u32 },
}

pub struct AgentRequest {
    pub ask: Ask,
    pub client: String,
    pub reply: async_channel::Sender<Vec<u8>>,
}

pub fn pipe_name() -> String {
    #[cfg(debug_assertions)]
    if let Ok(name) = std::env::var("VAULTDESK_SSH_PIPE") {
        return name;
    }
    r"\\.\pipe\openssh-ssh-agent".to_string()
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::time::{Duration, Instant};

    use vault_desk_core::ssh_agent::{MAX_MESSAGE, Request, failure, parse_request};
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

    use super::{AgentRequest, Ask};
    pub use crate::pipe_server::Server;
    use crate::pipe_server::{self, StartError};

    const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

    pub fn start(pipe: &str, requests: async_channel::Sender<AgentRequest>) -> Result<Server, String> {
        pipe_server::start(pipe, move |file| serve(file, requests.clone())).map_err(|e| match e {
            StartError::InUse => "Another SSH agent is already running. This is usually the Windows service OpenSSH \
                Authentication Agent. Stop it and set it to Disabled in Services, then turn this off and on again."
                .to_string(),
            StartError::Insecure => "VaultDesk could not secure the SSH agent pipe.".to_string(),
            StartError::Windows(code) => format!("VaultDesk could not start the SSH agent (Windows error {code})."),
        })
    }

    fn client_name(pipe: &File) -> String {
        let mut pid = 0u32;
        if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut pid) } == 0 {
            return String::new();
        }
        crate::platform::process_name(pid)
    }

    fn ask(requests: &async_channel::Sender<AgentRequest>, ask: Ask, client: &str) -> Vec<u8> {
        let (reply, answer) = async_channel::bounded(1);
        if requests.send_blocking(AgentRequest { ask, client: client.to_string(), reply }).is_err() {
            return failure();
        }
        let deadline = Instant::now() + ANSWER_TIMEOUT;
        loop {
            match answer.try_recv() {
                Ok(bytes) => return bytes,
                Err(async_channel::TryRecvError::Closed) => return failure(),
                Err(async_channel::TryRecvError::Empty) => {
                    if Instant::now() >= deadline {
                        return failure();
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    fn serve(mut pipe: File, requests: async_channel::Sender<AgentRequest>) {
        let client = client_name(&pipe);
        loop {
            let mut len = [0u8; 4];
            if pipe.read_exact(&mut len).is_err() {
                return;
            }
            let len = u32::from_be_bytes(len) as usize;
            if len == 0 || len > MAX_MESSAGE {
                return;
            }
            let mut message = vec![0; len];
            if pipe.read_exact(&mut message).is_err() {
                return;
            }
            let answer = match parse_request(&message) {
                Ok(Request::List) => ask(&requests, Ask::List, &client),
                Ok(Request::Sign { key, data, flags }) => ask(&requests, Ask::Sign { key, data, flags }, &client),
                _ => failure(),
            };
            if pipe.write_all(&answer).is_err() {
                return;
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::AgentRequest;

    pub struct Server;

    pub fn start(_: &str, _: async_channel::Sender<AgentRequest>) -> Result<Server, String> {
        Err("The SSH agent works on Windows only.".into())
    }
}

pub use imp::*;

pub const SUPPORTED: bool = cfg!(windows);

#[cfg(all(test, windows))]
mod tests {
    use std::io::{Read, Write};

    use super::*;

    #[test]
    fn answers_on_the_pipe_and_refuses_a_second_agent() {
        let pipe = format!(r"\\.\pipe\vaultdesk-test-{}", std::process::id());
        let (requests, incoming) = async_channel::unbounded();
        let _server = start(&pipe, requests.clone()).unwrap();
        assert!(start(&pipe, requests).err().unwrap().contains("Another SSH agent"));
        let answering = std::thread::spawn(move || {
            let request = incoming.recv_blocking().unwrap();
            assert!(matches!(request.ask, Ask::List));
            request.reply.try_send(vault_desk_core::ssh_agent::identities_answer(&[])).unwrap();
        });
        let mut client = std::fs::OpenOptions::new().read(true).write(true).open(&pipe).unwrap();
        client.write_all(&[0, 0, 0, 1, 11]).unwrap();
        let mut answer = [0u8; 9];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(answer, [0, 0, 0, 5, 12, 0, 0, 0, 0]);
        client.write_all(&[0, 0, 0, 1, 99]).unwrap();
        let mut refused = [0u8; 5];
        client.read_exact(&mut refused).unwrap();
        assert_eq!(refused, [0, 0, 0, 1, 5]);
        answering.join().unwrap();
    }
}
