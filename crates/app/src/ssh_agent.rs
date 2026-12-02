use std::sync::mpsc;

pub enum Ask {
    List,
    Sign { key: Vec<u8>, data: Vec<u8>, flags: u32 },
}

pub struct AgentRequest {
    pub ask: Ask,
    pub client: String,
    pub reply: mpsc::SyncSender<Vec<u8>>,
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
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use vault_desk_core::ssh_agent::{MAX_MESSAGE, Request, failure, parse_request};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    use super::{AgentRequest, Ask};

    const ANSWER_TIMEOUT: Duration = Duration::from_secs(120);

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct Descriptor(usize);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    fn user_sid() -> Option<String> {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return None;
            }
            let mut size = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut size) != 0;
            CloseHandle(token);
            if !ok {
                return None;
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut text: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
                return None;
            }
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text as _);
            Some(sid)
        }
    }

    // Only this Windows user may connect, so other accounts on the PC cannot ask for signatures.
    fn user_only_descriptor() -> Option<Descriptor> {
        let sddl = wide(&format!("D:P(A;;GA;;;{})", user_sid()?));
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then(|| Descriptor(descriptor as usize))
    }

    fn create_instance(name: &[u16], descriptor: &Descriptor, first: bool) -> Result<HANDLE, u32> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0 as _,
            bInheritHandle: 0,
        };
        let first_flag = if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        let pipe = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | first_flag,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                &attributes,
            )
        };
        if pipe == INVALID_HANDLE_VALUE { Err(unsafe { GetLastError() }) } else { Ok(pipe) }
    }

    pub struct Server {
        pipe: String,
        stop: Arc<AtomicBool>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = std::fs::OpenOptions::new().read(true).write(true).open(&self.pipe);
        }
    }

    pub fn start(pipe: &str, requests: async_channel::Sender<AgentRequest>) -> Result<Server, String> {
        let descriptor = user_only_descriptor().ok_or("VaultDesk could not secure the SSH agent pipe.")?;
        let name = wide(pipe);
        let first = create_instance(&name, &descriptor, true).map_err(|code| match code {
            ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY => "Another SSH agent is already running. This is usually the \
                Windows service OpenSSH Authentication Agent. Stop it and set it to Disabled in Services, then turn \
                this off and on again."
                .to_string(),
            code => format!("VaultDesk could not start the SSH agent (Windows error {code})."),
        })?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let first = first as usize;
        std::thread::spawn(move || accept(name, descriptor, first, stopped, requests));
        Ok(Server { pipe: pipe.to_string(), stop })
    }

    fn accept(
        name: Vec<u16>,
        descriptor: Descriptor,
        first: usize,
        stop: Arc<AtomicBool>,
        requests: async_channel::Sender<AgentRequest>,
    ) {
        let mut pipe = first as HANDLE;
        loop {
            let connected =
                unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            let file = unsafe { File::from_raw_handle(pipe as _) };
            if stop.load(Ordering::SeqCst) {
                return;
            }
            if connected {
                let requests = requests.clone();
                std::thread::spawn(move || serve(file, requests));
            }
            pipe = match create_instance(&name, &descriptor, false) {
                Ok(pipe) => pipe,
                Err(code) => {
                    log::error!("ssh agent: CreateNamedPipeW failed ({code})");
                    return;
                }
            };
        }
    }

    fn client_name(pipe: &File) -> String {
        unsafe {
            let mut pid = 0u32;
            if GetNamedPipeClientProcessId(pipe.as_raw_handle() as _, &mut pid) == 0 {
                return String::new();
            }
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return String::new();
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
            CloseHandle(process);
            if !ok {
                return String::new();
            }
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            path.rsplit(['\\', '/']).next().unwrap_or_default().to_string()
        }
    }

    fn ask(requests: &async_channel::Sender<AgentRequest>, ask: Ask, client: &str) -> Vec<u8> {
        let (reply, answer) = mpsc::sync_channel(1);
        if requests.send_blocking(AgentRequest { ask, client: client.to_string(), reply }).is_err() {
            return failure();
        }
        answer.recv_timeout(ANSWER_TIMEOUT).unwrap_or_else(|_| failure())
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
            request.reply.send(vault_desk_core::ssh_agent::identities_answer(&[])).unwrap();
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
