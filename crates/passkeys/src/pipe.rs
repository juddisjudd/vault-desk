use std::fs::{File, OpenOptions};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use vault_desk_core::passkey_ipc::{Request, Response, pipe_name, read_message, write_message};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

pub type Failure = Box<dyn std::error::Error>;

const LAUNCH_WAIT: Duration = Duration::from_secs(30);
const BUSY_WAIT_MS: u32 = 2000;

enum ConnectError {
    NotRunning(std::io::Error),
    Other(Failure),
}

struct Connection {
    pipe: File,
    server_pid: u32,
}

pub fn ask(request: &Request) -> Result<Response, Failure> {
    let mut connection = match connect() {
        Ok(connection) => connection,
        Err(ConnectError::NotRunning(e)) => {
            log::info!("starting VaultDesk ({e})");
            launch_and_connect()?
        }
        Err(ConnectError::Other(e)) => return Err(e),
    };
    // Lets VaultDesk bring its prompt to the front over the browser that asked for the passkey.
    unsafe { AllowSetForegroundWindow(connection.server_pid) };
    write_message(&mut connection.pipe, request)?;
    Ok(read_message(&mut connection.pipe)?)
}

pub fn ask_if_running(request: &Request) -> Option<Response> {
    let mut connection = connect().ok()?;
    write_message(&mut connection.pipe, request).ok()?;
    read_message(&mut connection.pipe).ok()
}

fn open_pipe(name: &str) -> Result<File, ConnectError> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    for _ in 0..5 {
        match OpenOptions::new().read(true).write(true).open(name) {
            Ok(file) => return Ok(file),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                unsafe { WaitNamedPipeW(wide.as_ptr(), BUSY_WAIT_MS) };
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ConnectError::NotRunning(e)),
            Err(e) => return Err(ConnectError::Other(e.into())),
        }
    }
    Err(ConnectError::Other("the passkey pipe stayed busy".into()))
}

fn connect() -> Result<Connection, ConnectError> {
    let sid = user_sid().ok_or_else(|| ConnectError::Other("cannot read the Windows user".into()))?;
    let name = pipe_name(&sid);
    let pipe = open_pipe(&name)?;
    let (server_pid, server) = server_process(&pipe)
        .ok_or_else(|| ConnectError::Other("cannot identify the program behind the passkey pipe".into()))?;
    let expected = app_path().map_err(ConnectError::Other)?;
    if !same_file(&server, &expected) {
        return Err(ConnectError::Other(
            format!("the passkey pipe belongs to {}, not VaultDesk", server.display()).into(),
        ));
    }
    Ok(Connection { pipe, server_pid })
}

fn launch_and_connect() -> Result<Connection, Failure> {
    std::process::Command::new(app_path()?).spawn()?;
    let started = Instant::now();
    loop {
        std::thread::sleep(Duration::from_millis(250));
        match connect() {
            Ok(connection) => return Ok(connection),
            Err(ConnectError::Other(e)) => return Err(e),
            Err(ConnectError::NotRunning(e)) if started.elapsed() > LAUNCH_WAIT => {
                return Err(format!("VaultDesk did not start: {e}").into());
            }
            Err(ConnectError::NotRunning(_)) => {}
        }
    }
}

fn app_path() -> Result<PathBuf, Failure> {
    Ok(std::env::current_exe()?.with_file_name("vault-desk.exe"))
}

fn same_file(a: &Path, b: &Path) -> bool {
    matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

fn server_process(pipe: &File) -> Option<(u32, PathBuf)> {
    let mut pid = 0u32;
    unsafe {
        if GetNamedPipeServerProcessId(pipe.as_raw_handle() as HANDLE, &mut pid) == 0 {
            return None;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(process);
        ok.then(|| (pid, PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]))))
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
