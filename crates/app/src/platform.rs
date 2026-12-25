use std::sync::mpsc;

use gpui_kit::*;

pub enum TrayCommand {
    Show,
    Lock,
    Quit,
}

pub enum SystemEvent {
    Locked,
    // The sender is answered once the vault has locked, so the computer does not sleep with keys in memory.
    Suspending(mpsc::SyncSender<()>),
}

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(not(windows))]
mod unix;

#[cfg(windows)]
mod imp {
    use std::cell::RefCell;
    use std::io::{Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::sync::mpsc;
    use std::time::Duration;

    use gpui_kit::Window;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE,
        LPARAM, LRESULT, LocalFree, WPARAM,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        SE_KERNEL_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_INBOUND};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
    use windows_sys::Win32::System::RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, GetCurrentProcess, INFINITE, OpenEventW, OpenProcess,
        OpenProcessToken, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, SetEvent, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ASFW_ANY, AllowSetForegroundWindow, CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW,
        DispatchMessageW, GetMessageW, HWND_MESSAGE, HWND_NOTOPMOST, HWND_TOPMOST, IsIconic, MSG, PBT_APMSUSPEND,
        RegisterClassW, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetForegroundWindow,
        SetWindowDisplayAffinity, SetWindowPos, ShowWindow, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE,
        WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
    };
    use winreg::RegKey;
    use winreg::enums::{HKEY_CLASSES_ROOT, HKEY_CURRENT_USER};

    use super::{SystemEvent, TrayCommand};

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE: &str = "VaultDesk";
    const LINK_SCHEME_KEY: &str = r"Software\Classes\bitwarden";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn hwnd(window: &Window) -> Option<windows_sys::Win32::Foundation::HWND> {
        match HasWindowHandle::window_handle(window).ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get() as _),
            _ => None,
        }
    }

    pub fn process_name(pid: u32) -> String {
        process_path(pid)
            .and_then(|path| path.file_name().map(|name| name.to_string_lossy().into_owned()))
            .unwrap_or_default()
    }

    pub fn process_path(pid: u32) -> Option<std::path::PathBuf> {
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0;
            CloseHandle(process);
            ok.then(|| String::from_utf16_lossy(&buf[..len as usize]).into())
        }
    }

    pub fn window_handle(window: &Window) -> Option<isize> {
        hwnd(window).map(|h| h as isize)
    }

    pub fn hide_window(window: &Window) {
        if let Some(h) = hwnd(window) {
            unsafe { ShowWindow(h, SW_HIDE) };
        }
    }

    pub fn show_window(window: &Window) {
        if let Some(h) = hwnd(window) {
            unsafe {
                ShowWindow(h, SW_SHOW);
                if IsIconic(h) != 0 {
                    ShowWindow(h, SW_RESTORE);
                }
                SetForegroundWindow(h);
            }
        }
    }

    pub fn set_capture_protection(window: &Window, protect: bool) {
        let Some(h) = hwnd(window) else { return };
        unsafe {
            if !protect {
                SetWindowDisplayAffinity(h, WDA_NONE);
            } else if SetWindowDisplayAffinity(h, WDA_EXCLUDEFROMCAPTURE) == 0 {
                // Windows 10 before version 2004 lacks WDA_EXCLUDEFROMCAPTURE; WDA_MONITOR blacks the window out.
                SetWindowDisplayAffinity(h, WDA_MONITOR);
            }
        }
    }

    pub fn set_always_on_top(window: &Window, on: bool) {
        if let Some(h) = hwnd(window) {
            let after = if on { HWND_TOPMOST } else { HWND_NOTOPMOST };
            unsafe { SetWindowPos(h, after, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE) };
        }
    }

    thread_local! {
        static SYSTEM_EVENTS: RefCell<Option<mpsc::Sender<SystemEvent>>> = const { RefCell::new(None) };
    }

    unsafe extern "system" fn system_event_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let event = match (msg, wparam as u32) {
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) => Some((SystemEvent::Locked, None)),
            (WM_POWERBROADCAST, PBT_APMSUSPEND) => {
                let (ack, done) = mpsc::sync_channel(1);
                Some((SystemEvent::Suspending(ack), Some(done)))
            }
            _ => None,
        };
        if let Some((event, done)) = event {
            let sent = SYSTEM_EVENTS.with(|s| s.borrow().as_ref().is_some_and(|tx| tx.send(event).is_ok()));
            if let (true, Some(done)) = (sent, done) {
                let _ = done.recv_timeout(Duration::from_millis(1500));
            }
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn watch_system_events() -> mpsc::Receiver<SystemEvent> {
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new().name("system-events".into()).spawn(move || unsafe {
            let class = wide("VaultDeskSystemEvents");
            let instance = GetModuleHandleW(std::ptr::null());
            let wc = WNDCLASSW {
                lpfnWndProc: Some(system_event_proc),
                hInstance: instance,
                lpszClassName: class.as_ptr(),
                ..Default::default()
            };
            if RegisterClassW(&wc) == 0 {
                log::error!("system events: RegisterClassW failed ({})", GetLastError());
                return;
            }
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                log::error!("system events: CreateWindowExW failed ({})", GetLastError());
                return;
            }
            SYSTEM_EVENTS.with(|s| *s.borrow_mut() = Some(tx));
            if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
                log::error!("system events: no session lock notifications ({})", GetLastError());
            }
            if RegisterSuspendResumeNotification(hwnd, DEVICE_NOTIFY_WINDOW_HANDLE) == 0 {
                log::error!("system events: no sleep notifications ({})", GetLastError());
            }
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                DispatchMessageW(&msg);
            }
        });
        if let Err(e) = spawned {
            log::error!("system events: {e}");
        }
        rx
    }

    pub fn autostart_enabled() -> bool {
        RegKey::predef(HKEY_CURRENT_USER).open_subkey(RUN_KEY).and_then(|k| k.get_value::<String, _>(RUN_VALUE)).is_ok()
    }

    pub fn set_autostart(enabled: bool, hidden: bool) -> Result<(), String> {
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEY).map_err(|e| e.to_string())?;
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let command = format!("\"{}\"{}", exe.display(), if hidden { " --hidden" } else { "" });
            key.set_value(RUN_VALUE, &command).map_err(|e| e.to_string())
        } else {
            match key.delete_value(RUN_VALUE) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            }
        }
    }

    pub struct Instance {
        _mutex: windows_sys::Win32::Foundation::HANDLE,
    }

    // Holds the instance mutex for the life of the process; a second launch hands over its link and shows this one.
    pub fn claim_single_instance(
        profile: Option<&str>,
        link: Option<String>,
        messages: mpsc::Sender<Option<String>>,
    ) -> Option<Instance> {
        let suffix = profile.map(|p| format!("-{p}")).unwrap_or_default();
        let mutex_name = wide(&format!("Local\\VaultDesk{suffix}-instance"));
        let event_name = wide(&format!("Local\\VaultDesk{suffix}-show"));
        let sid = user_sid().unwrap_or_default();
        let pipe_name = format!(r"\\.\pipe\VaultDesk-{sid}{suffix}-link");
        unsafe {
            let mutex = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
            if GetLastError() == ERROR_ALREADY_EXISTS {
                if let Some(link) = link {
                    send_link(&pipe_name, &link);
                }
                let event = OpenEventW(EVENT_MODIFY_STATE, 0, event_name.as_ptr());
                if !event.is_null() {
                    AllowSetForegroundWindow(ASFW_ANY);
                    SetEvent(event);
                }
                return None;
            }
            let event = CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr()) as usize;
            let shows = messages.clone();
            std::thread::spawn(move || {
                loop {
                    if WaitForSingleObject(event as _, INFINITE) != 0 || shows.send(None).is_err() {
                        break;
                    }
                }
            });
            std::thread::spawn(move || serve_links(&pipe_name, messages));
            Some(Instance { _mutex: mutex })
        }
    }

    fn send_link(pipe_name: &str, link: &str) {
        let Ok(self_exe) = std::env::current_exe().and_then(|p| p.canonicalize()) else {
            return;
        };
        for _ in 0..10 {
            if let Ok(mut pipe) = std::fs::OpenOptions::new().write(true).open(pipe_name) {
                let mut pid = 0u32;
                let server_ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle() as _, &mut pid) != 0 }
                    && process_path(pid).and_then(|p| p.canonicalize().ok()).as_ref() == Some(&self_exe);
                if !server_ok {
                    log::error!("refused to send link: pipe owner is not VaultDesk");
                    return;
                }
                let _ = pipe.write_all(link.as_bytes());
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        log::error!("could not hand the link to the running VaultDesk");
    }

    fn serve_links(pipe_name: &str, messages: mpsc::Sender<Option<String>>) {
        let Some(descriptor) = crate::pipe_server::user_only_descriptor() else {
            log::error!("link pipe: could not build user-only security descriptor");
            return;
        };
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0 as _,
            bInheritHandle: 0,
        };
        let name = wide(pipe_name);
        loop {
            let pipe = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    0,
                    4096,
                    0,
                    &attributes,
                )
            };
            if pipe == INVALID_HANDLE_VALUE {
                log::error!("link pipe: CreateNamedPipeW failed ({})", unsafe { GetLastError() });
                return;
            }
            let connected =
                unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED };
            let mut file = unsafe { std::fs::File::from_raw_handle(pipe as _) };
            if !connected {
                continue;
            }
            let mut buf = Vec::new();
            let _ = (&mut file).take(4096).read_to_end(&mut buf);
            drop(file);
            let link = String::from_utf8_lossy(&buf).trim().to_string();
            if !link.is_empty() && messages.send(Some(link)).is_err() {
                return;
            }
        }
    }

    fn link_command() -> Option<String> {
        std::env::current_exe().ok().map(|exe| format!("\"{}\" \"%1\"", exe.display()))
    }

    // Duo returns through bitwarden://, so take that link type only while waiting, and never from an app that owns it.
    pub fn claim_link_scheme() -> bool {
        let Some(command) = link_command() else { return false };
        let existing = RegKey::predef(HKEY_CLASSES_ROOT)
            .open_subkey(r"bitwarden\shell\open\command")
            .and_then(|k| k.get_value::<String, _>(""));
        if let Ok(existing) = existing {
            return existing == command;
        }
        let register = || -> std::io::Result<()> {
            let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(LINK_SCHEME_KEY)?;
            key.set_value("", &"URL:VaultDesk Duo return link")?;
            key.set_value("URL Protocol", &"")?;
            let (open, _) = key.create_subkey(r"shell\open\command")?;
            open.set_value("", &command)
        };
        register().map_err(|e| log::error!("could not register the Duo return link: {e}")).is_ok()
    }

    pub fn release_link_scheme() {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let registered = hkcu
            .open_subkey(format!(r"{LINK_SCHEME_KEY}\shell\open\command"))
            .and_then(|k| k.get_value::<String, _>(""))
            .ok();
        if registered.is_some() && registered == link_command() {
            let _ = hkcu.delete_subkey_all(LINK_SCHEME_KEY);
        }
    }

    pub struct Tray {
        _icon: TrayIcon,
        open: MenuItem,
        lock: MenuItem,
        quit: MenuItem,
    }

    impl Tray {
        pub fn new() -> Result<Self, String> {
            let open = MenuItem::new("Open VaultDesk", true, None);
            let lock = MenuItem::new("Lock", true, None);
            let quit = MenuItem::new("Quit", true, None);
            let menu = Menu::new();
            menu.append_items(&[&open, &lock, &PredefinedMenuItem::separator(), &quit]).map_err(|e| e.to_string())?;
            let icon = Icon::from_resource(1, None).map_err(|e| e.to_string())?;
            let tray = TrayIconBuilder::new()
                .with_icon(icon)
                .with_tooltip("VaultDesk")
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .build()
                .map_err(|e| e.to_string())?;
            Ok(Self { _icon: tray, open, lock, quit })
        }

        pub fn poll(&self) -> Vec<TrayCommand> {
            let mut out = Vec::new();
            while let Ok(event) = TrayIconEvent::receiver().try_recv() {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } =
                    event
                {
                    out.push(TrayCommand::Show);
                }
            }
            while let Ok(event) = MenuEvent::receiver().try_recv() {
                if event.id == *self.open.id() {
                    out.push(TrayCommand::Show);
                } else if event.id == *self.lock.id() {
                    out.push(TrayCommand::Lock);
                } else if event.id == *self.quit.id() {
                    out.push(TrayCommand::Quit);
                }
            }
            out
        }
    }

    pub fn user_sid() -> Option<String> {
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

    pub fn protect_process() -> Result<(), String> {
        let limited = PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION;
        let sid = user_sid().ok_or("cannot read the Windows user")?;
        // The OW entry replaces the owner's implicit right to rewrite this list.
        let sddl =
            wide(&format!("D:P(A;;GA;;;SY)(A;;{limited:#x};;;OW)(A;;{limited:#x};;;{sid})(A;;{limited:#x};;;BA)"));
        unsafe {
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(format!("building the access list failed ({})", GetLastError()));
            }
            let (mut present, mut defaulted) = (0, 0);
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let result = if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) == 0 {
                GetLastError()
            } else {
                SetSecurityInfo(
                    GetCurrentProcess(),
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null(),
                )
            };
            LocalFree(descriptor as _);
            if result == 0 { Ok(()) } else { Err(format!("setting the access list failed ({result})")) }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use gpui_kit::Window;

    use super::TrayCommand;
    #[cfg(target_os = "macos")]
    pub use super::macos::watch_system_events;
    pub use super::unix::claim_single_instance;

    pub fn protect_process() -> Result<(), String> {
        Ok(())
    }
    pub fn process_path(_: u32) -> Option<std::path::PathBuf> {
        None
    }
    pub fn process_name(_: u32) -> String {
        String::new()
    }
    pub fn user_sid() -> Option<String> {
        None
    }
    pub fn window_handle(_: &Window) -> Option<isize> {
        None
    }
    pub fn claim_link_scheme() -> bool {
        false
    }
    pub fn release_link_scheme() {}
    pub fn hide_window(_: &Window) {}
    pub fn show_window(window: &Window) {
        window.activate_window();
    }
    pub fn set_capture_protection(_: &Window, _: bool) {}
    pub fn set_always_on_top(_: &Window, _: bool) {}
    #[cfg(not(target_os = "macos"))]
    pub fn watch_system_events() -> std::sync::mpsc::Receiver<super::SystemEvent> {
        std::sync::mpsc::channel().1
    }
    pub fn autostart_enabled() -> bool {
        false
    }
    pub fn set_autostart(_: bool, _: bool) -> Result<(), String> {
        Err("not supported on this platform".into())
    }
    pub struct Tray;
    impl Tray {
        pub fn new() -> Result<Self, String> {
            Err("not supported on this platform".into())
        }
        pub fn poll(&self) -> Vec<TrayCommand> {
            Vec::new()
        }
    }
}

pub use imp::*;

pub const TRAY_SUPPORTED: bool = cfg!(windows);
pub const NATIVE_HOOKS: bool = cfg!(windows);
pub const SYSTEM_EVENTS: bool = cfg!(any(windows, target_os = "macos"));

// "G" reads as "⌘G" on macOS and as "Ctrl+G" elsewhere.
pub fn shortcut(key: &str) -> String {
    if cfg!(target_os = "macos") { format!("⌘{key}") } else { format!("Ctrl+{key}") }
}

pub fn open_folder(path: &std::path::Path, cx: &App) {
    cx.open_with_system(path);
}
