use std::sync::mpsc;

use gpui_kit::*;

pub enum TrayCommand {
    Show,
    Lock,
    Quit,
}

pub enum SystemEvent {
    Locked,
    // The sender is answered once the vault has locked, so Windows does not sleep with keys in memory.
    Suspending(mpsc::SyncSender<()>),
}

#[cfg(windows)]
mod imp {
    use std::cell::RefCell;
    use std::sync::mpsc;
    use std::time::Duration;

    use gpui_kit::Window;
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Power::RegisterSuspendResumeNotification;
    use windows_sys::Win32::System::RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ASFW_ANY, AllowSetForegroundWindow, CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW,
        DispatchMessageW, GetMessageW, HWND_MESSAGE, HWND_NOTOPMOST, HWND_TOPMOST, IsIconic, MSG, PBT_APMSUSPEND,
        RegisterClassW, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SetForegroundWindow,
        SetWindowDisplayAffinity, SetWindowPos, ShowWindow, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE,
        WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
    };
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    use super::{SystemEvent, TrayCommand};

    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE: &str = "VaultDesk";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn hwnd(window: &Window) -> Option<windows_sys::Win32::Foundation::HWND> {
        match HasWindowHandle::window_handle(window).ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get() as _),
            _ => None,
        }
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

    // Holds the instance mutex for the life of the process; a second launch signals this one to show itself.
    pub fn claim_single_instance(profile: Option<&str>, show: mpsc::Sender<()>) -> Option<Instance> {
        let suffix = profile.map(|p| format!("-{p}")).unwrap_or_default();
        let mutex_name = wide(&format!("Local\\VaultDesk{suffix}-instance"));
        let event_name = wide(&format!("Local\\VaultDesk{suffix}-show"));
        unsafe {
            let mutex = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let event = OpenEventW(EVENT_MODIFY_STATE, 0, event_name.as_ptr());
                if !event.is_null() {
                    AllowSetForegroundWindow(ASFW_ANY);
                    SetEvent(event);
                }
                return None;
            }
            let event = CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr()) as usize;
            std::thread::spawn(move || {
                loop {
                    if WaitForSingleObject(event as _, INFINITE) != 0 || show.send(()).is_err() {
                        break;
                    }
                }
            });
            Some(Instance { _mutex: mutex })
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
}

#[cfg(not(windows))]
mod imp {
    use std::sync::mpsc;

    use gpui_kit::Window;

    use super::{SystemEvent, TrayCommand};

    pub fn hide_window(_: &Window) {}
    pub fn show_window(window: &Window) {
        window.activate_window();
    }
    pub fn set_capture_protection(_: &Window, _: bool) {}
    pub fn set_always_on_top(_: &Window, _: bool) {}
    pub fn watch_system_events() -> mpsc::Receiver<SystemEvent> {
        mpsc::channel().1
    }
    pub fn autostart_enabled() -> bool {
        false
    }
    pub fn set_autostart(_: bool, _: bool) -> Result<(), String> {
        Err("not supported on this platform".into())
    }
    pub struct Instance;
    pub fn claim_single_instance(_: Option<&str>, _: mpsc::Sender<()>) -> Option<Instance> {
        Some(Instance)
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

pub fn open_folder(path: &std::path::Path, cx: &App) {
    cx.open_with_system(path);
}
