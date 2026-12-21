use vault_desk_core::autotype::Key;
use vault_desk_core::store::AutotypeShortcut;

#[derive(Clone, Debug)]
pub struct Target {
    pub window: isize,
    pub title: String,
    pub process: String,
}

#[cfg(windows)]
mod imp {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP,
        KEYEVENTF_UNICODE, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey, SendInput, UnregisterHotKey,
        VK_CONTROL, VK_LWIN, VK_MENU, VK_RETURN, VK_RWIN, VK_SHIFT, VK_TAB,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetMessageW, GetWindowTextW, GetWindowThreadProcessId, MSG, PM_NOREMOVE, PeekMessageW,
        PostThreadMessageW, SetForegroundWindow, WM_HOTKEY, WM_QUIT,
    };

    use super::{AutotypeShortcut, Key, Target};

    const ERROR_HOTKEY_ALREADY_REGISTERED: u32 = 1409;
    // The target app may not have handled the shortcut's key-up yet; typing sooner turns letters into Ctrl shortcuts.
    const SETTLE: Duration = Duration::from_millis(150);

    pub struct Hotkey {
        thread: u32,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl Drop for Hotkey {
        fn drop(&mut self) {
            let mut posted = false;
            for _ in 0..10 {
                if unsafe { PostThreadMessageW(self.thread, WM_QUIT, 0, 0) } != 0 {
                    posted = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if posted && let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn foreground() -> Option<Target> {
        unsafe {
            let window = GetForegroundWindow();
            if window.is_null() {
                return None;
            }
            let mut buf = [0u16; 512];
            let len = GetWindowTextW(window, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
            let mut pid = 0u32;
            GetWindowThreadProcessId(window, &mut pid);
            Some(Target {
                window: window as isize,
                title: String::from_utf16_lossy(&buf[..len]),
                process: crate::platform::process_name(pid),
            })
        }
    }

    pub fn register(shortcut: AutotypeShortcut, targets: async_channel::Sender<Target>) -> Result<Hotkey, String> {
        let (modifiers, key) = match shortcut {
            AutotypeShortcut::CtrlShiftB => (MOD_CONTROL | MOD_SHIFT, b'B'),
            AutotypeShortcut::CtrlAltA => (MOD_CONTROL | MOD_ALT, b'A'),
            AutotypeShortcut::CtrlShiftY => (MOD_CONTROL | MOD_SHIFT, b'Y'),
        };
        let (ready, registered) = mpsc::sync_channel(1);
        let handle = std::thread::spawn(move || unsafe {
            if RegisterHotKey(std::ptr::null_mut(), 1, modifiers | MOD_NOREPEAT, key as u32) == 0 {
                let _ = ready.send(Err(GetLastError()));
                return;
            }
            let mut msg: MSG = std::mem::zeroed();
            PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
            let _ = ready.send(Ok(GetCurrentThreadId()));
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                if msg.message == WM_HOTKEY
                    && let Some(target) = foreground()
                    && targets.send_blocking(target).is_err()
                {
                    break;
                }
            }
            UnregisterHotKey(std::ptr::null_mut(), 1);
        });
        match registered.recv() {
            Ok(Ok(thread)) => Ok(Hotkey { thread, handle: Some(handle) }),
            Ok(Err(ERROR_HOTKEY_ALREADY_REGISTERED)) => {
                Err(format!("Another app already uses {}. Pick another shortcut.", shortcut.label()))
            }
            Ok(Err(code)) => Err(format!("VaultDesk could not set up {} (Windows error {code}).", shortcut.label())),
            Err(_) => Err("VaultDesk could not set up the shortcut.".into()),
        }
    }

    fn key_input(vk: u16, unicode: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: vk, wScan: unicode, dwFlags: flags, time: 0, dwExtraInfo: 0 } },
        }
    }

    fn press(vk: u16) -> [INPUT; 2] {
        [key_input(vk, 0, 0), key_input(vk, 0, KEYEVENTF_KEYUP)]
    }

    fn modifiers_held() -> bool {
        [VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN]
            .iter()
            .any(|&vk| unsafe { GetAsyncKeyState(vk as i32) } as u16 & 0x8000 != 0)
    }

    fn wait_until(limit: Duration, done: impl Fn() -> bool) -> bool {
        let start = Instant::now();
        while !done() {
            if start.elapsed() > limit {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    }

    pub fn type_keys(target: isize, keys: &[Key]) -> Result<(), String> {
        let in_front = || unsafe { GetForegroundWindow() } as isize == target;
        if !in_front() {
            unsafe { SetForegroundWindow(target as _) };
            if !wait_until(Duration::from_secs(1), in_front) {
                return Err("VaultDesk could not bring that window to the front.".into());
            }
        }
        if !wait_until(Duration::from_secs(3), || !modifiers_held()) {
            return Err("Let go of Ctrl, Shift, Alt and the Windows key, then try again.".into());
        }
        std::thread::sleep(SETTLE);
        for key in keys {
            let strokes: Vec<[INPUT; 2]> = match key {
                Key::Text(text) => text
                    .encode_utf16()
                    .map(|unit| {
                        [key_input(0, unit, KEYEVENTF_UNICODE), key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP)]
                    })
                    .collect(),
                Key::Tab => vec![press(VK_TAB)],
                Key::Enter => vec![press(VK_RETURN)],
            };
            for stroke in strokes {
                if !in_front() {
                    return Err("The window changed, so VaultDesk stopped typing.".into());
                }
                unsafe { SendInput(2, stroke.as_ptr(), size_of::<INPUT>() as i32) };
                std::thread::sleep(Duration::from_millis(8));
            }
            if matches!(key, Key::Tab) {
                std::thread::sleep(Duration::from_millis(60));
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{AutotypeShortcut, Key, Target};

    pub struct Hotkey;

    pub fn register(_: AutotypeShortcut, _: async_channel::Sender<Target>) -> Result<Hotkey, String> {
        Err("Autotype works on Windows only.".into())
    }

    pub fn type_keys(_: isize, _: &[Key]) -> Result<(), String> {
        Err("Autotype works on Windows only.".into())
    }
}

pub use imp::*;

pub const SUPPORTED: bool = cfg!(windows);
