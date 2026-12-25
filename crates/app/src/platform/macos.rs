use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::notification_center::{
    CFNotificationCenterAddObserver, CFNotificationCenterGetDistributedCenter, CFNotificationCenterRef,
    CFNotificationSuspensionBehaviorDeliverImmediately,
};
use core_foundation_sys::runloop::{
    CFRunLoopAddSource, CFRunLoopGetCurrent, CFRunLoopRun, CFRunLoopSourceRef, kCFRunLoopDefaultMode,
};
use core_foundation_sys::string::{CFStringCreateWithCString, CFStringRef, kCFStringEncodingUTF8};
use gpui_kit::*;

use super::SystemEvent;

gpui_kit::actions!(vault_desk, [Quit, Hide, HideOthers, Minimize, CloseWindow]);

// Links and Dock clicks reach a running app through macOS, not through a second launch.
pub fn forward_open_events(app: &Application, messages: mpsc::Sender<Option<String>>) {
    let links = messages.clone();
    app.on_open_urls(move |urls| {
        for url in urls {
            let _ = links.send(Some(url));
        }
    });
    app.on_reopen(move |_| {
        let _ = messages.send(None);
    });
}

fn with_active_window(cx: &mut App, f: impl FnOnce(&mut Window)) {
    if let Some(window) = cx.active_window() {
        let _ = window.update(cx, |_, window, _| f(window));
    }
}

// macOS expects an app menu with the standard shortcuts, and an app that ends when its only window closes.
pub fn init(cx: &mut App) {
    cx.on_action(|_: &Quit, cx| cx.quit());
    cx.on_action(|_: &Hide, cx| cx.hide());
    cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
    cx.on_action(|_: &Minimize, cx| with_active_window(cx, |window| window.minimize_window()));
    cx.on_action(|_: &CloseWindow, cx| with_active_window(cx, |window| window.remove_window()));
    cx.bind_keys([
        KeyBinding::new("cmd-q", Quit, None),
        KeyBinding::new("cmd-h", Hide, None),
        KeyBinding::new("alt-cmd-h", HideOthers, None),
        KeyBinding::new("cmd-m", Minimize, None),
        KeyBinding::new("cmd-w", CloseWindow, None),
    ]);
    cx.set_menus([
        Menu::new("VaultDesk").items([
            MenuItem::action("Lock", crate::app::LockVault),
            MenuItem::separator(),
            MenuItem::action("Hide VaultDesk", Hide),
            MenuItem::action("Hide Others", HideOthers),
            MenuItem::separator(),
            MenuItem::action("Quit VaultDesk", Quit),
        ]),
        Menu::new("Window")
            .items([MenuItem::action("Minimize", Minimize), MenuItem::action("Close Window", CloseWindow)]),
    ]);
    cx.on_window_closed(|cx, _| {
        if cx.windows().is_empty() {
            cx.quit();
        }
    })
    .detach();
}

const IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xE000_0270;
const IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xE000_0280;

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        port: *mut *mut c_void,
        callback: extern "C" fn(*mut c_void, u32, u32, *mut c_void),
        notifier: *mut u32,
    ) -> u32;
    fn IONotificationPortGetRunLoopSource(port: *mut c_void) -> CFRunLoopSourceRef;
    fn IOAllowPowerChange(kernel_port: u32, notification_id: isize) -> i32;
}

struct SystemWatcher {
    events: mpsc::Sender<SystemEvent>,
    power: AtomicU32,
}

extern "C" fn screen_locked(
    _: CFNotificationCenterRef,
    observer: *mut c_void,
    _: CFStringRef,
    _: *const c_void,
    _: CFDictionaryRef,
) {
    let watcher = unsafe { &*(observer as *const SystemWatcher) };
    let _ = watcher.events.send(SystemEvent::Locked);
}

extern "C" fn power_changed(refcon: *mut c_void, _service: u32, message: u32, argument: *mut c_void) {
    let watcher = unsafe { &*(refcon as *const SystemWatcher) };
    match message {
        IO_MESSAGE_SYSTEM_WILL_SLEEP => {
            let (ack, done) = mpsc::sync_channel(1);
            if watcher.events.send(SystemEvent::Suspending(ack)).is_ok() {
                let _ = done.recv_timeout(Duration::from_millis(1500));
            }
        }
        IO_MESSAGE_CAN_SYSTEM_SLEEP => {}
        _ => return,
    }
    // macOS waits up to 30 seconds for this answer before it sleeps.
    unsafe { IOAllowPowerChange(watcher.power.load(Ordering::Relaxed), argument as isize) };
}

pub fn watch_system_events() -> mpsc::Receiver<SystemEvent> {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("system-events".into()).spawn(move || unsafe {
        let watcher: &'static SystemWatcher =
            Box::leak(Box::new(SystemWatcher { events: tx, power: AtomicU32::new(0) }));
        let context = watcher as *const SystemWatcher as *mut c_void;

        let name =
            CFStringCreateWithCString(std::ptr::null(), c"com.apple.screenIsLocked".as_ptr(), kCFStringEncodingUTF8);
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDistributedCenter(),
            context,
            screen_locked,
            name,
            std::ptr::null(),
            CFNotificationSuspensionBehaviorDeliverImmediately,
        );

        let mut port = std::ptr::null_mut();
        let mut notifier = 0;
        let power = IORegisterForSystemPower(context, &mut port, power_changed, &mut notifier);
        if power == 0 {
            log::error!("system events: no sleep notifications");
        } else {
            watcher.power.store(power, Ordering::Relaxed);
            CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(port), kCFRunLoopDefaultMode);
        }
        CFRunLoopRun();
    });
    if let Err(e) = spawned {
        log::error!("system events: {e}");
    }
    rx
}
