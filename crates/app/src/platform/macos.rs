use std::sync::mpsc;

use gpui_kit::*;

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
