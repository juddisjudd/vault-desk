#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// Features that are still Windows-only leave their shared types unused elsewhere.
#![cfg_attr(not(windows), allow(dead_code))]

mod accounts;
mod app;
mod assets;
mod assign;
mod autotype;
mod clipboard;
#[cfg(debug_assertions)]
mod demo;
mod generator;
mod hello;
mod icons;
mod item_form;
mod live_sync;
mod login;
mod passkey_pipe;
#[cfg(windows)]
mod pipe_server;
mod platform;
mod quick_unlock;
mod security_key;
mod send_form;
mod settings;
mod ssh_agent;
mod state;
mod theme;
mod title_bar;
mod ui;
mod unlock;
mod updater;
mod vault_view;

use gpui_kit::*;
use vault_desk_core::store::Store;

fn purge_local_data() -> vault_desk_core::Result<()> {
    let root = Store::open_default()?;
    let last_email = root.load_settings().email;
    for id in root.account_ids() {
        let Ok(store) = root.account_store(&id) else { continue };
        let email = store.load_account().ok().flatten().map(|a| a.email).unwrap_or_default();
        let _ = vault_desk_core::session::forget_account(&store, &[&email, &last_email]);
        hello::delete(store.service());
    }
    let _ = platform::set_autostart(false, false);
    std::fs::remove_dir_all(root.dir())?;
    Ok(())
}

fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    if std::env::args().any(|a| a == "--purge-data") {
        if let Err(e) = purge_local_data() {
            eprintln!("Could not remove local data: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Err(e) = platform::protect_process() {
        log::warn!("protecting the process memory failed: {e}");
    }

    #[cfg(debug_assertions)]
    let profile = std::env::var("VAULTDESK_PROFILE").ok();
    #[cfg(not(debug_assertions))]
    let profile: Option<String> = None;
    let store = match Store::open_profile(profile.as_deref()) {
        Ok(store) => store,
        Err(e) => {
            eprintln!("VaultDesk cannot open its data folder: {e}");
            std::process::exit(1);
        }
    };

    let (show_tx, show_rx) = std::sync::mpsc::channel();
    let link = std::env::args().skip(1).find(|a| a.starts_with("bitwarden://"));
    #[cfg(target_os = "macos")]
    let open_events = show_tx.clone();
    let Some(_instance) = platform::claim_single_instance(profile.as_deref(), link, show_tx) else {
        return;
    };
    platform::release_link_scheme();

    let application = gpui_kit::application().with_assets(assets::AppAssets);
    #[cfg(target_os = "macos")]
    platform::macos::forward_open_events(&application, open_events);
    application.run(move |cx: &mut App| {
        gpui_kit::init(cx);
        state::init(store, cx);
        quick_unlock::init(cx);
        app::init(cx);
        #[cfg(target_os = "macos")]
        platform::macos::init(cx);
        updater::init(cx);

        let hidden =
            platform::TRAY_SUPPORTED && state::settings(cx).tray_icon && std::env::args().any(|a| a == "--hidden");
        #[cfg(debug_assertions)]
        let height = std::env::var("VAULTDESK_WINDOW_HEIGHT").ok().and_then(|h| h.parse().ok()).unwrap_or(760.);
        #[cfg(not(debug_assertions))]
        let height = 760.;
        let options = WindowOptions {
            show: !hidden,
            focus: !hidden,
            window_bounds: Some(WindowBounds::Windowed(Bounds::centered(None, size(px(1180.), px(height)), cx))),
            titlebar: Some(title_bar::window_options()),
            app_owns_titlebar_drag: true,
            window_min_size: Some(size(px(880.), px(560.))),
            app_id: Some("com.vaultdesk.app".into()),
            ..Default::default()
        };
        let (_window, _view) =
            gpui_kit::open_window(options, cx, |window, cx| cx.new(|cx| app::AppView::new(show_rx, window, cx)))
                .expect("failed to open the main window");
        #[cfg(debug_assertions)]
        if std::env::args().any(|a| a == "--demo") {
            let _ = _window.update(cx, |_, window, cx| {
                _view.update(cx, |app, cx| {
                    app.show_vault(demo::session(), window, cx);
                    if let Ok(id) = std::env::var("VAULTDESK_DEMO_ITEM") {
                        let edit = std::env::var("VAULTDESK_DEMO_EDIT").is_ok();
                        app.demo_open(&id, edit, window, cx);
                    }
                });
            });
        }
        if !hidden {
            cx.activate(true);
        }
    });
}
