use gpui_kit::*;
use vault_desk_core::quick_unlock::{self, MAX_PIN_ATTEMPTS};
use vault_desk_core::session::Session;

use crate::{hello, state};

#[derive(Default)]
struct QuickUnlock {
    pin_key: Option<String>,
    pin_failures: u32,
    hello_supported: bool,
}

impl Global for QuickUnlock {}

pub fn init(cx: &mut App) {
    cx.set_global(QuickUnlock::default());
    let check = cx.background_spawn(async { hello::supported() });
    cx.spawn(async move |cx| {
        let supported = check.await;
        cx.update(|cx| cx.update_global::<QuickUnlock, _>(|q, _| q.hello_supported = supported));
    })
    .detach();
}

pub fn hello_supported(cx: &App) -> bool {
    cx.global::<QuickUnlock>().hello_supported
}

pub fn pin_key(cx: &App) -> Option<String> {
    if let Some(key) = &cx.global::<QuickUnlock>().pin_key {
        return Some(key.clone());
    }
    let store = state::store(cx);
    let setup = store.load_account().ok().flatten()?.pin?;
    if setup.ask_on_start { None } else { store.pin_key() }
}

pub fn set_pin_key(key: Option<String>, cx: &mut App) {
    cx.update_global::<QuickUnlock, _>(|q, _| {
        q.pin_key = key;
        q.pin_failures = 0;
    });
}

pub fn pin_failed(cx: &mut App) -> u32 {
    let failures = cx.update_global::<QuickUnlock, _>(|q, _| {
        q.pin_failures += 1;
        q.pin_failures
    });
    let left = MAX_PIN_ATTEMPTS.saturating_sub(failures);
    if left == 0 {
        set_pin_key(None, cx);
        if let Err(e) = state::store(cx).save_pin_key(None) {
            log::error!("removing the PIN key: {e}");
        }
    }
    left
}

pub fn forget(cx: &mut App) {
    set_pin_key(None, cx);
    let name = state::store(cx).service().to_string();
    cx.background_spawn(async move { hello::delete(&name) }).detach();
}

pub fn arm(session: &Session, cx: &mut App) {
    let Some(setup) = session.account.pin.clone() else {
        set_pin_key(None, cx);
        return;
    };
    let store = state::store(cx);
    if cx.global::<QuickUnlock>().pin_key.is_some() && (setup.ask_on_start || store.pin_key().is_some()) {
        cx.update_global::<QuickUnlock, _>(|q, _| q.pin_failures = 0);
        return;
    }
    let (user_key, account) = (session.vault.user_key().clone(), session.account.clone());
    let task = cx.background_spawn(async move { quick_unlock::rewrap_saved_pin(&user_key, &account) });
    cx.spawn(async move |cx| match task.await {
        Ok(Some(wrapped)) => {
            if !setup.ask_on_start
                && let Err(e) = store.save_pin_key(Some(&wrapped))
            {
                log::error!("saving the PIN key: {e}");
            }
            cx.update(|cx| set_pin_key(Some(wrapped), cx));
        }
        Ok(None) => {}
        Err(e) => log::error!("preparing PIN unlock: {e}"),
    })
    .detach();
}
