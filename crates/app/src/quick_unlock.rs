use std::collections::HashMap;

use gpui_kit::*;
use vault_desk_core::quick_unlock::{self, MAX_PIN_ATTEMPTS};
use vault_desk_core::session::Session;
use vault_desk_core::store::Store;

use crate::{hello, state};

#[derive(Default)]
struct PinState {
    key: Option<String>,
    failures: u32,
    generation: u64,
}

#[derive(Default)]
struct QuickUnlock {
    pins: HashMap<String, PinState>,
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

fn held_key(store: &Store, cx: &App) -> Option<String> {
    cx.global::<QuickUnlock>().pins.get(store.service()).and_then(|p| p.key.clone())
}

fn reset_persisted_failures(store: &Store) {
    if let Ok(Some(mut account)) = store.load_account()
        && account.pin_failures != 0
    {
        account.pin_failures = 0;
        let _ = store.save_account(&account);
    }
}

pub fn pin_key(cx: &App) -> Option<String> {
    let store = state::store(cx);
    if let Some(key) = held_key(&store, cx) {
        return Some(key);
    }
    let account = store.load_account().ok().flatten()?;
    if account.pin_failures >= MAX_PIN_ATTEMPTS {
        let _ = store.save_pin_key(None);
        return None;
    }
    let setup = account.pin?;
    if setup.ask_on_start { None } else { store.pin_key() }
}

pub fn set_pin_key(store: &Store, key: Option<String>, cx: &mut App) {
    cx.update_global::<QuickUnlock, _>(|q, _| {
        let entry = q.pins.entry(store.service().to_string()).or_default();
        entry.key = key;
        entry.failures = 0;
        entry.generation += 1;
    });
    reset_persisted_failures(store);
}

pub fn pin_failed(cx: &mut App) -> u32 {
    let store = state::store(cx);
    let persisted = store.load_account().ok().flatten().map_or(0, |a| a.pin_failures);
    let failures = cx.update_global::<QuickUnlock, _>(|q, _| {
        let pin = q.pins.entry(store.service().to_string()).or_default();
        pin.failures = pin.failures.max(persisted).saturating_add(1);
        pin.failures
    });
    if let Ok(Some(mut account)) = store.load_account() {
        account.pin_failures = failures;
        let _ = store.save_account(&account);
    }
    let left = MAX_PIN_ATTEMPTS.saturating_sub(failures);
    if left == 0 {
        set_pin_key(&store, None, cx);
        if let Err(e) = store.save_pin_key(None) {
            log::error!("removing the PIN key: {e}");
        }
    }
    left
}

pub fn forget(store: &Store, cx: &mut App) {
    cx.update_global::<QuickUnlock, _>(|q, _| {
        let entry = q.pins.entry(store.service().to_string()).or_default();
        entry.key = None;
        entry.failures = 0;
        entry.generation += 1;
    });
    let name = store.service().to_string();
    cx.background_spawn(async move { hello::delete(&name) }).detach();
}

pub fn arm(session: &Session, store: &Store, cx: &mut App) {
    let Some(setup) = session.account.pin.clone() else {
        set_pin_key(store, None, cx);
        return;
    };
    reset_persisted_failures(store);
    if held_key(store, cx).is_some() && (setup.ask_on_start || store.pin_key().is_some()) {
        cx.update_global::<QuickUnlock, _>(|q, _| q.pins.entry(store.service().to_string()).or_default().failures = 0);
        return;
    }
    let generation = cx.update_global::<QuickUnlock, _>(|q, _| {
        let entry = q.pins.entry(store.service().to_string()).or_default();
        entry.generation += 1;
        entry.generation
    });
    let (user_key, account) = (session.vault.user_key().clone(), session.account.clone());
    let task = cx.background_spawn(async move { quick_unlock::rewrap_saved_pin(&user_key, &account) });
    let store = store.clone();
    cx.spawn(async move |cx| match task.await {
        Ok(Some(wrapped)) => {
            let current = cx.update(|cx| {
                cx.global::<QuickUnlock>().pins.get(store.service()).is_some_and(|p| p.generation == generation)
            });
            if !current || store.load_account().ok().flatten().and_then(|a| a.pin).is_none() {
                return;
            }
            if !setup.ask_on_start {
                let save_store = store.clone();
                let save_wrapped = wrapped.clone();
                let res = cx.background_spawn(async move { save_store.save_pin_key(Some(&save_wrapped)) }).await;
                if let Err(e) = res {
                    log::error!("saving the PIN key: {e}");
                }
            }
            cx.update(|cx| {
                cx.update_global::<QuickUnlock, _>(|q, _| {
                    if let Some(entry) = q.pins.get_mut(store.service())
                        && entry.generation == generation
                    {
                        entry.key = Some(wrapped);
                        entry.failures = 0;
                    }
                });
            });
        }
        Ok(None) => {}
        Err(e) => log::error!("preparing PIN unlock: {e}"),
    })
    .detach();
}
