use gpui_kit::*;
use vault_desk_core::policy::Policies;
use vault_desk_core::store::{Settings, Store};

pub struct AppState {
    pub store: Store,
    pub settings: Settings,
    pub policies: Policies,
}

impl Global for AppState {}

pub fn init(store: Store, cx: &mut App) {
    let settings = store.load_settings();
    cx.set_global(AppState { store, settings, policies: Policies::default() });
}

pub fn store(cx: &App) -> Store {
    cx.global::<AppState>().store.clone()
}

pub fn settings(cx: &App) -> &Settings {
    &cx.global::<AppState>().settings
}

pub fn policies(cx: &App) -> &Policies {
    &cx.global::<AppState>().policies
}

pub fn set_policies(cx: &mut App, policies: Policies) {
    if cx.global::<AppState>().policies != policies {
        cx.update_global::<AppState, _>(|state, _| state.policies = policies);
    }
}

pub fn update_settings(cx: &mut App, f: impl FnOnce(&mut Settings)) {
    cx.update_global::<AppState, _>(|state, _| {
        f(&mut state.settings);
        if let Err(e) = state.store.save_settings(&state.settings) {
            log::error!("saving settings failed: {e}");
        }
    });
}
