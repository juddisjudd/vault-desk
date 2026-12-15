use gpui_kit::*;
use vault_desk_core::policy::Policies;
use vault_desk_core::store::{Settings, Store};

pub struct AppState {
    pub root: Store,
    pub account_id: String,
    pub store: Store,
    pub settings: Settings,
    pub policies: Policies,
    pub agent_status: ServiceStatus,
    pub autotype_status: ServiceStatus,
    pub passkey_status: ServiceStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceStatus {
    Off,
    Running,
    Failed(SharedString),
}

impl Global for AppState {}

pub fn init(root: Store, cx: &mut App) {
    let settings = root.load_settings();
    for id in root.account_ids() {
        if let Err(e) = vault_desk_core::session::remove_if_unused(&root, &id) {
            log::error!("removing an unused account slot failed: {e}");
        }
    }
    let saved = root.saved_accounts();
    let account_id = if saved.iter().any(|a| a.id == settings.active_account) {
        settings.active_account.clone()
    } else {
        saved.first().map(|a| a.id.clone()).unwrap_or_default()
    };
    let store = root.account_store(&account_id).unwrap_or_else(|_| root.clone());
    cx.set_global(AppState {
        root,
        account_id,
        store,
        settings,
        policies: Policies::default(),
        agent_status: ServiceStatus::Off,
        autotype_status: ServiceStatus::Off,
        passkey_status: ServiceStatus::Off,
    });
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
        if let Err(e) = state.root.save_settings(&state.settings) {
            log::error!("saving settings failed: {e}");
        }
    });
}

pub fn agent_status(cx: &App) -> &ServiceStatus {
    &cx.global::<AppState>().agent_status
}

pub fn set_agent_status(cx: &mut App, status: ServiceStatus) {
    if cx.global::<AppState>().agent_status != status {
        cx.update_global::<AppState, _>(|state, _| state.agent_status = status);
    }
}

pub fn autotype_status(cx: &App) -> &ServiceStatus {
    &cx.global::<AppState>().autotype_status
}

pub fn set_autotype_status(cx: &mut App, status: ServiceStatus) {
    if cx.global::<AppState>().autotype_status != status {
        cx.update_global::<AppState, _>(|state, _| state.autotype_status = status);
    }
}

pub fn root(cx: &App) -> Store {
    cx.global::<AppState>().root.clone()
}

pub fn account_id(cx: &App) -> String {
    cx.global::<AppState>().account_id.clone()
}

pub fn set_account(cx: &mut App, id: &str) -> vault_desk_core::Result<()> {
    let store = cx.global::<AppState>().root.account_store(id)?;
    cx.update_global::<AppState, _>(|state, _| {
        state.store = store;
        state.account_id = id.to_string();
        state.policies = Policies::default();
        if state.settings.active_account != id {
            state.settings.active_account = id.to_string();
            if let Err(e) = state.root.save_settings(&state.settings) {
                log::error!("saving settings failed: {e}");
            }
        }
    });
    Ok(())
}

pub fn passkey_status(cx: &App) -> &ServiceStatus {
    &cx.global::<AppState>().passkey_status
}

pub fn set_passkey_status(cx: &mut App, status: ServiceStatus) {
    if cx.global::<AppState>().passkey_status != status {
        cx.update_global::<AppState, _>(|state, _| state.passkey_status = status);
    }
}
