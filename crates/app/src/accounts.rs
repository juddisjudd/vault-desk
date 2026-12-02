use gpui_kit::component::button::Button;
use gpui_kit::component::menu::{DropdownMenu, PopupMenuItem};
use gpui_kit::component::{ActiveTheme, Sizable, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::store::MAX_ACCOUNTS;

use crate::app::AppView;
use crate::state;
use crate::ui::{Ico, icon};

pub fn host(server_url: &str) -> String {
    server_url.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string()
}

pub fn has_others(cx: &App) -> bool {
    let current = state::account_id(cx);
    state::root(cx).saved_accounts().iter().any(|a| a.id != current)
}

pub fn switcher(trigger: Button, app: WeakEntity<AppView>) -> impl IntoElement {
    trigger.dropdown_menu(move |mut menu, _, cx| {
        let saved = state::root(cx).saved_accounts();
        let current = state::account_id(cx);
        let unlocked = app.read_with(cx, |app, cx| app.unlocked_accounts(cx)).unwrap_or_default();
        for account in &saved {
            let status = if unlocked.contains(&account.id) { "Unlocked" } else { "Locked" };
            let detail = format!("{} · {status}", host(&account.server_url));
            let (id, email, app) = (account.id.clone(), account.email.clone(), app.clone());
            menu = menu.item(
                PopupMenuItem::element(move |_, cx| {
                    v_flex()
                        .child(div().text_sm().child(email.clone()))
                        .child(div().text_xs().text_color(cx.theme().muted_foreground).child(detail.clone()))
                })
                .checked(account.id == current)
                .on_click(move |_, window, cx| {
                    let id = id.clone();
                    let _ = app.update(cx, |app, cx| app.switch_account(&id, window, cx));
                }),
            );
        }
        menu = menu.separator();
        if unlocked.iter().any(|id| *id != current) {
            let app = app.clone();
            menu = menu.item(PopupMenuItem::new("Lock all").icon(icon(Ico::Lock)).on_click(move |_, window, cx| {
                let _ = app.update(cx, |app, cx| app.lock_all(window, cx));
            }));
        }
        let app = app.clone();
        menu.item(
            PopupMenuItem::new("Add account").icon(icon(Ico::UserPlus)).disabled(saved.len() >= MAX_ACCOUNTS).on_click(
                move |_, window, cx| {
                    let _ = app.update(cx, |app, cx| app.add_account(window, cx));
                },
            ),
        )
    })
}

pub fn trigger_label(email: impl Into<SharedString>, cx: &App) -> Div {
    h_flex()
        .w_full()
        .min_w_0()
        .gap_2()
        .justify_between()
        .child(div().min_w_0().truncate().child(email.into()))
        .child(icon(Ico::ChevronsUpDown).xsmall().text_color(cx.theme().muted_foreground))
}

pub fn logout_title(cx: &App) -> SharedString {
    match state::store(cx).load_account().ok().flatten() {
        Some(account) if has_others(cx) => format!("Log out {}?", account.email).into(),
        _ => "Log out?".into(),
    }
}
