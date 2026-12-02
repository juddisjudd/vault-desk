use gpui_kit::component::WindowExt;
use gpui_kit::component::notification::Notification;
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::Error;
use vault_desk_core::devices::parse_devices;
use vault_desk_core::session::{self, LoginStep};

use super::VaultView;
use crate::settings::{DevicesUi, PasswordUi, SettingsPage};
use crate::state;
use zeroize::Zeroizing;

impl VaultView {
    pub(super) fn change_master_password(
        &mut self,
        page: Entity<SettingsPage>,
        current: Zeroizing<String>,
        new: Zeroizing<String>,
        hint: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let api = self.session.api.clone();
        let account = self.session.account.clone();
        let user_key = self.session.vault.user_key().clone();
        let store = self.store.clone();
        let device_id = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move {
            let protected = session::change_master_password(&api, &account, &user_key, &current, &new, &hint)?;
            let mut changed = account;
            changed.protected_user_key = protected;
            store.save_account(&changed)?;
            let relogin = session::login(&store, &changed.server_url, &device_id, &changed.email, &new);
            vault_desk_core::Result::Ok((changed, relogin))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok((changed, relogin)) => {
                    let pin = changed.pin.clone();
                    this.session.account = changed;
                    let (app, id) = (this.app.clone(), this.account_id.clone());
                    match relogin {
                        Ok(LoginStep::Done(mut fresh)) => {
                            fresh.account.pin = pin;
                            if let Err(e) = this.store.clone().save_account(&fresh.account) {
                                log::error!("keeping the PIN after a password change failed: {e}");
                            }
                            let message = "Master password changed. Your other devices are logged out.";
                            window.push_notification(Notification::success(message), cx);
                            window.defer(cx, move |window, cx| {
                                let _ = app.update(cx, |app, cx| app.session_renewed(&id, *fresh, window, cx));
                            });
                        }
                        _ => {
                            window.defer(cx, move |window, cx| {
                                let _ = app.update(cx, |app, cx| {
                                    let message = "Master password changed. Log in with your new password.";
                                    app.session_ended(&id, Some(message.into()), window, cx)
                                });
                            });
                        }
                    }
                }
                Err(e) => {
                    if this.handle_api_error(&e, window, cx) {
                        return;
                    }
                    let message: SharedString = match &e {
                        Error::WrongPassword => "Your current master password is wrong.".into(),
                        other => other.to_string().into(),
                    };
                    page.update(cx, |p, cx| p.set_password_ui(PasswordUi::Error(message), window, cx));
                }
            });
        })
        .detach();
    }

    pub(super) fn load_devices(&mut self, page: Entity<SettingsPage>, window: &mut Window, cx: &mut Context<Self>) {
        let api = self.session.api.clone();
        let me = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move { api.devices().map(|list| parse_devices(&list, &me)) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let ui = match result {
                    Ok(devices) => DevicesUi::Loaded(devices),
                    Err(e) => {
                        if this.handle_api_error(&e, window, cx) {
                            return;
                        }
                        DevicesUi::Error(format!("Could not load devices: {e}").into())
                    }
                };
                page.update(cx, |p, cx| p.set_devices(ui, cx));
            });
        })
        .detach();
    }
}
