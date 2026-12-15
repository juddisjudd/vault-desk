use gpui_kit::component::Sizable;
use gpui_kit::component::button::ButtonVariants;
use gpui_kit::prelude::*;
use gpui_kit::*;

use super::{SettingsPage, row};
use crate::passkey_pipe::{ProviderState, provider_state, register_provider};
use crate::state::{self, ServiceStatus};
use crate::ui::btn;

const WINDOWS_SETTINGS: &str = "ms-settings:passkeys-advancedoptions";

impl SettingsPage {
    pub(super) fn load_passkey_state(&mut self, cx: &mut Context<Self>) {
        self.passkey_gen += 1;
        let generation = self.passkey_gen;
        let task = cx.background_spawn(async move { provider_state() });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                if this.passkey_gen != generation {
                    return;
                }
                this.passkey_provider = Some(result);
                cx.notify();
            });
        })
        .detach();
    }

    fn set_passkeys(&mut self, on: bool, cx: &mut Context<Self>) {
        self.passkey_gen += 1;
        let generation = self.passkey_gen;
        self.passkey_busy = true;
        cx.notify();
        let task = cx.background_spawn(async move { register_provider(on).and_then(|()| provider_state()) });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            cx.update(|cx| {
                if on && result == Ok(ProviderState::Disabled) {
                    cx.open_url(WINDOWS_SETTINGS);
                }
                let registered = result.is_ok();
                state::update_settings(cx, |s| s.passkeys = on && registered);
            });
            let _ = this.update(cx, |this, cx| {
                if this.passkey_gen != generation {
                    return;
                }
                this.passkey_busy = false;
                this.passkey_provider = Some(result);
                cx.notify();
            });
        })
        .detach();
    }

    pub(super) fn render_passkeys(&mut self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let on = state::settings(cx).passkeys;
        let toggle = Self::toggle("passkeys", on, self.passkey_busy, cx, |this, v, _, cx| this.set_passkeys(v, cx));
        let detail: SharedString = match (state::passkey_status(cx), &self.passkey_provider) {
            (ServiceStatus::Failed(e), _) => e.clone(),
            (_, Some(Err(e))) => e.clone().into(),
            (ServiceStatus::Off, _) => "Sites and apps can save passkeys in your vault and sign in with them.".into(),
            (ServiceStatus::Running, Some(Ok(ProviderState::Enabled))) => {
                "On. Choose VaultDesk when Windows asks where to save or find a passkey.".into()
            }
            (ServiceStatus::Running, Some(Ok(ProviderState::Disabled))) => {
                "One more step: turn on VaultDesk in Windows passkey settings.".into()
            }
            (ServiceStatus::Running, Some(Ok(ProviderState::Missing))) => {
                "Windows does not list VaultDesk. Turn this off and on again.".into()
            }
            (ServiceStatus::Running, None) => "On.".into(),
        };
        let mut rows = vec![row("Use VaultDesk for passkeys", Some(detail), toggle, cx)];
        if on {
            let open = btn("open-passkey-settings")
                .ghost()
                .small()
                .label("Open")
                .on_click(|_, _, cx| cx.open_url(WINDOWS_SETTINGS));
            rows.push(row(
                "Windows passkey settings",
                Some("Windows Hello must be set up to use passkeys from VaultDesk.".into()),
                open,
                cx,
            ));
        }
        rows
    }
}
