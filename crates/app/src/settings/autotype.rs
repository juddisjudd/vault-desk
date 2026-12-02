use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::store::AutotypeShortcut;

use super::{SettingsPage, row, segmented};
use crate::state::{self, ServiceStatus};

const SHORTCUT_CHOICES: [(AutotypeShortcut, &str); 3] = [
    (AutotypeShortcut::CtrlShiftB, "Ctrl+Shift+B"),
    (AutotypeShortcut::CtrlAltA, "Ctrl+Alt+A"),
    (AutotypeShortcut::CtrlShiftY, "Ctrl+Shift+Y"),
];

impl SettingsPage {
    pub(super) fn render_autotype(&mut self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let settings = state::settings(cx).clone();
        let shortcut = settings.autotype_shortcut.label();
        let toggle = Self::toggle("autotype", settings.autotype, false, cx, |_, v, _, cx| {
            state::update_settings(cx, |s| s.autotype = v)
        });
        let detail: SharedString = match state::autotype_status(cx) {
            ServiceStatus::Failed(e) => e.clone(),
            ServiceStatus::Running => format!("On. Press {shortcut} in any app to type a login there.").into(),
            ServiceStatus::Off => "Types the username, Tab and the password of the login that matches the window \
                title. If none or several match, VaultDesk asks which one."
                .into(),
        };
        let picker = segmented("autotype-shortcut", &SHORTCUT_CHOICES, settings.autotype_shortcut, cx, |v, _, cx| {
            state::update_settings(cx, |s| s.autotype_shortcut = v)
        });
        let enter = Self::toggle("autotype-enter", settings.autotype_enter, false, cx, |_, v, _, cx| {
            state::update_settings(cx, |s| s.autotype_enter = v)
        });
        vec![
            row("Type logins with a shortcut", Some(detail), toggle, cx),
            row("Shortcut", None, picker, cx),
            row(
                "Press Enter after the password",
                Some("Items that ask for your master password are never typed.".into()),
                enter,
                cx,
            ),
        ]
    }
}
