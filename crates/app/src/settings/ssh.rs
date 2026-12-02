use gpui_kit::component::Sizable;
use gpui_kit::component::WindowExt;
use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::notification::Notification;
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::store::SshPrompt;

use super::{SettingsPage, row, segmented};
use crate::state::{self, ServiceStatus};
use crate::ui::{Ico, btn, icon};

const PROMPT_CHOICES: [(SshPrompt, &str); 3] =
    [(SshPrompt::Always, "Every time"), (SshPrompt::UntilLocked, "Once until locked"), (SshPrompt::Never, "Never")];
const GIT_COMMAND: &str = "git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe";

impl SettingsPage {
    pub(super) fn render_ssh_agent(&mut self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let settings = state::settings(cx).clone();
        let status = state::agent_status(cx).clone();
        let toggle = Self::toggle("ssh-agent", settings.ssh_agent, false, cx, |_, v, _, cx| {
            state::update_settings(cx, |s| s.ssh_agent = v)
        });
        let detail: SharedString = match &status {
            ServiceStatus::Failed(e) => e.clone(),
            ServiceStatus::Running => "Running. ssh and Git can use the SSH keys in your vault.".into(),
            ServiceStatus::Off => {
                "Lets ssh and Git use the SSH keys in your vault. The keys never leave VaultDesk.".into()
            }
        };
        let mut rows = vec![row("Use VaultDesk as your SSH agent", Some(detail), toggle, cx)];
        let prompt = segmented("ssh-prompt", &PROMPT_CHOICES, settings.ssh_prompt, cx, |v, _, cx| {
            state::update_settings(cx, |s| s.ssh_prompt = v)
        });
        rows.push(row(
            "Ask before a key is used",
            Some("Items that ask for your master password always ask.".into()),
            prompt,
            cx,
        ));
        let copy = btn("copy-git-command").ghost().small().icon(icon(Ico::Copy)).label("Copy command").on_click(
            cx.listener(|_, _: &ClickEvent, window, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(GIT_COMMAND.to_string()));
                window.push_notification(Notification::success("Command copied.").autohide(true), cx);
            }),
        );
        rows.push(row(
            "Use it with Git for Windows",
            Some(
                format!("Git for Windows has its own ssh. Run this once so Git uses the Windows one: {GIT_COMMAND}")
                    .into(),
            ),
            copy,
            cx,
        ));
        rows
    }
}
