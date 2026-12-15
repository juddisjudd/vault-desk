use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::passkey_ipc::{Refusal, Request, Response};

use super::{AppView, Screen};
use crate::passkey_pipe::{NO_HELPER, PasskeyRequest, Server, helper_path, pipe_name, start};
use crate::platform;
use crate::state::{self, ServiceStatus};

const UNLOCK_NOTICE: &str = "A site wants to use a passkey. Unlock VaultDesk to continue.";

pub(super) struct Passkeys {
    requests: async_channel::Sender<PasskeyRequest>,
    server: Option<Server>,
    wanted: bool,
    waiting: Option<PasskeyRequest>,
    _listener: Task<()>,
}

impl Passkeys {
    pub(super) fn new(window: &mut Window, cx: &mut Context<AppView>) -> Self {
        let (requests, incoming) = async_channel::unbounded::<PasskeyRequest>();
        let listener = cx.spawn_in(window, async move |this, cx| {
            while let Ok(request) = incoming.recv().await {
                if this.update_in(cx, |this, window, cx| this.passkey_request(request, window, cx)).is_err() {
                    break;
                }
            }
        });
        Self { requests, server: None, wanted: false, waiting: None, _listener: listener }
    }
}

fn refuse(request: PasskeyRequest, reason: Refusal) {
    let _ = request.reply.try_send(Response::Refused { reason });
}

impl AppView {
    pub(super) fn sync_passkeys(&mut self, cx: &mut Context<Self>) {
        let wanted = state::settings(cx).passkeys;
        if wanted == self.passkeys.wanted {
            return;
        }
        self.passkeys.wanted = wanted;
        self.passkeys.server = None;
        let status = if wanted {
            let helper = helper_path().ok_or_else(|| NO_HELPER.to_string());
            match helper.and_then(|helper| start(&pipe_name(), &helper, self.passkeys.requests.clone())) {
                Ok(server) => {
                    self.passkeys.server = Some(server);
                    ServiceStatus::Running
                }
                Err(e) => ServiceStatus::Failed(e.into()),
            }
        } else {
            ServiceStatus::Off
        };
        state::set_passkey_status(cx, status);
    }

    fn passkey_request(&mut self, request: PasskeyRequest, window: &mut Window, cx: &mut Context<Self>) {
        if request.reply.is_closed() {
            return;
        }
        let unlocked = matches!(self.screen, Screen::Vault(_));
        match request.ask {
            Request::Status => {
                let _ = request.reply.try_send(Response::Status { unlocked: unlocked && state::settings(cx).passkeys });
                return;
            }
            Request::Cancel => {
                if let Some(waiting) = self.passkeys.waiting.take() {
                    refuse(waiting, Refusal::Cancelled);
                }
                self.cancel_passkey_prompt(window, cx);
                refuse(request, Refusal::Cancelled);
                return;
            }
            Request::Create(_) | Request::Assert(_) => {}
        }
        if !state::settings(cx).passkeys {
            refuse(request, Refusal::Failed("Passkeys are off in VaultDesk settings.".into()));
            return;
        }
        match &self.screen {
            Screen::Vault(view) => view.update(cx, |view, cx| view.passkey_request(request, window, cx)),
            Screen::Unlock(view) => {
                if let Some(older) = self.passkeys.waiting.replace(request) {
                    refuse(older, Refusal::Cancelled);
                }
                view.update(cx, |view, cx| view.set_notice(Some(UNLOCK_NOTICE.into()), cx));
                platform::show_window(window);
            }
            Screen::Login(_) => refuse(request, Refusal::Failed("Log in to VaultDesk first.".into())),
        }
    }

    pub(super) fn serve_waiting_passkey_request(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(request) = self.passkeys.waiting.take()
            && !request.reply.is_closed()
        {
            self.passkey_request(request, window, cx);
        }
    }
}
