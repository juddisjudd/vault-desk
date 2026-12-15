use std::cell::RefCell;
use std::rc::Rc;

use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::input::InputState;
use gpui_kit::component::notification::Notification;
use gpui_kit::component::{WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::session;
use vault_desk_core::ssh_agent::{self, Purpose};
use vault_desk_core::store::{AccountState, SshPrompt};

use super::{AppView, Screen};
use crate::platform;
use crate::ssh_agent::{AgentRequest, Ask, Server, pipe_name, start};
use crate::state::{self, ServiceStatus};
use crate::ui::{btn, dialog_title_on_close, field};

const UNLOCK_NOTICE: &str = "An app wants to use your SSH keys. Unlock VaultDesk to continue.";

pub(super) struct Agent {
    requests: async_channel::Sender<AgentRequest>,
    server: Option<Server>,
    wanted: bool,
    waiting: Vec<AgentRequest>,
    trusted: Vec<String>,
    _listener: Task<()>,
}

impl Agent {
    pub(super) fn new(window: &mut Window, cx: &mut Context<AppView>) -> Self {
        let (requests, incoming) = async_channel::unbounded::<AgentRequest>();
        let listener = cx.spawn_in(window, async move |this, cx| {
            while let Ok(request) = incoming.recv().await {
                if this.update_in(cx, |this, window, cx| this.agent_request(request, window, cx)).is_err() {
                    break;
                }
            }
        });
        Self { requests, server: None, wanted: false, waiting: Vec::new(), trusted: Vec::new(), _listener: listener }
    }

    pub(super) fn forget_approvals(&mut self) {
        self.trusted.clear();
    }
}

fn describe(client: &str, purpose: &Purpose, key_name: &str) -> String {
    let who = if client.is_empty() { "An app".to_string() } else { client.to_string() };
    let what = match purpose {
        Purpose::Login { user } if !user.is_empty() => format!("log in to a server as {user}"),
        Purpose::Login { .. } | Purpose::Unknown => "log in to a server".to_string(),
        Purpose::Git => "sign a Git commit".to_string(),
        Purpose::Sign { namespace } => format!("sign data for {namespace}"),
    };
    format!("{who} wants to {what} with your SSH key \u{201c}{key_name}\u{201d}.")
}

impl AppView {
    pub(super) fn sync_agent(&mut self, cx: &mut Context<Self>) {
        let wanted = state::settings(cx).ssh_agent;
        if wanted == self.agent.wanted {
            return;
        }
        self.agent.wanted = wanted;
        self.agent.server = None;
        let status = if wanted {
            match start(&pipe_name(), self.agent.requests.clone()) {
                Ok(server) => {
                    self.agent.server = Some(server);
                    ServiceStatus::Running
                }
                Err(e) => ServiceStatus::Failed(e.into()),
            }
        } else {
            ServiceStatus::Off
        };
        state::set_agent_status(cx, status);
    }

    fn agent_request(&mut self, request: AgentRequest, window: &mut Window, cx: &mut Context<Self>) {
        if request.reply.is_closed() {
            return;
        }
        if !state::settings(cx).ssh_agent {
            let _ = request.reply.try_send(ssh_agent::failure());
            return;
        }
        match &self.screen {
            Screen::Vault(_) => self.serve_agent(request, window, cx),
            Screen::Unlock(view) => {
                self.agent.waiting.retain(|r| !r.reply.is_closed());
                self.agent.waiting.push(request);
                view.update(cx, |view, cx| view.set_notice(Some(UNLOCK_NOTICE.into()), cx));
                platform::show_window(window);
            }
            Screen::Login(_) => {
                let answer = match request.ask {
                    Ask::List => ssh_agent::identities_answer(&[]),
                    Ask::Sign { .. } => ssh_agent::failure(),
                };
                let _ = request.reply.try_send(answer);
            }
        }
    }

    pub(super) fn serve_waiting_agent_requests(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for request in std::mem::take(&mut self.agent.waiting) {
            if !request.reply.is_closed() {
                self.agent_request(request, window, cx);
            }
        }
    }

    fn serve_agent(&mut self, request: AgentRequest, window: &mut Window, cx: &mut Context<Self>) {
        let Screen::Vault(view) = &self.screen else { return };
        let vault_view = view.read(cx);
        let vault = vault_view.vault();
        let account = vault_view.account().clone();
        let identities = ssh_agent::identities(&vault.items);
        let (key, data, flags) = match request.ask {
            Ask::List => {
                let _ = request.reply.try_send(ssh_agent::identities_answer(&identities));
                return;
            }
            Ask::Sign { key, data, flags } => (key, data, flags),
        };
        let Some(identity) = identities.into_iter().find(|i| i.blob == key) else {
            let _ = request.reply.try_send(ssh_agent::failure());
            return;
        };
        let private_key = vault.item(&identity.item_id).map(|i| i.value("privateKey").to_string()).unwrap_or_default();
        let prompt = state::settings(cx).ssh_prompt;
        let trusted = !identity.reprompt
            && match prompt {
                SshPrompt::Always => false,
                SshPrompt::UntilLocked => self.agent.trusted.contains(&identity.item_id),
                SshPrompt::Never => true,
            };
        let job = SignJob { private_key, key, data, flags, key_name: identity.name.clone(), reply: request.reply };
        if trusted {
            self.sign(job, window, cx);
            return;
        }
        let message = describe(&request.client, &ssh_agent::purpose(&job.data), &identity.name);
        if identity.reprompt {
            self.confirm_agent_reprompt(account, message, job, window, cx);
            return;
        }
        let remember = (prompt == SshPrompt::UntilLocked && !identity.reprompt).then_some(identity.item_id);
        let job = Rc::new(RefCell::new(Some(job)));
        let app = cx.entity().downgrade();
        platform::show_window(window);
        window.open_alert_dialog(cx, move |alert, _, _| {
            let (approved, denied) = (job.clone(), job.clone());
            let (app, remember) = (app.clone(), remember.clone());
            alert
                .title("Allow SSH key use?")
                .description(message.clone())
                .confirm()
                .ok_text("Allow")
                .cancel_text("Deny")
                .on_ok(move |_, window, cx| {
                    if let Some(job) = approved.borrow_mut().take() {
                        let remember = remember.clone();
                        let _ = app.update(cx, |this, cx| {
                            this.agent.trusted.extend(remember);
                            this.sign(job, window, cx);
                        });
                    }
                    true
                })
                .on_close(move |_, _, _| {
                    if let Some(job) = denied.borrow_mut().take() {
                        let _ = job.reply.try_send(ssh_agent::failure());
                    }
                })
        });
    }

    fn confirm_agent_reprompt(
        &mut self,
        account: AccountState,
        message: String,
        job: SignJob,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let input = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Master password"));
        input.update(cx, |s, cx| s.focus(window, cx));
        let job = Rc::new(RefCell::new(Some(job)));
        let cancelled = Rc::new(RefCell::new(false));
        let in_flight = Rc::new(RefCell::new(false));
        let app = cx.entity().downgrade();
        platform::show_window(window);
        window.open_dialog(cx, move |dialog, _, cx| {
            let (app, input_for_verify, verify_job, account) =
                (app.clone(), input.clone(), job.clone(), account.clone());
            let (verify_cancelled, verify_busy) = (cancelled.clone(), in_flight.clone());
            let verify = move |window: &mut Window, cx: &mut App| {
                if *verify_cancelled.borrow() || *verify_busy.borrow() {
                    return;
                }
                *verify_busy.borrow_mut() = true;
                let password = input_for_verify.read(cx).value().to_string();
                let (job, account) = (verify_job.clone(), account.clone());
                let (cancelled, busy) = (verify_cancelled.clone(), verify_busy.clone());
                let _ = app.update(cx, |this, cx| {
                    this.verify_agent_reprompt(account, password, job, cancelled, busy, window, cx)
                });
            };
            let deny = |slot: &Rc<RefCell<Option<SignJob>>>, flag: &Rc<RefCell<bool>>| {
                *flag.borrow_mut() = true;
                if let Some(job) = slot.borrow_mut().take() {
                    let _ = job.reply.try_send(ssh_agent::failure());
                }
            };
            let (x_job, cancel_job, close_job) = (job.clone(), job.clone(), job.clone());
            let (x_flag, cancel_flag, close_flag) = (cancelled.clone(), cancelled.clone(), cancelled.clone());
            dialog
                .close_button(false)
                .title(dialog_title_on_close("Allow SSH key use?", move |_, _| deny(&x_job, &x_flag)))
                .w(px(400.))
                .child(
                    v_flex()
                        .gap_4()
                        .child(div().text_sm().child(message.clone()))
                        .child(field(&input, cx).mask_toggle())
                        .child(
                            h_flex()
                                .justify_end()
                                .gap_2()
                                .child(btn("ssh-rp-cancel").ghost().label("Deny").on_click(move |_, window, cx| {
                                    deny(&cancel_job, &cancel_flag);
                                    window.close_dialog(cx);
                                }))
                                .child(
                                    btn("ssh-rp-ok")
                                        .primary()
                                        .label("Allow")
                                        .on_click(move |_, window, cx| verify(window, cx)),
                                ),
                        ),
                )
                .on_close(move |_, _, _| deny(&close_job, &close_flag))
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_agent_reprompt(
        &mut self,
        account: AccountState,
        password: String,
        job: Rc<RefCell<Option<SignJob>>>,
        cancelled: Rc<RefCell<bool>>,
        in_flight: Rc<RefCell<bool>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let task = cx.background_spawn(async move { session::verify_master_password(&account, &password) });
        cx.spawn_in(window, async move |this, cx| {
            let ok = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                *in_flight.borrow_mut() = false;
                if *cancelled.borrow() {
                    return;
                }
                if !ok {
                    window.push_notification(Notification::error("Wrong master password."), cx);
                    return;
                }
                let Some(job) = job.borrow_mut().take() else { return };
                window.close_dialog(cx);
                this.sign(job, window, cx);
            });
        })
        .detach();
    }

    fn sign(&mut self, job: SignJob, window: &mut Window, cx: &mut Context<Self>) {
        let SignJob { private_key, key, data, flags, key_name, reply } = job;
        let task = cx.background_spawn(async move { ssh_agent::sign(&private_key, &key, &data, flags) });
        cx.spawn_in(window, async move |_, cx| {
            let answer = match task.await {
                Ok(answer) => answer,
                Err(e) => {
                    log::error!("ssh agent: {e}");
                    let message = format!("Could not use the SSH key \u{201c}{key_name}\u{201d}: {e}");
                    let _ = cx.update(|window, cx| window.push_notification(Notification::error(message), cx));
                    ssh_agent::failure()
                }
            };
            let _ = reply.try_send(answer);
        })
        .detach();
    }
}

struct SignJob {
    private_key: String,
    key: Vec<u8>,
    data: Vec<u8>,
    flags: u32,
    key_name: String,
    reply: async_channel::Sender<Vec<u8>>,
}
