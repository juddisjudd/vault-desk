use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;

use gpui_kit::component::WindowExt;
use gpui_kit::component::notification::Notification;
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::ssh_agent::{self, Purpose};
use vault_desk_core::store::SshPrompt;

use super::{AppView, Screen};
use crate::platform;
use crate::ssh_agent::{AgentRequest, Ask, Server, pipe_name, start};
use crate::state::{self, ServiceStatus};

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
        if !state::settings(cx).ssh_agent {
            let _ = request.reply.send(ssh_agent::failure());
            return;
        }
        match &self.screen {
            Screen::Vault(_) => self.serve_agent(request, window, cx),
            Screen::Unlock(view) => {
                self.agent.waiting.push(request);
                view.update(cx, |view, cx| view.set_notice(Some(UNLOCK_NOTICE.into()), cx));
                platform::show_window(window);
            }
            Screen::Login(_) => {
                let answer = match request.ask {
                    Ask::List => ssh_agent::identities_answer(&[]),
                    Ask::Sign { .. } => ssh_agent::failure(),
                };
                let _ = request.reply.send(answer);
            }
        }
    }

    pub(super) fn serve_waiting_agent_requests(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for request in std::mem::take(&mut self.agent.waiting) {
            self.agent_request(request, window, cx);
        }
    }

    fn serve_agent(&mut self, request: AgentRequest, window: &mut Window, cx: &mut Context<Self>) {
        let Screen::Vault(view) = &self.screen else { return };
        let vault = view.read(cx).vault();
        let identities = ssh_agent::identities(&vault.items);
        let (key, data, flags) = match request.ask {
            Ask::List => {
                let _ = request.reply.send(ssh_agent::identities_answer(&identities));
                return;
            }
            Ask::Sign { key, data, flags } => (key, data, flags),
        };
        let Some(identity) = identities.into_iter().find(|i| i.blob == key) else {
            let _ = request.reply.send(ssh_agent::failure());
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
                        let _ = job.reply.send(ssh_agent::failure());
                    }
                })
        });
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
            let _ = reply.send(answer);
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
    reply: mpsc::SyncSender<Vec<u8>>,
}
