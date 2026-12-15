use std::cell::RefCell;
use std::rc::Rc;

use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::input::InputState;
use gpui_kit::component::notification::Notification;
use gpui_kit::component::{WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::passkey::{Passkey, uri_serves};
use vault_desk_core::passkey_ipc::{AssertRequest, CreateRequest, Refusal, Request, Response};
use vault_desk_core::session;
use vault_desk_core::vault::{ItemDraft, ItemKind, UriEntry};

use super::VaultView;
use crate::passkey_pipe::PasskeyRequest;
use crate::platform;
use crate::ui::{btn, dialog_title_on_close, field};

pub(super) type Reply = Rc<RefCell<Option<async_channel::Sender<Response>>>>;

fn answer(reply: &Reply, response: Response) {
    if let Some(reply) = reply.borrow_mut().take() {
        let _ = reply.try_send(response);
    }
}

fn refused(reason: Refusal) -> Response {
    Response::Refused { reason }
}

fn user_label(user_name: &str, display_name: &str) -> String {
    if user_name.is_empty() { display_name.to_string() } else { user_name.to_string() }
}

fn new_login(ask: &CreateRequest) -> ItemDraft {
    let mut draft = ItemDraft::new(ItemKind::Login);
    draft.name = if ask.rp_name.is_empty() { ask.rp_id.clone() } else { ask.rp_name.clone() };
    draft.values.insert("username".into(), ask.user_name.clone());
    draft.uris.push(UriEntry { uri: format!("https://{}", ask.rp_id), match_type: None });
    draft
}

struct Candidate {
    item_id: String,
    label: String,
    passkey: Passkey,
}

impl VaultView {
    pub fn passkey_request(&mut self, request: PasskeyRequest, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_passkey(window, cx);
        let reply: Reply = Rc::new(RefCell::new(Some(request.reply)));
        self.passkey_reply = reply.clone();
        platform::show_window(window);
        match request.ask {
            Request::Create(ask) => self.offer_passkey_save(ask, reply, window, cx),
            Request::Assert(ask) => self.offer_passkey_sign_in(ask, reply, window, cx),
            Request::Status | Request::Cancel => answer(&reply, refused(Refusal::Failed("unexpected request".into()))),
        }
    }

    pub fn cancel_passkey(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.passkey_reply.borrow().is_some() {
            answer(&self.passkey_reply, refused(Refusal::Cancelled));
            window.close_all_dialogs(cx);
        }
    }

    fn passkey_target(&self, ask: &CreateRequest) -> Option<(String, String)> {
        let mut found = self.session.vault.items.iter().filter(|i| {
            i.kind == ItemKind::Login
                && i.editable
                && i.passkey_count == 0
                && !i.reprompt
                && !i.deleted
                && !i.is_archived()
                && !i.decrypt_failed
                && !ask.user_name.is_empty()
                && i.value("username").eq_ignore_ascii_case(&ask.user_name)
                && i.uris.iter().any(|u| uri_serves(&u.uri, &ask.rp_id))
        });
        let first = found.next()?;
        found.next().is_none().then(|| (first.id.clone(), first.name.clone()))
    }

    fn offer_passkey_save(&mut self, ask: CreateRequest, reply: Reply, window: &mut Window, cx: &mut Context<Self>) {
        let site = if ask.rp_name.is_empty() { ask.rp_id.clone() } else { ask.rp_name.clone() };
        let user = user_label(&ask.user_name, &ask.user_display_name);
        let saved = self.session.vault.passkeys(&ask.rp_id);
        if saved.iter().any(|(_, p)| ask.excluded.contains(&p.credential_id)) {
            let message = format!("VaultDesk already has a passkey for {user} on {site}.");
            window.open_alert_dialog(cx, move |alert, _, _| {
                let (ok, closed) = (reply.clone(), reply.clone());
                alert
                    .title("Passkey already saved")
                    .description(message.clone())
                    .on_ok(move |_, _, _| {
                        answer(&ok, refused(Refusal::AlreadySaved));
                        true
                    })
                    .on_close(move |_, _, _| answer(&closed, refused(Refusal::AlreadySaved)))
            });
            return;
        }
        let target = self.passkey_target(&ask);
        let place = match &target {
            Some((_, name)) => format!("It goes into your login \u{201c}{name}\u{201d}."),
            None => "It is saved as a new login.".to_string(),
        };
        let message = format!("Save a passkey for {user} on {site}? {place}");
        let view = cx.entity().downgrade();
        let ask = Rc::new(ask);
        window.open_alert_dialog(cx, move |alert, _, _| {
            let (approved, denied) = (reply.clone(), reply.clone());
            let (view, ask, target_id) = (view.clone(), ask.clone(), target.as_ref().map(|(id, _)| id.clone()));
            alert
                .title("Save passkey?")
                .description(message.clone())
                .confirm()
                .ok_text("Save")
                .cancel_text("Cancel")
                .on_ok(move |_, window, cx| {
                    if let Some(sender) = approved.borrow_mut().take() {
                        let target_id = target_id.clone();
                        let _ = view.update(cx, |this, cx| this.save_passkey(&ask, target_id, sender, window, cx));
                    }
                    true
                })
                .on_close(move |_, _, _| answer(&denied, refused(Refusal::Cancelled)))
        });
    }

    fn save_passkey(
        &mut self,
        ask: &CreateRequest,
        target_id: Option<String>,
        reply: async_channel::Sender<Response>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let draft = match target_id.as_deref().and_then(|id| self.session.vault.item(id)) {
            Some(item) => ItemDraft::from_item(item),
            None => new_login(ask),
        };
        let prepared =
            Passkey::create(&ask.rp_id, &ask.rp_name, &ask.user_handle, &ask.user_name, &ask.user_display_name)
                .and_then(|passkey| {
                    let body = self.session.vault.build_passkey_request(&draft, &passkey)?;
                    Ok((body, passkey.registration_data(ask.user_verified)?))
                });
        let (body, authenticator_data) = match prepared {
            Ok(prepared) => prepared,
            Err(e) => {
                let _ = reply.try_send(refused(Refusal::Failed(e.to_string())));
                window.push_notification(Notification::error(format!("Could not create the passkey: {e}")), cx);
                return;
            }
        };
        let api = self.session.api.clone();
        let id = draft.id.clone();
        let task = cx.background_spawn(async move {
            match &id {
                Some(id) => api.update_cipher(id, &body),
                None => api.create_cipher(&body),
            }
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(raw) => {
                    this.session.vault.upsert_raw_cipher(raw);
                    this.refresh_visible(cx);
                    this.persist(false, cx);
                    let _ = reply.try_send(Response::Created { authenticator_data });
                    window.push_notification(Notification::success("Passkey saved.").autohide(true), cx);
                }
                Err(e) => {
                    let _ = reply.try_send(refused(Refusal::Failed(e.to_string())));
                    if !this.handle_api_error(&e, window, cx) {
                        window.push_notification(Notification::error(format!("Could not save the passkey: {e}")), cx);
                    }
                }
            });
        })
        .detach();
    }

    fn passkey_needs_reprompt(&self, item_id: &str) -> bool {
        self.session.vault.item(item_id).is_some_and(|i| i.reprompt) && !self.reprompt_passed.contains(item_id)
    }

    fn offer_passkey_sign_in(&mut self, ask: AssertRequest, reply: Reply, window: &mut Window, cx: &mut Context<Self>) {
        let mut candidates: Vec<Candidate> = self
            .session
            .vault
            .passkeys(&ask.rp_id)
            .into_iter()
            .filter(|(_, p)| ask.allowed.is_empty() || ask.allowed.contains(&p.credential_id))
            .map(|(item_id, passkey)| {
                let item_name = self.session.vault.item(&item_id).map(|i| i.name.clone()).unwrap_or_default();
                let user = user_label(&passkey.user_name, &passkey.user_display_name);
                let label = if user.is_empty() { item_name } else { user };
                Candidate { item_id, label, passkey }
            })
            .collect();
        let ask = Rc::new(ask);
        match candidates.len() {
            0 => {
                answer(&reply, refused(Refusal::NoPasskey));
                let message = format!("VaultDesk has no passkey for {}.", ask.rp_id);
                window.push_notification(Notification::info(message).autohide(true), cx);
            }
            1 => {
                let Some(only) = candidates.pop() else { return };
                if self.passkey_needs_reprompt(&only.item_id) {
                    self.confirm_master_password(only, ask, reply, window, cx);
                } else if ask.user_verified {
                    self.use_passkey(only, ask, reply, window, cx);
                } else {
                    self.confirm_sign_in(only, ask, reply, window, cx);
                }
            }
            _ => self.choose_passkey(candidates, ask, reply, window, cx),
        }
    }

    fn confirm_sign_in(
        &mut self,
        only: Candidate,
        ask: Rc<AssertRequest>,
        reply: Reply,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let message = format!("Sign in to {} as {}?", ask.rp_id, only.label);
        let view = cx.entity().downgrade();
        let only = Rc::new(RefCell::new(Some(only)));
        window.open_alert_dialog(cx, move |alert, _, _| {
            let (approved, denied) = (reply.clone(), reply.clone());
            let (view, ask, only) = (view.clone(), ask.clone(), only.clone());
            alert
                .title("Use passkey?")
                .description(message.clone())
                .confirm()
                .ok_text("Sign in")
                .cancel_text("Cancel")
                .on_ok(move |_, window, cx| {
                    if let Some(only) = only.borrow_mut().take() {
                        let (ask, reply) = (ask.clone(), approved.clone());
                        let _ = view.update(cx, |this, cx| this.use_passkey(only, ask, reply, window, cx));
                    }
                    true
                })
                .on_close(move |_, _, _| answer(&denied, refused(Refusal::Cancelled)))
        });
    }

    fn choose_passkey(
        &mut self,
        candidates: Vec<Candidate>,
        ask: Rc<AssertRequest>,
        reply: Reply,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let view = cx.entity().downgrade();
        let title = format!("Sign in to {}", ask.rp_id);
        let labels: Vec<String> = candidates.iter().map(|c| c.label.clone()).collect();
        let candidates = Rc::new(RefCell::new(candidates.into_iter().map(Some).collect::<Vec<_>>()));
        window.open_dialog(cx, move |dialog, _, _| {
            let accounts = labels.iter().enumerate().map(|(ix, label)| {
                let (view, ask, reply, candidates) = (view.clone(), ask.clone(), reply.clone(), candidates.clone());
                btn(("passkey-account", ix)).ghost().label(label.clone()).on_click(move |_, window, cx| {
                    let Some(chosen) = candidates.borrow_mut().get_mut(ix).and_then(Option::take) else { return };
                    window.close_dialog(cx);
                    let (ask, reply) = (ask.clone(), reply.clone());
                    let _ = view.update(cx, |this, cx| {
                        if this.passkey_needs_reprompt(&chosen.item_id) {
                            this.confirm_master_password(chosen, ask, reply, window, cx);
                        } else {
                            this.use_passkey(chosen, ask, reply, window, cx);
                        }
                    });
                })
            });
            let (x_close, cancel, closed) = (reply.clone(), reply.clone(), reply.clone());
            dialog
                .close_button(false)
                .title(dialog_title_on_close(title.clone(), move |_, _| answer(&x_close, refused(Refusal::Cancelled))))
                .w(px(400.))
                .child(v_flex().gap_1().children(accounts).child(h_flex().justify_end().pt_3().child(
                    btn("passkey-cancel").ghost().label("Cancel").on_click(move |_, window, cx| {
                        answer(&cancel, refused(Refusal::Cancelled));
                        window.close_dialog(cx);
                    }),
                )))
                .on_close(move |_, _, _| answer(&closed, refused(Refusal::Cancelled)))
        });
    }

    fn confirm_master_password(
        &mut self,
        chosen: Candidate,
        ask: Rc<AssertRequest>,
        reply: Reply,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let input = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Master password"));
        input.update(cx, |s, cx| s.focus(window, cx));
        let view = cx.entity().downgrade();
        let title = format!("Sign in to {} as {}", ask.rp_id, chosen.label);
        let chosen = Rc::new(RefCell::new(Some(chosen)));
        let cancelled = Rc::new(RefCell::new(false));
        let in_flight = Rc::new(RefCell::new(false));
        window.open_dialog(cx, move |dialog, _, cx| {
            let (view, input_for_verify, ask, chosen) = (view.clone(), input.clone(), ask.clone(), chosen.clone());
            let (verify_reply, verify_cancelled, verify_busy) = (reply.clone(), cancelled.clone(), in_flight.clone());
            let verify = move |window: &mut Window, cx: &mut App| {
                if *verify_cancelled.borrow() || *verify_busy.borrow() {
                    return;
                }
                *verify_busy.borrow_mut() = true;
                let password = input_for_verify.read(cx).value().to_string();
                let (ask, reply, chosen) = (ask.clone(), verify_reply.clone(), chosen.clone());
                let (cancelled, busy) = (verify_cancelled.clone(), verify_busy.clone());
                let _ = view.update(cx, |this, cx| {
                    this.verify_passkey_reprompt(password, chosen, ask, reply, cancelled, busy, window, cx)
                });
            };
            let (x_reply, cancel_reply, close_reply) = (reply.clone(), reply.clone(), reply.clone());
            let (x_cancelled, cancel_flag, close_flag) = (cancelled.clone(), cancelled.clone(), cancelled.clone());
            dialog
                .close_button(false)
                .title(dialog_title_on_close(title.clone(), move |_, _| {
                    *x_cancelled.borrow_mut() = true;
                    answer(&x_reply, refused(Refusal::Cancelled));
                }))
                .w(px(400.))
                .child(
                    v_flex().gap_4().child(field(&input, cx).mask_toggle()).child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(btn("passkey-rp-cancel").ghost().label("Cancel").on_click(move |_, window, cx| {
                                *cancel_flag.borrow_mut() = true;
                                answer(&cancel_reply, refused(Refusal::Cancelled));
                                window.close_dialog(cx);
                            }))
                            .child(
                                btn("passkey-rp-ok")
                                    .primary()
                                    .label("Sign in")
                                    .on_click(move |_, window, cx| verify(window, cx)),
                            ),
                    ),
                )
                .on_close(move |_, _, _| {
                    *close_flag.borrow_mut() = true;
                    answer(&close_reply, refused(Refusal::Cancelled));
                })
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_passkey_reprompt(
        &mut self,
        password: String,
        chosen: Rc<RefCell<Option<Candidate>>>,
        ask: Rc<AssertRequest>,
        reply: Reply,
        cancelled: Rc<RefCell<bool>>,
        in_flight: Rc<RefCell<bool>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let account = self.session.account.clone();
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
                let Some(chosen) = chosen.borrow_mut().take() else { return };
                window.close_dialog(cx);
                this.reprompt_passed.insert(chosen.item_id.clone());
                this.use_passkey_verified(chosen, &ask, &reply, true, window, cx);
            });
        })
        .detach();
    }

    fn use_passkey(
        &mut self,
        chosen: Candidate,
        ask: Rc<AssertRequest>,
        reply: Reply,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.use_passkey_verified(chosen, &ask, &reply, false, window, cx);
    }

    fn use_passkey_verified(
        &mut self,
        chosen: Candidate,
        ask: &AssertRequest,
        reply: &Reply,
        verified_here: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Candidate { item_id, mut passkey, .. } = chosen;
        match passkey.assert(&ask.client_data_hash, ask.user_verified || verified_here) {
            Ok(assertion) => answer(
                reply,
                Response::Asserted {
                    credential_id: passkey.credential_id.clone(),
                    authenticator_data: assertion.authenticator_data,
                    signature: assertion.signature,
                    user_handle: passkey.user_handle.clone(),
                },
            ),
            Err(e) => {
                answer(reply, refused(Refusal::Failed(e.to_string())));
                window.push_notification(Notification::error(format!("Could not use the passkey: {e}")), cx);
                return;
            }
        }
        if passkey.counter > 0 {
            self.store_passkey(&item_id, &passkey, window, cx);
        }
    }

    fn store_passkey(&mut self, item_id: &str, passkey: &Passkey, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.session.vault.item(item_id) else { return };
        let body = match self.session.vault.build_passkey_request(&ItemDraft::from_item(item), passkey) {
            Ok(body) => body,
            Err(e) => {
                log::error!("saving the passkey counter failed: {e}");
                return;
            }
        };
        let api = self.session.api.clone();
        let id = item_id.to_string();
        let task = cx.background_spawn(async move { api.update_cipher(&id, &body) });
        self.run_mutation(
            task,
            None,
            |this, raw, _| {
                this.session.vault.upsert_raw_cipher(raw);
            },
            window,
            cx,
        );
    }
}
