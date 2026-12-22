use std::ops::Range;
use std::path::PathBuf;

use gpui_kit::component::button::{ButtonVariant, ButtonVariants};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::{ActiveTheme, Sizable, StyledExt, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use jiff::Timestamp;
use vault_desk_core::Error;
use vault_desk_core::sends::{SendDraft, SendItem, SendKind, SendStatus};

use super::{MAX_ATTACHMENT, ROW_H, VaultView, masked};
use crate::send_form::{SendForm, SendFormEvent};
use crate::ui::{Ico, btn, copy_value, field, field_icon, format_date, format_size, icon, mono_font, selectable};

const TEXT_KEY: &str = "send-text";

fn send_icon(kind: SendKind) -> Ico {
    match kind {
        SendKind::Text => Ico::FileText,
        SendKind::File => Ico::File,
    }
}

fn status_line(send: &SendItem, now: Timestamp) -> (SharedString, bool) {
    match send.status(now) {
        SendStatus::Active => match &send.expiration_date {
            Some(date) => (format!("Link stops working {}", format_date(date)).into(), false),
            None => (format!("Deletes {}", format_date(&send.deletion_date)).into(), false),
        },
        SendStatus::Disabled => ("Turned off".into(), true),
        SendStatus::Expired => ("Link expired".into(), true),
        SendStatus::MaxAccessReached => ("Reached its open limit".into(), true),
        SendStatus::PendingDeletion => ("Waiting to be deleted".into(), true),
    }
}

impl VaultView {
    fn send_link(&self, send: &SendItem) -> String {
        send.link(&self.session.account.server_url)
    }

    pub(super) fn select_send(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        if self.send_selected != id {
            self.revealed.remove(TEXT_KEY);
        }
        self.send_selected = id;
        self.send_editor = None;
        cx.notify();
    }

    pub(super) fn new_send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_send_editor(SendKind::Text, None, window, cx);
    }

    fn open_send_editor(&mut self, kind: SendKind, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        if self.session.vault.policies.disable_send {
            let message = "Your organization turned off creating and editing Sends. You can still delete them.";
            window.push_notification(Notification::warning(message), cx);
            return;
        }
        let existing = id.as_deref().and_then(|id| self.session.vault.send(id)).cloned();
        let form = cx.new(|cx| SendForm::new(kind, existing.as_ref(), window, cx));
        self.send_editor_sub = Some(cx.subscribe_in(
            &form,
            window,
            move |this: &mut Self, form, ev: &SendFormEvent, window, cx| match ev {
                SendFormEvent::Cancel => {
                    this.send_editor = None;
                    cx.notify();
                }
                SendFormEvent::Save { draft, file } => {
                    this.save_send(form.clone(), (**draft).clone(), file.clone(), id.clone(), window, cx)
                }
            },
        ));
        self.send_editor = Some(form);
        cx.notify();
    }

    fn save_send(
        &mut self,
        form: Entity<SendForm>,
        draft: SendDraft,
        file: Option<PathBuf>,
        id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let existing = id.as_deref().and_then(|id| self.session.vault.send(id)).cloned();
        if id.is_some() && existing.is_none() {
            form.update(cx, |f, cx| f.set_error("This Send no longer exists. Sync, then try again.", cx));
            return;
        }
        form.update(cx, |f, cx| f.set_saving(true, cx));
        let user_key = self.session.vault.user_key().clone();
        let api = self.session.api.clone();
        let task = cx.background_spawn(async move {
            let data = match &file {
                Some(path) => {
                    let unreadable = |e: std::io::Error| Error::Storage(format!("could not read the file: {e}"));
                    if std::fs::metadata(path).map_err(unreadable)?.len() > MAX_ATTACHMENT {
                        return Err(Error::Protocol("Files can be up to 500 MB.".into()));
                    }
                    Some(std::fs::read(path).map_err(unreadable)?)
                }
                None => None,
            };
            let prepared = draft.encrypt(&user_key, existing.as_ref(), data.as_deref())?;
            drop(data);
            match &existing {
                Some(send) => api.update_send(&send.id, &prepared.body),
                None => api.create_send(&prepared),
            }
        });
        let is_new = id.is_none();
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(raw) => {
                    let saved = this.session.vault.upsert_raw_send(raw);
                    this.refresh_visible(cx);
                    if this.send_editor.as_ref() == Some(&form) {
                        this.select_send(saved, cx);
                    }
                    this.persist(false, cx);
                    let message = if is_new { "Send created. Copy its link to share it." } else { "Changes saved." };
                    window.push_notification(Notification::success(message).autohide(true), cx);
                }
                Err(e) => {
                    if !this.handle_api_error(&e, window, cx) {
                        form.update(cx, |f, cx| f.set_error(e.to_string(), cx));
                    }
                }
            });
        })
        .detach();
    }

    fn confirm_delete_send(&mut self, id: String, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let id = id.clone();
            alert
                .title(format!("Delete “{name}”?"))
                .description("The link stops working right away. This can't be undone.")
                .confirm()
                .ok_text("Delete Send")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, window, cx| {
                    let id = id.clone();
                    let _ = view.update(cx, |this, cx| {
                        let api = this.session.api.clone();
                        let target = id.clone();
                        let task = cx.background_spawn(async move { api.delete_send(&target) });
                        this.run_mutation(
                            task,
                            Some("Send deleted."),
                            move |this, _, cx| {
                                this.session.vault.remove_send(&id);
                                this.select_send(None, cx);
                            },
                            window,
                            cx,
                        );
                    });
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    fn confirm_remove_send_password(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let id = id.clone();
            alert
                .title("Remove the password?")
                .description("Anyone with the link can then open this Send.")
                .confirm()
                .ok_text("Remove password")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, window, cx| {
                    let id = id.clone();
                    let _ = view.update(cx, |this, cx| {
                        let api = this.session.api.clone();
                        let task = cx.background_spawn(async move { api.remove_send_password(&id) });
                        this.run_mutation(
                            task,
                            Some("Password removed."),
                            |this, raw, _| {
                                this.session.vault.upsert_raw_send(raw);
                            },
                            window,
                            cx,
                        );
                    });
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    fn render_send_rows(&mut self, range: Range<usize>, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme().clone();
        let now = Timestamp::now();
        range
            .filter_map(|ix| {
                let send = self.session.vault.sends.get(*self.visible_sends.get(ix)?)?;
                let active = self.send_selected.as_deref() == Some(send.id.as_str());
                let (status, warn) = status_line(send, now);
                let id = send.id.clone();
                Some(
                    div()
                        .w_full()
                        .px_2()
                        .child(
                            selectable(h_flex().id(SharedString::from(format!("send-row-{}", send.id))), active, cx)
                                .w_full()
                                .h(px(ROW_H))
                                .px_2()
                                .gap_3()
                                .child(
                                    div()
                                        .size(px(32.))
                                        .flex_none()
                                        .rounded(px(8.))
                                        .bg(if active { theme.primary.opacity(0.18) } else { theme.secondary })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(icon(send_icon(send.kind)).size(px(16.)).text_color(if active {
                                            theme.primary
                                        } else {
                                            theme.muted_foreground
                                        })),
                                )
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .child(
                                            h_flex()
                                                .gap_1()
                                                .child(
                                                    div().text_sm().font_medium().truncate().child(send.name.clone()),
                                                )
                                                .when(send.has_password, |el| {
                                                    el.child(
                                                        icon(Ico::Lock)
                                                            .size(px(11.))
                                                            .text_color(theme.muted_foreground),
                                                    )
                                                }),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .truncate()
                                                .text_color(if warn { theme.warning } else { theme.muted_foreground })
                                                .child(status),
                                        ),
                                )
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.select_send(Some(id.clone()), cx)
                                })),
                        )
                        .into_any_element(),
                )
            })
            .collect()
    }

    pub(super) fn render_send_list(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let count = self.visible_sends.len();
        let body: AnyElement = if count == 0 {
            let message: SharedString = if self.query.is_empty() {
                "No Sends yet. A Send shares text or a file through a link that stops working when you choose.".into()
            } else {
                format!("No Sends match “{}”.", self.query).into()
            };
            v_flex()
                .flex_1()
                .items_center()
                .justify_center()
                .gap_3()
                .px_6()
                .text_sm()
                .text_center()
                .text_color(theme.muted_foreground)
                .child(message)
                .when(self.query.is_empty(), |el| {
                    el.child(
                        btn("empty-new-send")
                            .ghost()
                            .small()
                            .icon(icon(Ico::Plus))
                            .label("New Send")
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.new_send(window, cx))),
                    )
                })
                .into_any_element()
        } else {
            uniform_list(
                "send-list",
                count,
                cx.processor(|this, range: Range<usize>, _window, cx| this.render_send_rows(range, cx)),
            )
            .track_scroll(&self.send_list_scroll)
            .flex_1()
            .into_any_element()
        };

        v_flex()
            .w(px(super::LIST_W))
            .h_full()
            .flex_none()
            .border_r_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .px_3()
                    .h(px(60.))
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            field(&self.search, cx)
                                .aria_label("Search")
                                .prefix(field_icon(Ico::Search, cx))
                                .cleanable(true),
                        ),
                    )
                    .child(
                        btn("new-send")
                            .primary()
                            .icon(icon(Ico::Plus))
                            .tooltip(format!("New Send ({})", crate::platform::shortcut("N")))
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.new_send(window, cx))),
                    ),
            )
            .child(body)
    }

    pub(super) fn render_send_pane(&mut self, cx: &mut Context<Self>) -> AnyElement {
        if let Some(editor) = &self.send_editor {
            return editor.clone().into_any_element();
        }
        match self.send_selected.as_deref().and_then(|id| self.session.vault.send(id)).cloned() {
            Some(send) => self.render_send_detail(send, cx).into_any_element(),
            None => {
                let theme = cx.theme();
                v_flex()
                    .size_full()
                    .items_center()
                    .justify_center()
                    .child(icon(Ico::Send).size(px(48.)).text_color(theme.secondary))
                    .into_any_element()
            }
        }
    }

    fn send_row(
        &self,
        label: &'static str,
        value: impl Into<SharedString>,
        trailing: Option<AnyElement>,
        cx: &App,
    ) -> AnyElement {
        let theme = cx.theme();
        v_flex()
            .px_4()
            .py_2p5()
            .gap_0p5()
            .child(div().text_xs().text_color(theme.muted_foreground).child(label))
            .child(
                h_flex()
                    .gap_2()
                    .items_start()
                    .child(div().flex_1().min_w_0().text_sm().child(value.into()))
                    .children(trailing),
            )
            .into_any_element()
    }

    fn render_send_detail(&mut self, send: SendItem, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let now = Timestamp::now();
        let (status, warn) = status_line(&send, now);
        let link = self.send_link(&send);
        let mut groups: Vec<AnyElement> = Vec::new();

        let link_copy = link.clone();
        let link_row = h_flex()
            .px_4()
            .py_2p5()
            .gap_3()
            .child(field_icon(Ico::Link, cx))
            .child(div().flex_1().min_w_0().text_sm().truncate().font_family(mono_font(cx)).child(link.clone()))
            .child(
                btn("copy-send-link")
                    .ghost()
                    .xsmall()
                    .icon(icon(Ico::Copy))
                    .tooltip("Copy link")
                    .on_click(move |_, window, cx| copy_value("Link", &link_copy, false, window, cx)),
            )
            .into_any_element();
        groups.extend(Self::group(vec![link_row], cx));

        match send.kind {
            SendKind::Text => {
                let revealed = !send.hidden || self.revealed.contains(TEXT_KEY);
                let shown = if revealed { send.text.clone() } else { masked(&send.text) };
                let text_copy = send.text.clone();
                let hidden = send.hidden;
                let actions = h_flex()
                    .gap_0p5()
                    .flex_none()
                    .when(hidden, |el| {
                        el.child(
                            btn("reveal-send-text")
                                .ghost()
                                .xsmall()
                                .icon(icon(if revealed { Ico::EyeOff } else { Ico::Eye }))
                                .tooltip(if revealed { "Hide" } else { "Show" })
                                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    if !this.revealed.remove(TEXT_KEY) {
                                        this.revealed.insert(TEXT_KEY.into());
                                    }
                                    cx.notify();
                                })),
                        )
                    })
                    .child(
                        btn("copy-send-text")
                            .ghost()
                            .xsmall()
                            .icon(icon(Ico::Copy))
                            .tooltip("Copy text")
                            .on_click(move |_, window, cx| copy_value("Text", &text_copy, hidden, window, cx)),
                    )
                    .into_any_element();
                let row = v_flex()
                    .px_4()
                    .py_2p5()
                    .gap_0p5()
                    .child(div().text_xs().text_color(theme.muted_foreground).child("Text"))
                    .child(
                        h_flex()
                            .gap_2()
                            .items_start()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_sm()
                                    .when(!revealed, |el| el.text_color(theme.muted_foreground))
                                    .child(shown),
                            )
                            .child(actions),
                    )
                    .into_any_element();
                groups.extend(Self::group(vec![row], cx));
            }
            SendKind::File => {
                if let Some(file) = &send.file {
                    let row = h_flex()
                        .px_4()
                        .py_2()
                        .gap_3()
                        .child(field_icon(Ico::File, cx))
                        .child(
                            v_flex()
                                .flex_1()
                                .min_w_0()
                                .child(div().text_sm().truncate().child(file.name.clone()))
                                .child(
                                    div().text_xs().text_color(theme.muted_foreground).child(format_size(file.size)),
                                ),
                        )
                        .into_any_element();
                    groups.extend(Self::group(vec![row], cx));
                }
            }
        }

        let opens = match send.max_access_count {
            Some(max) => format!("{} of {max}", send.access_count),
            None if send.access_count == 0 => "Not opened yet".into(),
            None => send.access_count.to_string(),
        };
        let expires = send.expiration_date.as_deref().map_or("Never".into(), format_date);
        let mut details = vec![
            self.send_row("Deletes on", format_date(&send.deletion_date), None, cx),
            self.send_row("Link stops working", expires, None, cx),
            self.send_row("Opened", opens, None, cx),
        ];
        if send.has_password {
            let id = send.id.clone();
            let remove = btn("remove-send-password")
                .ghost()
                .xsmall()
                .label("Remove")
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.confirm_remove_send_password(id.clone(), window, cx)
                }))
                .into_any_element();
            details.push(self.send_row("Password", "Recipients need a password", Some(remove), cx));
        }
        let email = if send.hide_email { "Hidden from recipients" } else { "Shown to recipients" };
        details.push(self.send_row("Your email address", email, None, cx));
        groups.extend(Self::group(details, cx));

        if !send.notes.is_empty() {
            let note = h_flex()
                .px_4()
                .py_2p5()
                .gap_3()
                .items_start()
                .child(div().pt_0p5().child(field_icon(Ico::StickyNote, cx)))
                .child(div().flex_1().min_w_0().text_sm().child(send.notes.clone()))
                .into_any_element();
            groups.extend(Self::group(vec![note], cx));
        }

        let (edit_id, delete_id, delete_name) = (send.id.clone(), send.id.clone(), send.name.clone());
        let kind = send.kind;
        let link_copy = link;
        let actions = h_flex()
            .gap_1()
            .child(
                btn("send-copy-link")
                    .ghost()
                    .small()
                    .icon(icon(Ico::Link))
                    .label("Copy link")
                    .on_click(move |_, window, cx| copy_value("Link", &link_copy, false, window, cx)),
            )
            .child(btn("send-delete").ghost().small().icon(icon(Ico::Trash)).tooltip("Delete Send").on_click(
                cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.confirm_delete_send(delete_id.clone(), delete_name.clone(), window, cx)
                }),
            ))
            .child(btn("send-edit").ghost().small().icon(icon(Ico::Pencil)).label("Edit").on_click(cx.listener(
                move |this, _: &ClickEvent, window, cx| this.open_send_editor(kind, Some(edit_id.clone()), window, cx),
            )));

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .px_6()
                    .h(px(72.))
                    .gap_3()
                    .flex_none()
                    .child(
                        div()
                            .size(px(40.))
                            .flex_none()
                            .rounded(px(10.))
                            .bg(theme.secondary)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(icon(send_icon(send.kind)).size(px(20.)).text_color(theme.muted_foreground)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(div().text_lg().font_semibold().truncate().child(send.name.clone()))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if warn { theme.warning } else { theme.muted_foreground })
                                    .child(status),
                            ),
                    )
                    .child(actions),
            )
            .child(div().id("send-detail-scroll").flex_1().overflow_y_scroll().child(
                v_flex().px_6().pt_2().pb_6().gap_3().max_w(px(760.)).children(groups).when(
                    !send.revision_date.is_empty(),
                    |el| {
                        el.child(
                            div()
                                .pt_1()
                                .px_1()
                                .text_xs()
                                .text_color(theme.muted_foreground)
                                .child(format!("Updated {}", format_date(&send.revision_date))),
                        )
                    },
                ),
            ))
    }
}
