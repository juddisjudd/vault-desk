use std::path::PathBuf;

use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::select::{Select, SelectItem, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, IndexPath, Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use jiff::{SignedDuration, Timestamp};
use vault_desk_core::sends::{SendDraft, SendItem, SendKind};

use crate::ui::{Ico, btn, error_text, field, field_icon, format_date, format_size, icon};

const KEEP: i64 = -1;
const NEVER: i64 = 0;
const LIFETIMES: [(i64, &str); 7] = [
    (1, "1 hour"),
    (24, "1 day"),
    (48, "2 days"),
    (72, "3 days"),
    (24 * 7, "7 days"),
    (24 * 14, "14 days"),
    (24 * 30, "30 days"),
];
const DEFAULT_LIFETIME: i64 = 24 * 7;

pub struct PickedFile {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
}

pub enum SendFormEvent {
    Save { draft: Box<SendDraft>, file: Option<PathBuf> },
    Cancel,
}

#[derive(Clone)]
struct Lifetime {
    hours: i64,
    label: SharedString,
}

impl SelectItem for Lifetime {
    type Value = i64;

    fn title(&self) -> SharedString {
        self.label.clone()
    }

    fn value(&self) -> &i64 {
        &self.hours
    }
}

fn lifetimes(first: Option<Lifetime>) -> Vec<Lifetime> {
    first.into_iter().chain(LIFETIMES.iter().map(|&(hours, label)| Lifetime { hours, label: label.into() })).collect()
}

fn keep(date: &str) -> Lifetime {
    Lifetime { hours: KEEP, label: format!("Keep: {}", format_date(date)).into() }
}

pub struct SendForm {
    base: SendDraft,
    is_new: bool,
    file_name: Option<String>,
    picked: Option<PickedFile>,
    name: Entity<InputState>,
    text: Entity<TextareaState>,
    notes: Entity<TextareaState>,
    password: Entity<InputState>,
    max_access: Entity<InputState>,
    deletion: Entity<SelectState<Vec<Lifetime>>>,
    expiration: Entity<SelectState<Vec<Lifetime>>>,
    hidden: bool,
    hide_email: bool,
    disabled: bool,
    has_password: bool,
    access_count: u32,
    error: Option<SharedString>,
    saving: bool,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<SendFormEvent> for SendForm {}

impl SendForm {
    pub fn new(kind: SendKind, existing: Option<&SendItem>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let base = existing.map_or_else(|| SendDraft::new(kind), SendDraft::from_send);
        let name = cx.new(|cx| InputState::new(window, cx).placeholder("Name").default_value(base.name.clone()));
        let text = cx.new(|cx| {
            TextareaState::new(window, cx).auto_grow(4, 14).placeholder("Text to send").default_value(base.text.clone())
        });
        let notes = cx.new(|cx| {
            TextareaState::new(window, cx)
                .auto_grow(2, 8)
                .placeholder("Only you can see these")
                .default_value(base.notes.clone())
        });
        let password_hint = if existing.is_some_and(|s| s.has_password) { "New password" } else { "Optional" };
        let password = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder(password_hint));
        let max_access = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("No limit")
                .default_value(base.max_access_count.map(|n| n.to_string()).unwrap_or_default())
        });

        let deletion_choices = lifetimes(existing.map(|s| keep(&s.deletion_date)));
        let deletion_ix = if existing.is_some() {
            0
        } else {
            deletion_choices.iter().position(|c| c.hours == DEFAULT_LIFETIME).unwrap_or(0)
        };
        let deletion = cx.new(|cx| SelectState::new(deletion_choices, Some(IndexPath::new(deletion_ix)), window, cx));
        let current_expiry = existing.and_then(|s| s.expiration_date.as_deref()).map(keep);
        let never = Lifetime { hours: NEVER, label: "Never".into() };
        let mut expiration_choices = lifetimes(Some(never));
        let expiration_ix = match current_expiry {
            Some(current) => {
                expiration_choices.insert(0, current);
                0
            }
            None => 0,
        };
        let expiration =
            cx.new(|cx| SelectState::new(expiration_choices, Some(IndexPath::new(expiration_ix)), window, cx));

        let save_on_enter = cx.subscribe_in(&name, window, |this: &mut Self, _, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                this.save(window, cx);
            }
        });
        name.update(cx, |s, cx| s.focus(window, cx));

        Self {
            is_new: existing.is_none(),
            file_name: existing.and_then(|s| s.file.as_ref()).map(|f| f.name.clone()),
            picked: None,
            hidden: base.hidden,
            hide_email: base.hide_email,
            disabled: base.disabled,
            has_password: existing.is_some_and(|s| s.has_password),
            access_count: existing.map_or(0, |s| s.access_count),
            name,
            text,
            notes,
            password,
            max_access,
            deletion,
            expiration,
            error: None,
            saving: false,
            base,
            _subscriptions: vec![save_on_enter],
        }
    }

    pub fn set_saving(&mut self, saving: bool, cx: &mut Context<Self>) {
        self.saving = saving;
        cx.notify();
    }

    pub fn set_error(&mut self, error: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.saving = false;
        self.error = Some(error.into());
        cx.notify();
    }

    fn set_kind(&mut self, kind: SendKind, cx: &mut Context<Self>) {
        if self.is_new && self.base.kind != kind {
            self.base.kind = kind;
            if kind != SendKind::File {
                self.picked = None;
            }
            self.error = None;
            cx.notify();
        }
    }

    fn pick_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let prompt = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Choose".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let path = match prompt.await {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => paths.remove(0),
                _ => return,
            };
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let name = path.file_name().map_or("file".into(), |n| n.to_string_lossy().into_owned());
            let _ = this.update_in(cx, |this, window, cx| {
                if this.name.read(cx).value().trim().is_empty() {
                    this.name.update(cx, |s, cx| s.set_value(name.clone(), window, cx));
                }
                this.picked = Some(PickedFile { path, name, size });
                this.error = None;
                cx.notify();
            });
        })
        .detach();
    }

    fn collect(&self, now: Timestamp, cx: &App) -> Result<SendDraft, String> {
        let mut draft = self.base.clone();
        draft.name = self.name.read(cx).value().trim().to_string();
        draft.text = self.text.read(cx).value().to_string();
        draft.notes = self.notes.read(cx).value().to_string();
        draft.hidden = self.hidden;
        draft.hide_email = self.hide_email && !crate::state::policies(cx).disable_hide_email;
        draft.disabled = self.disabled;
        let password = self.password.read(cx).value().to_string();
        draft.password = (!password.is_empty()).then_some(password);
        let max = self.max_access.read(cx).value().trim().to_string();
        draft.max_access_count = if max.is_empty() {
            None
        } else {
            Some(max.parse::<u32>().map_err(|_| "The access limit must be a whole number.".to_string())?)
        };
        let after = |hours: i64| now + SignedDuration::from_hours(hours);
        match self.deletion.read(cx).selected_value().copied() {
            Some(KEEP) | None => {}
            Some(hours) => draft.deletion_date = after(hours),
        }
        match self.expiration.read(cx).selected_value().copied() {
            Some(KEEP) => {}
            Some(NEVER) | None => draft.expiration_date = None,
            Some(hours) => draft.expiration_date = Some(after(hours)),
        }
        if draft.kind == SendKind::File
            && let Some(file) = &self.picked
        {
            draft.file_name = file.name.clone();
            if draft.name.is_empty() {
                draft.name = file.name.clone();
            }
        }
        if self.is_new && draft.kind == SendKind::File && self.picked.is_none() {
            return Err("Choose a file to send.".into());
        }
        draft.validate(now)?;
        Ok(draft)
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        match self.collect(Timestamp::now(), cx) {
            Ok(draft) => {
                self.error = None;
                let file = if self.is_new && draft.kind == SendKind::File {
                    self.picked.as_ref().map(|f| f.path.clone())
                } else {
                    None
                };
                cx.emit(SendFormEvent::Save { draft: Box::new(draft), file });
            }
            Err(message) => {
                if self.name.read(cx).value().trim().is_empty() && self.picked.is_none() {
                    self.name.update(cx, |s, cx| s.focus(window, cx));
                }
                self.error = Some(message.into());
                cx.notify();
            }
        }
    }

    fn render_kind_picker(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let kinds = [(SendKind::Text, Ico::FileText, "Text"), (SendKind::File, Ico::File, "File")];
        h_flex().gap_1().children(kinds.into_iter().map(|(kind, ico, label)| {
            let active = self.base.kind == kind;
            btn(SharedString::from(format!("send-kind-{label}")))
                .small()
                .icon(icon(ico))
                .label(label)
                .when(active, |b| b.primary())
                .when(!active, |b| b.ghost())
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.set_kind(kind, cx)))
        }))
    }

    fn render_file(&self, cx: &mut Context<Self>) -> AnyElement {
        let muted = cx.theme().muted_foreground;
        if !self.is_new {
            let name = self.file_name.clone().unwrap_or_else(|| "File".into());
            return h_flex()
                .gap_3()
                .px_1()
                .child(field_icon(Ico::File, cx))
                .child(div().flex_1().min_w_0().text_sm().truncate().child(name))
                .child(div().text_xs().text_color(muted).child("The file of a Send can't change."))
                .into_any_element();
        }
        let label = self.picked.as_ref().map_or("Choose a file".into(), |f| f.name.clone());
        h_flex()
            .gap_3()
            .px_1()
            .child(field_icon(Ico::File, cx))
            .child(
                btn("choose-file")
                    .small()
                    .ghost()
                    .label(label)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.pick_file(window, cx))),
            )
            .when_some(self.picked.as_ref(), |el, f| {
                el.child(div().text_xs().text_color(muted).child(format_size(f.size)))
            })
            .into_any_element()
    }

    fn checkbox(
        id: &'static str,
        label: &'static str,
        checked: bool,
        set: fn(&mut Self, bool),
        cx: &mut Context<Self>,
    ) -> Checkbox {
        Checkbox::new(id).cursor_pointer().label(label).checked(checked).on_click(cx.listener(
            move |this, checked: &bool, _, cx| {
                set(this, *checked);
                cx.notify();
            },
        ))
    }
}

fn labeled(label: &'static str, control: impl IntoElement, cx: &App) -> impl IntoElement {
    v_flex().gap_1().child(div().px_1().text_xs().text_color(cx.theme().muted_foreground).child(label)).child(control)
}

impl Render for SendForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let kind = self.base.kind;
        let hide_email_blocked = crate::state::policies(cx).disable_hide_email;
        let usage: SharedString = match self.access_count {
            _ if self.is_new => "".into(),
            0 => "Not opened yet.".into(),
            1 => "Opened once so far.".into(),
            n => format!("Opened {n} times so far.").into(),
        };

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .px_6()
                    .h(px(72.))
                    .gap_2()
                    .flex_none()
                    .child(div().flex_1().min_w_0().child(
                        field(&self.name, cx).appearance(false).large().text_xl().font_semibold().aria_label("Name"),
                    ))
                    .child(
                        btn("cancel")
                            .ghost()
                            .label("Cancel")
                            .disabled(self.saving)
                            .on_click(cx.listener(|_, _: &ClickEvent, _, cx| cx.emit(SendFormEvent::Cancel))),
                    )
                    .child(
                        btn("save")
                            .primary()
                            .label(if self.is_new { "Create" } else { "Save" })
                            .loading(self.saving)
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.save(window, cx))),
                    ),
            )
            .child(
                div().id("send-form-scroll").flex_1().overflow_y_scroll().child(
                    v_flex()
                        .px_6()
                        .pt_2()
                        .pb_6()
                        .gap_5()
                        .max_w(px(720.))
                        .when(self.is_new, |el| el.child(self.render_kind_picker(cx)))
                        .children(self.error.clone().map(|e| error_text(e, cx).px_1()))
                        .when(kind == SendKind::Text, |el| {
                            el.child(v_flex().gap_2().child(Textarea::new(&self.text).bordered(false)).child(
                                Self::checkbox(
                                    "send-hidden",
                                    "Hide the text until the recipient chooses to show it",
                                    self.hidden,
                                    |this, v| this.hidden = v,
                                    cx,
                                ),
                            ))
                        })
                        .when(kind == SendKind::File, |el| el.child(self.render_file(cx)))
                        .child(
                            div()
                                .grid()
                                .grid_cols(2)
                                .gap_x_4()
                                .gap_y_3()
                                .child(labeled(
                                    "Delete after",
                                    Select::new(&self.deletion).appearance(false).cursor_pointer(),
                                    cx,
                                ))
                                .child(labeled(
                                    "Link stops working after",
                                    Select::new(&self.expiration).appearance(false).cursor_pointer(),
                                    cx,
                                ))
                                .child(labeled(
                                    "Maximum number of opens",
                                    field(&self.max_access, cx).aria_label("Maximum number of opens"),
                                    cx,
                                ))
                                .child(labeled(
                                    "Password",
                                    field(&self.password, cx).mask_toggle().aria_label("Password"),
                                    cx,
                                )),
                        )
                        .when(!usage.is_empty() || self.has_password, |el| {
                            let mut notes = Vec::new();
                            if !usage.is_empty() {
                                notes.push(usage.clone());
                            }
                            if self.has_password {
                                notes.push("This Send has a password. Leave Password empty to keep it.".into());
                            }
                            el.child(
                                div().px_1().text_xs().text_color(muted).child(SharedString::from(notes.join(" "))),
                            )
                        })
                        .child(labeled("Private notes", Textarea::new(&self.notes).bordered(false), cx))
                        .child(
                            v_flex()
                                .gap_2()
                                .child(
                                    Self::checkbox(
                                        "send-hide-email",
                                        "Hide my email address from recipients",
                                        self.hide_email && !hide_email_blocked,
                                        |this, v| this.hide_email = v,
                                        cx,
                                    )
                                    .disabled(hide_email_blocked),
                                )
                                .child(Self::checkbox(
                                    "send-disabled",
                                    "Turn off this Send so no one can open it",
                                    self.disabled,
                                    |this, v| this.disabled = v,
                                    cx,
                                )),
                        ),
                ),
            )
    }
}
