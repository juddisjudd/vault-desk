use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::devices::{Device, DeviceKind};
use vault_desk_core::health;

use super::{SettingsEvent, SettingsPage, row};
use crate::state;
use crate::ui::{Ico, btn, error_text, field, field_icon, format_date, icon, strength_meter, time_ago};
use zeroize::Zeroizing;

const MIN_LENGTH: usize = 12;

#[derive(Clone, PartialEq)]
pub enum PasswordUi {
    Closed,
    Open,
    Working,
    Error(SharedString),
}

#[derive(Clone)]
pub enum DevicesUi {
    Idle,
    Loading,
    Loaded(Vec<Device>),
    Error(SharedString),
}

pub(super) struct PasswordInputs {
    current: Entity<InputState>,
    new: Entity<InputState>,
    confirm: Entity<InputState>,
    hint: Entity<InputState>,
    strength: Option<health::Strength>,
    strength_task: Option<Task<()>>,
}

impl PasswordInputs {
    pub(super) fn new(window: &mut Window, cx: &mut Context<SettingsPage>) -> (Self, Subscription) {
        let masked = |placeholder: &'static str, window: &mut Window, cx: &mut Context<SettingsPage>| {
            cx.new(|cx| InputState::new(window, cx).masked(true).placeholder(placeholder))
        };
        let new = masked("New master password", window, cx);
        let sub = cx.subscribe(&new, |this, input, ev: &InputEvent, cx| {
            if let InputEvent::Change = ev {
                let value = input.read(cx).value().to_string();
                if value.is_empty() {
                    this.password.strength_task = None;
                    this.password.strength = None;
                    cx.notify();
                    return;
                }
                let email = this.email.clone();
                let compute = cx.background_spawn(async move { health::strength(&value, &[&email]) });
                this.password.strength_task = Some(cx.spawn(async move |this, cx| {
                    let strength = compute.await;
                    let _ = this.update(cx, |this, cx| {
                        this.password.strength = strength;
                        cx.notify();
                    });
                }));
            }
        });
        let inputs = Self {
            current: masked("Current master password", window, cx),
            new,
            confirm: masked("Confirm new master password", window, cx),
            hint: cx.new(|cx| InputState::new(window, cx).placeholder("Hint (optional, replaces your current hint)")),
            strength: None,
            strength_task: None,
        };
        (inputs, sub)
    }
}

fn join_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn device_icon(kind: DeviceKind) -> Ico {
    match kind {
        DeviceKind::Desktop => Ico::Laptop,
        DeviceKind::Mobile => Ico::Smartphone,
        DeviceKind::Browser => Ico::Globe,
        DeviceKind::Extension => Ico::Puzzle,
        DeviceKind::Cli => Ico::SquareTerminal,
        DeviceKind::Other => Ico::Server,
    }
}

impl SettingsPage {
    pub fn set_password_ui(&mut self, ui: PasswordUi, window: &mut Window, cx: &mut Context<Self>) {
        if ui == PasswordUi::Closed {
            for input in [&self.password.current, &self.password.new, &self.password.confirm] {
                input.update(cx, |s, cx| s.set_value("", window, cx));
            }
            self.password.strength = None;
            self.password.strength_task = None;
        }
        self.password_ui = ui;
        cx.notify();
    }

    pub fn set_password_hint(&mut self, hint: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        self.password.hint.update(cx, |s, cx| s.set_value(hint.unwrap_or_default(), window, cx));
    }

    pub fn set_devices(&mut self, ui: DevicesUi, cx: &mut Context<Self>) {
        self.devices_ui = ui;
        cx.notify();
    }

    pub(super) fn load_devices(&mut self, cx: &mut Context<Self>) {
        if matches!(self.devices_ui, DevicesUi::Loading) {
            return;
        }
        self.devices_ui = DevicesUi::Loading;
        cx.emit(SettingsEvent::LoadDevices);
        cx.notify();
    }

    fn submit_password(&mut self, cx: &mut Context<Self>) {
        if self.password_ui == PasswordUi::Working {
            return;
        }
        let read = |input: &Entity<InputState>| Zeroizing::new(input.read(cx).value().to_string());
        let current = read(&self.password.current);
        let new = read(&self.password.new);
        let confirm = read(&self.password.confirm);
        let hint = read(&self.password.hint).trim().to_string();
        let strength = health::strength(&new, &[&self.email]).map_or(0, |s| s.level());
        let unmet = state::policies(cx).master_password.as_ref().map(|p| p.unmet(&new, strength)).unwrap_or_default();
        let error = if current.is_empty() {
            Some("Enter your current master password.".to_string())
        } else if new.chars().count() < MIN_LENGTH {
            Some(format!("Use at least {MIN_LENGTH} characters for the new master password."))
        } else if !unmet.is_empty() {
            Some(format!("Your organization requires {}.", join_and(&unmet)))
        } else if new != confirm {
            Some("The new passwords don't match.".to_string())
        } else if new == current {
            Some("The new password is the same as the current one.".to_string())
        } else if hint == *new {
            Some("Your hint can't be your password.".to_string())
        } else {
            None
        };
        if let Some(e) = error {
            self.password_ui = PasswordUi::Error(e.into());
            cx.notify();
            return;
        }
        self.password_ui = PasswordUi::Working;
        cx.emit(SettingsEvent::ChangePassword { current, new, hint });
        cx.notify();
    }

    pub(super) fn render_password(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let open = self.password_ui != PasswordUi::Closed;
        let working = self.password_ui == PasswordUi::Working;
        let header = h_flex()
            .gap_4()
            .child(
                v_flex().flex_1().min_w_0().gap_0p5().child(div().text_sm().child("Master password")).child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child("Changing it logs you out on your other devices."),
                ),
            )
            .child(
                btn("toggle-password")
                    .ghost()
                    .small()
                    .label(if open { "Cancel" } else { "Change…" })
                    .disabled(working)
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        let next = if open { PasswordUi::Closed } else { PasswordUi::Open };
                        this.set_password_ui(next, window, cx);
                    })),
            );
        if !open {
            return v_flex().px_4().py_3().child(header).into_any_element();
        }
        let strength = self.password.strength;
        let requirements = state::policies(cx).master_password.as_ref().map(|p| p.requirements()).unwrap_or_default();
        let error = match &self.password_ui {
            PasswordUi::Error(e) => Some(e.clone()),
            _ => None,
        };
        v_flex()
            .px_4()
            .py_3()
            .gap_3()
            .child(header)
            .child(
                field(&self.password.current, cx)
                    .aria_label("Current master password")
                    .prefix(field_icon(Ico::Lock, cx))
                    .mask_toggle(),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(field(&self.password.new, cx).aria_label("New master password").mask_toggle())
                    .child(strength_meter(strength, cx)),
            )
            .child(field(&self.password.confirm, cx).aria_label("Confirm new master password").mask_toggle())
            .child(field(&self.password.hint, cx).aria_label("Master password hint"))
            .when(!requirements.is_empty(), |el| {
                el.child(
                    div()
                        .text_xs()
                        .text_color(theme.muted_foreground)
                        .child(format!("Your organization requires {}.", join_and(&requirements))),
                )
            })
            .child(div().text_xs().text_color(theme.warning).child(
                "Your other devices are logged out and need the new password. VaultDesk logs in again by itself. Your items stay the same.",
            ))
            .when_some(error, |el, e| el.child(error_text(e, cx)))
            .child(
                h_flex().justify_end().child(
                    btn("do-change-password")
                        .primary()
                        .small()
                        .label("Change master password")
                        .loading(working)
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.submit_password(cx))),
                ),
            )
            .into_any_element()
    }

    pub(super) fn render_devices(&mut self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme().clone();
        let loading = matches!(self.devices_ui, DevicesUi::Loading);
        let refresh = btn("refresh-devices")
            .ghost()
            .small()
            .icon(icon(Ico::RefreshCw))
            .label("Refresh")
            .loading(loading)
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.load_devices(cx)));
        let mut rows = vec![row(
            "Devices logged in to your account",
            Some("To log out all of them, use Deauthorize sessions in your web vault.".into()),
            refresh,
            cx,
        )];
        let note = |text: SharedString, color: Hsla| {
            div().px_4().py_3().text_sm().text_color(color).child(text).into_any_element()
        };
        match &self.devices_ui {
            DevicesUi::Idle | DevicesUi::Loading => rows.push(note("Loading devices…".into(), theme.muted_foreground)),
            DevicesUi::Error(e) => rows.push(note(e.clone(), theme.danger)),
            DevicesUi::Loaded(devices) if devices.is_empty() => {
                rows.push(note("No devices found.".into(), theme.muted_foreground))
            }
            DevicesUi::Loaded(devices) => rows.extend(devices.iter().map(|d| {
                let seen = match (&d.last_active, &d.created) {
                    (Some(active), _) => format!("Last active {}", time_ago(active)),
                    (None, Some(created)) => format!("Added {}", format_date(created)),
                    (None, None) => String::new(),
                };
                let detail =
                    [d.type_name().to_string(), seen].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>();
                let name = if d.name.trim().is_empty() { d.type_name().to_string() } else { d.name.clone() };
                h_flex()
                    .px_4()
                    .py_3()
                    .gap_3()
                    .child(icon(device_icon(d.kind())).size(px(16.)).text_color(theme.muted_foreground))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(h_flex().gap_2().child(div().text_sm().truncate().child(name)).when(
                                d.current,
                                |el| {
                                    el.child(
                                        div()
                                            .px_1p5()
                                            .rounded(theme.radius)
                                            .bg(theme.accent)
                                            .text_xs()
                                            .text_color(theme.accent_foreground)
                                            .child("This device"),
                                    )
                                },
                            ))
                            .child(div().text_xs().text_color(theme.muted_foreground).child(detail.join(" · "))),
                    )
                    .into_any_element()
            })),
        }
        rows
    }
}
