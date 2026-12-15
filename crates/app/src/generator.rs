use std::time::Duration;

use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::generator::{
    MAX_LENGTH, MAX_WORDS, MIN_LENGTH, MIN_WORDS, PassphraseOptions, PasswordKind, PasswordOptions, UsernameKind,
    UsernameOptions, generate_passphrase, generate_password, generate_username,
};
use vault_desk_core::health::{self, Strength};
use vault_desk_core::policy::{GeneratorPolicy, Policies};
use vault_desk_core::store::Settings;

use crate::state;
use crate::ui::{Ico, btn, copy_value, icon, mono_font, strength_meter};

pub fn generate_secret(settings: &Settings, policies: &Policies) -> String {
    match policies.generator.as_ref() {
        None => match settings.password_kind {
            PasswordKind::Password => generate_password(&settings.generator),
            PasswordKind::Passphrase => generate_passphrase(&settings.passphrase),
        },
        Some(policy) => match policy.kind(settings.password_kind) {
            PasswordKind::Password => generate_password(&policy.password(&settings.generator)),
            PasswordKind::Passphrase => generate_passphrase(&policy.passphrase(&settings.passphrase)),
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Password,
    Passphrase,
    Username,
}

impl Mode {
    const ALL: [(Mode, &'static str); 3] =
        [(Mode::Password, "Password"), (Mode::Passphrase, "Passphrase"), (Mode::Username, "Username")];

    fn label(self) -> &'static str {
        Self::ALL.iter().find(|(m, _)| *m == self).map_or("", |(_, label)| label)
    }
}

pub struct GeneratorPanel {
    mode: Mode,
    password: PasswordOptions,
    passphrase: PassphraseOptions,
    username: UsernameOptions,
    policy: GeneratorPolicy,
    account_email: String,
    separator: Entity<InputState>,
    email: Entity<InputState>,
    domain: Entity<InputState>,
    value: Option<String>,
    strength: Option<Strength>,
    strength_task: Option<Task<()>>,
    save_task: Option<Task<()>>,
    _subscriptions: Vec<Subscription>,
}

impl GeneratorPanel {
    pub fn new(account_email: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let settings = state::settings(cx).clone();
        let separator = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("None")
                .validate(|s, _| s.chars().count() <= 1)
                .default_value(settings.passphrase.separator.clone())
        });
        let email = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(account_email.clone())
                .default_value(settings.username_generator.email.clone())
        });
        let domain = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("example.com")
                .default_value(settings.username_generator.domain.clone())
        });
        let on_change = |set: fn(&mut Self, String, &mut Context<Self>)| {
            move |this: &mut Self,
                  input: &Entity<InputState>,
                  ev: &InputEvent,
                  _: &mut Window,
                  cx: &mut Context<Self>| {
                if let InputEvent::Change = ev {
                    let value = input.read(cx).value().to_string();
                    set(this, value, cx);
                }
            }
        };
        let subscriptions = vec![
            cx.subscribe_in(
                &separator,
                window,
                on_change(|this, v, cx| this.update_passphrase_text(|o| o.separator = v, cx)),
            ),
            cx.subscribe_in(&email, window, on_change(|this, v, cx| this.update_username_text(|o| o.email = v, cx))),
            cx.subscribe_in(&domain, window, on_change(|this, v, cx| this.update_username_text(|o| o.domain = v, cx))),
        ];
        let policy = state::policies(cx).generator.clone().unwrap_or_default();
        let mode = match policy.kind(settings.password_kind) {
            PasswordKind::Password => Mode::Password,
            PasswordKind::Passphrase => Mode::Passphrase,
        };
        let mut panel = Self {
            mode,
            password: settings.generator,
            passphrase: settings.passphrase,
            username: settings.username_generator,
            policy,
            account_email,
            separator,
            email,
            domain,
            value: None,
            strength: None,
            strength_task: None,
            save_task: None,
            _subscriptions: subscriptions,
        };
        panel.regenerate(cx);
        panel
    }

    fn set_mode(&mut self, mode: Mode, cx: &mut Context<Self>) {
        self.mode = mode;
        let kind = match mode {
            Mode::Password => Some(PasswordKind::Password),
            Mode::Passphrase => Some(PasswordKind::Passphrase),
            Mode::Username => None,
        };
        if let Some(kind) = kind {
            state::update_settings(cx, |s| s.password_kind = kind);
        }
        self.regenerate(cx);
    }

    fn update_password(&mut self, f: impl FnOnce(&mut PasswordOptions), cx: &mut Context<Self>) {
        f(&mut self.password);
        let effective = self.policy.password(&self.password);
        let enabled = [effective.uppercase, effective.lowercase, effective.digits, effective.symbols];
        if !enabled.iter().any(|on| *on) {
            self.password.lowercase = true;
        }
        self.password.length = self.password.length.clamp(MIN_LENGTH, MAX_LENGTH);
        let options = self.password;
        state::update_settings(cx, |s| s.generator = options);
        self.regenerate(cx);
    }

    fn queue_save_settings(&mut self, cx: &mut Context<Self>) {
        self.save_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(300)).await;
            let _ = this.update(cx, |this, cx| {
                let passphrase = this.passphrase.clone();
                let username = this.username.clone();
                state::update_settings(cx, |s| {
                    s.passphrase = passphrase;
                    s.username_generator = username;
                });
            });
        }));
    }

    fn update_passphrase_text(&mut self, f: impl FnOnce(&mut PassphraseOptions), cx: &mut Context<Self>) {
        f(&mut self.passphrase);
        self.passphrase.words = self.passphrase.words.clamp(MIN_WORDS, MAX_WORDS);
        self.queue_save_settings(cx);
        self.regenerate(cx);
    }

    fn update_username_text(&mut self, f: impl FnOnce(&mut UsernameOptions), cx: &mut Context<Self>) {
        f(&mut self.username);
        self.queue_save_settings(cx);
        self.regenerate(cx);
    }

    fn update_passphrase(&mut self, f: impl FnOnce(&mut PassphraseOptions), cx: &mut Context<Self>) {
        f(&mut self.passphrase);
        self.passphrase.words = self.passphrase.words.clamp(MIN_WORDS, MAX_WORDS);
        let options = self.passphrase.clone();
        state::update_settings(cx, |s| s.passphrase = options);
        self.regenerate(cx);
    }

    fn update_username(&mut self, f: impl FnOnce(&mut UsernameOptions), cx: &mut Context<Self>) {
        f(&mut self.username);
        let options = self.username.clone();
        state::update_settings(cx, |s| s.username_generator = options);
        self.regenerate(cx);
    }

    fn mode_allowed(&self, mode: Mode) -> bool {
        !matches!(
            (self.policy.kind, mode),
            (Some(PasswordKind::Password), Mode::Passphrase) | (Some(PasswordKind::Passphrase), Mode::Password)
        )
    }

    fn regenerate(&mut self, cx: &mut Context<Self>) {
        self.value = match self.mode {
            Mode::Password => Some(generate_password(&self.policy.password(&self.password))),
            Mode::Passphrase => Some(generate_passphrase(&self.policy.passphrase(&self.passphrase))),
            Mode::Username => generate_username(&self.username, &self.account_email),
        };
        if self.mode == Mode::Username {
            self.strength_task = None;
            self.strength = None;
        } else if let Some(value) = self.value.clone() {
            let compute = cx.background_spawn(async move { health::strength(&value, &[]) });
            self.strength_task = Some(cx.spawn(async move |this, cx| {
                let strength = compute.await;
                let _ = this.update(cx, |this, cx| {
                    this.strength = strength;
                    cx.notify();
                });
            }));
        } else {
            self.strength_task = None;
            self.strength = None;
        }
        cx.notify();
    }

    fn checkbox(
        id: &'static str,
        label: &'static str,
        checked: bool,
        cx: &mut Context<Self>,
        set: impl Fn(&mut Self, bool, &mut Context<Self>) + 'static,
    ) -> Checkbox {
        Checkbox::new(id)
            .cursor_pointer()
            .label(label)
            .checked(checked)
            .on_click(cx.listener(move |this, value: &bool, _, cx| set(this, *value, cx)))
    }

    fn stepper(
        id: &'static str,
        text: String,
        can_lower: bool,
        can_raise: bool,
        cx: &mut Context<Self>,
        step: fn(&mut Self, isize, &mut Context<Self>),
    ) -> Div {
        h_flex()
            .gap_1()
            .child(
                btn(SharedString::from(format!("{id}-less")))
                    .ghost()
                    .small()
                    .icon(icon(Ico::Minus))
                    .tooltip("Less")
                    .disabled(!can_lower)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| step(this, -1, cx))),
            )
            .child(div().px_2().text_sm().child(text))
            .child(
                btn(SharedString::from(format!("{id}-more")))
                    .ghost()
                    .small()
                    .icon(icon(Ico::Plus))
                    .tooltip("More")
                    .disabled(!can_raise)
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| step(this, 1, cx))),
            )
    }

    fn render_password_options(&self, cx: &mut Context<Self>) -> Div {
        let o = self.policy.password(&self.password);
        let p = &self.policy;
        let length = o.length;
        let min = MIN_LENGTH.max(p.min_length);
        let (force_digits, force_symbols) = (p.digits || p.min_digits > 0, p.symbols || p.min_symbols > 0);
        v_flex()
            .gap_4()
            .child(
                Self::stepper(
                    "length",
                    format!("{length} characters"),
                    length > min,
                    length < MAX_LENGTH,
                    cx,
                    |this, d, cx| {
                        let current = this.policy.password(&this.password).length;
                        this.update_password(|o| o.length = current.saturating_add_signed(d), cx)
                    },
                )
                .child(div().flex_1())
                .children([16usize, 24, 32].map(|n| {
                    btn(SharedString::from(format!("len-{n}")))
                        .small()
                        .label(n.to_string())
                        .disabled(n < min)
                        .when(n == length, |b| b.primary())
                        .when(n != length, |b| b.ghost())
                        .on_click(
                            cx.listener(move |this, _: &ClickEvent, _, cx| this.update_password(|o| o.length = n, cx)),
                        )
                })),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_3()
                    .child(
                        Self::checkbox("upper", "A–Z", o.uppercase, cx, |t, v, cx| {
                            t.update_password(|o| o.uppercase = v, cx)
                        })
                        .disabled(p.uppercase),
                    )
                    .child(
                        Self::checkbox("lower", "a–z", o.lowercase, cx, |t, v, cx| {
                            t.update_password(|o| o.lowercase = v, cx)
                        })
                        .disabled(p.lowercase),
                    )
                    .child(
                        Self::checkbox("digits", "0–9", o.digits, cx, |t, v, cx| {
                            t.update_password(|o| o.digits = v, cx)
                        })
                        .disabled(force_digits),
                    )
                    .child(
                        Self::checkbox("symbols", "!@#$%^&*", o.symbols, cx, |t, v, cx| {
                            t.update_password(|o| o.symbols = v, cx)
                        })
                        .disabled(force_symbols),
                    )
                    .child(Self::checkbox(
                        "ambiguous",
                        "Avoid look-alikes (l, 1, O, 0)",
                        o.avoid_ambiguous,
                        cx,
                        |t, v, cx| t.update_password(|o| o.avoid_ambiguous = v, cx),
                    )),
            )
    }

    fn render_passphrase_options(&self, cx: &mut Context<Self>) -> Div {
        let o = self.policy.passphrase(&self.passphrase);
        let words = o.words;
        let muted = cx.theme().muted_foreground;
        v_flex()
            .gap_4()
            .child(
                Self::stepper(
                    "words",
                    format!("{words} words"),
                    words > MIN_WORDS.max(self.policy.min_words),
                    words < MAX_WORDS,
                    cx,
                    |this, d, cx| {
                        let current = this.policy.passphrase(&this.passphrase).words;
                        this.update_passphrase(|o| o.words = current.saturating_add_signed(d), cx)
                    },
                )
                .child(div().flex_1())
                .child(
                    h_flex()
                        .gap_2()
                        .items_center()
                        .child(div().text_sm().text_color(muted).child("Separator"))
                        .child(div().w(px(64.)).child(Input::new(&self.separator).small())),
                ),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_3()
                    .child(
                        Self::checkbox("capitalize", "Capitalize", o.capitalize, cx, |t, v, cx| {
                            t.update_passphrase(|o| o.capitalize = v, cx)
                        })
                        .disabled(self.policy.capitalize),
                    )
                    .child(
                        Self::checkbox("number", "Include a number", o.include_number, cx, |t, v, cx| {
                            t.update_passphrase(|o| o.include_number = v, cx)
                        })
                        .disabled(self.policy.include_number),
                    ),
            )
    }

    fn render_username_options(&self, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let kinds = [
            (UsernameKind::Word, "Random word"),
            (UsernameKind::PlusAddress, "Plus-addressed email"),
            (UsernameKind::CatchAll, "Catch-all email"),
        ];
        let hint = |text: &'static str| div().text_xs().text_color(muted).child(text);
        let detail = match self.username.kind {
            UsernameKind::Word => div()
                .grid()
                .grid_cols(2)
                .gap_3()
                .child(Self::checkbox("user-capitalize", "Capitalize", self.username.capitalize, cx, |t, v, cx| {
                    t.update_username(|o| o.capitalize = v, cx)
                }))
                .child(Self::checkbox("user-number", "Include a number", self.username.include_number, cx, |t, v, cx| {
                    t.update_username(|o| o.include_number = v, cx)
                })),
            UsernameKind::PlusAddress => v_flex()
                .gap_2()
                .child(Input::new(&self.email).aria_label("Email address"))
                .child(hint("Adds a random tag to your address, like name+tag@example.com. Your email provider must support this.")),
            UsernameKind::CatchAll => v_flex()
                .gap_2()
                .child(Input::new(&self.domain).aria_label("Catch-all domain"))
                .child(hint("Makes a random address at a domain that sends all of its mail to you.")),
        };
        v_flex()
            .gap_4()
            .child(h_flex().gap_1().flex_wrap().children(kinds.map(|(kind, label)| {
                let active = self.username.kind == kind;
                btn(SharedString::from(format!("user-kind-{label}")))
                    .small()
                    .label(label)
                    .when(active, |b| b.primary())
                    .when(!active, |b| b.ghost())
                    .on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| this.update_username(|o| o.kind = kind, cx)),
                    )
            })))
            .child(detail)
    }
}

impl Render for GeneratorPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (radius, secondary, muted) = (theme.radius_lg, theme.secondary, theme.muted_foreground);
        let mode = self.mode;
        let shown: AnyElement = match &self.value {
            Some(value) => div().font_family(mono_font(cx)).text_lg().child(value.clone()).into_any_element(),
            None => {
                let missing = match self.username.kind {
                    UsernameKind::CatchAll => "Enter your catch-all domain below.",
                    _ => "Enter an email address below.",
                };
                div().text_sm().text_color(muted).child(missing).into_any_element()
            }
        };
        let options = match mode {
            Mode::Password => self.render_password_options(cx),
            Mode::Passphrase => self.render_passphrase_options(cx),
            Mode::Username => self.render_username_options(cx),
        };

        v_flex()
            .gap_4()
            .child(h_flex().gap_1().children(Mode::ALL.map(|(m, label)| {
                btn(SharedString::from(format!("mode-{label}")))
                    .small()
                    .label(label)
                    .disabled(!self.mode_allowed(m))
                    .when(m == mode, |b| b.primary())
                    .when(m != mode, |b| b.ghost())
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.set_mode(m, cx)))
            })))
            .when(self.policy != GeneratorPolicy::default() && mode != Mode::Username, |el| {
                el.child(
                    div()
                        .px_1()
                        .text_xs()
                        .text_color(muted)
                        .child("Your organization's policy sets some of these options."),
                )
            })
            .child(
                h_flex()
                    .gap_2()
                    .pl_4()
                    .pr_2()
                    .py_3()
                    .rounded(radius)
                    .bg(secondary)
                    .child(div().flex_1().min_w_0().child(shown))
                    .child(
                        btn("regen")
                            .ghost()
                            .icon(icon(Ico::RefreshCw))
                            .tooltip("Generate again")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.regenerate(cx))),
                    )
                    .child(
                        btn("copy-generated")
                            .primary()
                            .icon(icon(Ico::Copy))
                            .tooltip("Copy")
                            .disabled(self.value.is_none())
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                if let Some(value) = &this.value {
                                    copy_value(mode.label(), value, mode != Mode::Username, window, cx)
                                }
                            })),
                    ),
            )
            .when(mode != Mode::Username, |el| el.child(strength_meter(self.strength, cx).px_1()))
            .child(options)
    }
}
