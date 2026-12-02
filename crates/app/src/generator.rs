use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::generator::{MAX_LENGTH, MIN_LENGTH, PasswordOptions, generate_password};
use vault_desk_core::health::{self, Strength};

use crate::state;
use crate::ui::{Ico, btn, copy_value, icon, mono_font, strength_meter};

pub struct GeneratorPanel {
    options: PasswordOptions,
    value: String,
    strength: Option<Strength>,
}

impl GeneratorPanel {
    pub fn new(cx: &mut Context<Self>) -> Self {
        let options = state::settings(cx).generator;
        let value = generate_password(&options);
        Self { strength: health::strength(&value, &[]), value, options }
    }

    fn update_options(&mut self, f: impl FnOnce(&mut PasswordOptions), cx: &mut Context<Self>) {
        f(&mut self.options);
        let enabled = [self.options.uppercase, self.options.lowercase, self.options.digits, self.options.symbols];
        if !enabled.iter().any(|on| *on) {
            self.options.lowercase = true;
        }
        self.options.length = self.options.length.clamp(MIN_LENGTH, MAX_LENGTH);
        let options = self.options;
        state::update_settings(cx, |s| s.generator = options);
        self.regenerate(cx);
    }

    fn regenerate(&mut self, cx: &mut Context<Self>) {
        self.value = generate_password(&self.options);
        self.strength = health::strength(&self.value, &[]);
        cx.notify();
    }
}

impl Render for GeneratorPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let length = self.options.length;
        let toggle = |id: &'static str, label: &'static str, checked: bool, set: fn(&mut PasswordOptions, bool)| {
            Checkbox::new(id).cursor_pointer().label(label).checked(checked).on_click(cx.listener(
                move |this, value: &bool, _, cx| {
                    let value = *value;
                    this.update_options(|o| set(o, value), cx);
                },
            ))
        };

        v_flex()
            .gap_4()
            .child(
                h_flex()
                    .gap_2()
                    .pl_4()
                    .pr_2()
                    .py_3()
                    .rounded(theme.radius_lg)
                    .bg(theme.secondary)
                    .child(div().flex_1().min_w_0().font_family(mono_font(cx)).text_lg().child(self.value.clone()))
                    .child(
                        btn("regen")
                            .ghost()
                            .icon(icon(Ico::RefreshCw))
                            .tooltip("New password")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.regenerate(cx))),
                    )
                    .child(btn("copy-generated").primary().icon(icon(Ico::Copy)).tooltip("Copy").on_click(
                        cx.listener(|this, _: &ClickEvent, window, cx| {
                            copy_value("Password", &this.value, true, window, cx)
                        }),
                    )),
            )
            .child(strength_meter(self.strength, cx).px_1())
            .child(
                h_flex()
                    .gap_1()
                    .child(
                        btn("shorter")
                            .ghost()
                            .small()
                            .icon(icon(Ico::Minus))
                            .tooltip("Shorter")
                            .disabled(length <= MIN_LENGTH)
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, _, cx| this.update_options(|o| o.length -= 1, cx)),
                            ),
                    )
                    .child(div().px_2().text_sm().child(format!("{length} characters")))
                    .child(
                        btn("longer")
                            .ghost()
                            .small()
                            .icon(icon(Ico::Plus))
                            .tooltip("Longer")
                            .disabled(length >= MAX_LENGTH)
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, _, cx| this.update_options(|o| o.length += 1, cx)),
                            ),
                    )
                    .child(div().flex_1())
                    .children([16usize, 24, 32].map(|n| {
                        btn(SharedString::from(format!("len-{n}")))
                            .small()
                            .label(n.to_string())
                            .when(n == length, |b| b.primary())
                            .when(n != length, |b| b.ghost())
                            .on_click(
                                cx.listener(move |this, _: &ClickEvent, _, cx| {
                                    this.update_options(|o| o.length = n, cx)
                                }),
                            )
                    })),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(2)
                    .gap_3()
                    .child(toggle("upper", "A–Z", self.options.uppercase, |o, v| o.uppercase = v))
                    .child(toggle("lower", "a–z", self.options.lowercase, |o, v| o.lowercase = v))
                    .child(toggle("digits", "0–9", self.options.digits, |o, v| o.digits = v))
                    .child(toggle("symbols", "!@#$%^&*", self.options.symbols, |o, v| o.symbols = v))
                    .child(toggle(
                        "ambiguous",
                        "Avoid look-alikes (l, 1, O, 0)",
                        self.options.avoid_ambiguous,
                        |o, v| o.avoid_ambiguous = v,
                    )),
            )
    }
}
