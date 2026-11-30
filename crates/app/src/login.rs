use std::sync::Arc;

use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::api::{Header, ServerInfo, TwoFactorAnswer, TwoFactorKind};
use vault_desk_core::session::{self, LoginStep, PendingLogin};
use vault_desk_core::{Error, Result};

use crate::app::AppView;
use crate::state;
use crate::ui::{Ico, brand_mark, btn, error_text, field, field_icon, icon, vaultwarden_mark, vaultwarden_wordmark};

const CF_ID: &str = "CF-Access-Client-Id";
const CF_SECRET: &str = "CF-Access-Client-Secret";

struct TwoFactorStep {
    pending: Arc<PendingLogin>,
    kind: TwoFactorKind,
    code: Entity<InputState>,
    remember: bool,
    email_status: Option<SharedString>,
}

pub struct LoginView {
    app: WeakEntity<AppView>,
    server: Entity<InputState>,
    email: Entity<InputState>,
    password: Entity<InputState>,
    cf_id: Entity<InputState>,
    cf_secret: Entity<InputState>,
    show_cloudflare: bool,
    cf_required: bool,
    cf_rejected: bool,
    busy: bool,
    checking: bool,
    server_ok: Option<bool>,
    server_message: Option<SharedString>,
    server_info: Option<ServerInfo>,
    checked_url: Option<String>,
    error: Option<SharedString>,
    two_factor: Option<TwoFactorStep>,
    _subscriptions: Vec<Subscription>,
}

fn friendly(e: &Error) -> SharedString {
    match e {
        Error::Server { status: 400, message } if message.to_lowercase().contains("username or password") => {
            "Wrong email or master password.".into()
        }
        other => other.to_string().into(),
    }
}

impl LoginView {
    pub fn new(
        app: WeakEntity<AppView>,
        message: Option<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let settings = state::settings(cx).clone();
        let headers = state::store(cx).load_headers();
        let header_value = |name: &str| {
            headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.clone()).unwrap_or_default()
        };
        let (cf_id_value, cf_secret_value) = (header_value(CF_ID), header_value(CF_SECRET));

        let server = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("https://vault.example.com")
                .default_value(settings.server_url.clone())
        });
        let email = cx.new(|cx| InputState::new(window, cx).placeholder("Email").default_value(settings.email.clone()));
        let password = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Master password"));
        let cf_id =
            cx.new(|cx| InputState::new(window, cx).placeholder("Client ID").default_value(cf_id_value.clone()));
        let cf_secret = cx.new(|cx| {
            InputState::new(window, cx).masked(true).placeholder("Client secret").default_value(cf_secret_value)
        });

        let mut subs = Vec::new();
        for input in [&server, &email, &password] {
            subs.push(cx.subscribe_in(input, window, |this: &mut Self, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::PressEnter { .. } => this.submit(window, cx),
                InputEvent::Change if this.error.take().is_some() => {
                    cx.notify();
                }
                _ => {}
            }));
        }
        subs.push(cx.subscribe_in(&server, window, |this: &mut Self, _, ev: &InputEvent, window, cx| match ev {
            InputEvent::Change => {
                this.server_ok = None;
                this.server_message = None;
                this.server_info = None;
                this.cf_required = false;
                this.cf_rejected = false;
                cx.notify();
            }
            InputEvent::Blur => this.run_check(false, window, cx),
            _ => {}
        }));

        let focus_target = if settings.server_url.is_empty() {
            &server
        } else if settings.email.is_empty() {
            &email
        } else {
            &password
        };
        focus_target.update(cx, |s, cx| s.focus(window, cx));
        cx.defer_in(window, |this, window, cx| this.check_on_open(window, cx));

        #[cfg(debug_assertions)]
        let demo_state = std::env::var("VAULTDESK_DEMO_LOGIN").unwrap_or_default();
        #[cfg(not(debug_assertions))]
        let demo_state = String::new();
        let demo_error = (demo_state == "error").then(|| {
            SharedString::from(
                "Could not reach the server: dns error: failed to lookup address information for this host name",
            )
        });

        Self {
            app,
            server,
            email,
            password,
            cf_id,
            cf_secret,
            show_cloudflare: !cf_id_value.is_empty() || demo_state == "required" || demo_state == "rejected",
            cf_required: demo_state == "required" || demo_state == "rejected",
            cf_rejected: demo_state == "rejected",
            busy: false,
            checking: false,
            server_ok: demo_error.as_ref().map(|_| false),
            server_message: demo_error,
            server_info: (demo_state == "vaultwarden")
                .then(|| ServerInfo { name: Some("Vaultwarden".into()), version: Some("1.37.5".into()) }),
            checked_url: None,
            error: message,
            two_factor: None,
            _subscriptions: subs,
        }
    }

    pub fn check_on_open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !Self::value(&self.server, cx).is_empty() {
            self.run_check(false, window, cx);
        }
    }

    fn value(input: &Entity<InputState>, cx: &App) -> String {
        input.read(cx).value().trim().to_string()
    }

    fn save_connection(&self, cx: &mut Context<Self>) -> Result<String> {
        let url = vault_desk_core::api::normalize_server_url(&Self::value(&self.server, cx))?;
        let mut headers = Vec::new();
        let (id, secret) = (Self::value(&self.cf_id, cx), Self::value(&self.cf_secret, cx));
        if !id.is_empty() || !secret.is_empty() {
            headers.push(Header { name: CF_ID.into(), value: id });
            headers.push(Header { name: CF_SECRET.into(), value: secret });
        }
        state::store(cx).save_headers(&headers)?;
        let email = Self::value(&self.email, cx);
        state::update_settings(cx, |s| {
            s.server_url = url.clone();
            if !email.is_empty() {
                s.email = email;
            }
        });
        Ok(url)
    }

    fn cloudflare_detected(&mut self, focus: bool, window: &mut Window, cx: &mut Context<Self>) {
        let had_token = !Self::value(&self.cf_id, cx).is_empty();
        self.show_cloudflare = true;
        self.cf_required = true;
        self.cf_rejected = had_token;
        self.server_ok = None;
        self.server_message = None;
        if focus {
            let target = if had_token { &self.cf_secret } else { &self.cf_id };
            target.update(cx, |s, cx| s.focus(window, cx));
        }
    }

    fn check_server(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.run_check(true, window, cx);
    }

    // Explicit checks report every result; automatic ones (open, leaving the field) stay quiet unless they find Cloudflare Access.
    fn run_check(&mut self, explicit: bool, window: &mut Window, cx: &mut Context<Self>) {
        let raw = Self::value(&self.server, cx);
        if !explicit && (raw.is_empty() || self.checked_url.as_deref() == Some(raw.as_str()) || self.checking) {
            return;
        }
        let url = match self.save_connection(cx) {
            Ok(url) => url,
            Err(e) => {
                if explicit {
                    self.server_ok = Some(false);
                    self.server_message = Some(e.to_string().into());
                    cx.notify();
                }
                return;
            }
        };
        self.checked_url = Some(raw);
        self.checking = true;
        if explicit {
            self.server_message = None;
        }
        cx.notify();
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move { session::check_server(&store, &url, &device_id) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.checking = false;
                match result {
                    Ok(info) => {
                        this.cf_rejected = false;
                        if explicit {
                            this.server_ok = Some(true);
                            this.server_message = Some(match info.label() {
                                Some(label) => format!("Connected to {label}.").into(),
                                None => "Server reached.".into(),
                            });
                        }
                        this.server_info = Some(info);
                    }
                    Err(Error::CloudflareAccess) => this.cloudflare_detected(explicit, window, cx),
                    Err(e) if explicit => {
                        this.server_ok = Some(false);
                        this.server_message = Some(e.to_string().into());
                    }
                    Err(_) => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.two_factor.is_some() {
            self.submit_two_factor(window, cx);
            return;
        }
        let email = Self::value(&self.email, cx);
        let password = self.password.read(cx).value().to_string();
        let url = match self.save_connection(cx) {
            Ok(url) => url,
            Err(e) => {
                self.error = Some(e.to_string().into());
                cx.notify();
                return;
            }
        };
        if email.is_empty() || !email.contains('@') {
            self.error = Some("Enter the email address of your account.".into());
            self.email.update(cx, |s, cx| s.focus(window, cx));
            cx.notify();
            return;
        }
        if password.is_empty() {
            self.error = Some("Enter your master password.".into());
            self.password.update(cx, |s, cx| s.focus(window, cx));
            cx.notify();
            return;
        }

        self.busy = true;
        self.error = None;
        cx.notify();
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move { session::login(&store, &url, &device_id, &email, &password) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(LoginStep::Done(session)) => this.finish(*session, window, cx),
                    Ok(LoginStep::TwoFactor(pending)) => this.start_two_factor(Arc::from(pending), window, cx),
                    Err(Error::CloudflareAccess) => this.cloudflare_detected(true, window, cx),
                    Err(e) => this.error = Some(friendly(&e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn finish(&mut self, session: vault_desk_core::session::Session, window: &mut Window, cx: &mut Context<Self>) {
        self.password.update(cx, |s, cx| s.set_value("", window, cx));
        let app = self.app.clone();
        window.defer(cx, move |window, cx| {
            let _ = app.update(cx, |app, cx| app.show_vault(session, window, cx));
        });
    }

    fn start_two_factor(&mut self, pending: Arc<PendingLogin>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(kind) = pending.providers.iter().map(|p| p.kind).find(|k| k.is_supported()) else {
            let names: Vec<&str> = pending.providers.iter().map(|p| p.kind.label()).collect();
            self.error = Some(
                format!(
                    "This account uses {} for two-step login, which VaultDesk does not support yet. Add an authenticator app or email in your web vault.",
                    names.join(" or ")
                )
                .into(),
            );
            return;
        };
        let code = cx.new(|cx| InputState::new(window, cx).placeholder("123456"));
        self._subscriptions.push(cx.subscribe_in(&code, window, |this: &mut Self, _, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                this.submit(window, cx);
            }
        }));
        code.update(cx, |s, cx| s.focus(window, cx));
        self.two_factor = Some(TwoFactorStep { pending, kind, code, remember: false, email_status: None });
        if kind == TwoFactorKind::Email {
            self.send_email_code(cx);
        }
    }

    fn select_method(&mut self, kind: TwoFactorKind, window: &mut Window, cx: &mut Context<Self>) {
        let Some(step) = self.two_factor.as_mut() else { return };
        step.kind = kind;
        step.email_status = None;
        step.code.update(cx, |s, cx| {
            s.set_value("", window, cx);
            s.focus(window, cx);
        });
        self.error = None;
        if kind == TwoFactorKind::Email {
            self.send_email_code(cx);
        }
        cx.notify();
    }

    fn send_email_code(&mut self, cx: &mut Context<Self>) {
        let Some(step) = self.two_factor.as_mut() else { return };
        step.email_status = Some("Sending code…".into());
        let pending = step.pending.clone();
        let task = cx.background_spawn(async move { pending.send_email_code() });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                if let Some(step) = this.two_factor.as_mut() {
                    let hint = step
                        .pending
                        .providers
                        .iter()
                        .find_map(|p| p.email_hint.clone())
                        .unwrap_or_else(|| step.pending.email().to_string());
                    step.email_status = Some(match result {
                        Ok(()) => format!("Code sent to {hint}.").into(),
                        Err(e) => format!("Could not send the code: {e}").into(),
                    });
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn submit_two_factor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(step) = self.two_factor.as_ref() else { return };
        let token = step.code.read(cx).value().trim().to_string();
        if token.is_empty() {
            self.error = Some("Enter the code.".into());
            cx.notify();
            return;
        }
        let answer = TwoFactorAnswer { kind: step.kind, token, remember: step.remember };
        let pending = step.pending.clone();
        let store = state::store(cx);
        self.busy = true;
        self.error = None;
        cx.notify();
        let task = cx.background_spawn(async move { pending.submit(&store, &answer) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(session) => this.finish(session, window, cx),
                    Err(Error::TwoFactorRequired(_)) => this.error = Some("That code did not work. Try again.".into()),
                    Err(e) => this.error = Some(friendly(&e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn back(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.two_factor = None;
        self.error = None;
        self.password.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn render_cloudflare(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let (status, status_color) = if self.cf_rejected {
            ("Token rejected", theme.danger)
        } else if self.cf_required {
            ("Required by this server", theme.warning)
        } else {
            ("Optional", theme.muted_foreground)
        };
        v_flex()
            .gap_2()
            .p_2()
            .rounded(theme.radius_lg)
            .bg(theme.popover)
            .child(
                h_flex()
                    .h(px(24.))
                    .px_1()
                    .gap_2()
                    .child(icon(Ico::ShieldCheck).size(px(14.)).text_color(theme.primary))
                    .child(div().flex_1().text_sm().child("Cloudflare Access"))
                    .child(div().text_xs().text_color(status_color).child(status)),
            )
            .child(field(&self.cf_id).aria_label("Cloudflare Access client ID"))
            .child(field(&self.cf_secret).aria_label("Cloudflare Access client secret").mask_toggle())
    }

    fn render_credentials(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let server_status = self.server_message.clone().map(|msg| {
            let ok = self.server_ok == Some(true);
            h_flex()
                .gap_1p5()
                .px_1()
                .items_start()
                .text_xs()
                .text_color(if ok { theme.success } else { theme.danger })
                .child(div().pt(px(2.)).child(icon(if ok { Ico::Check } else { Ico::TriangleAlert }).size(px(12.))))
                .child(div().flex_1().min_w_0().child(msg))
        });

        let has_token =
            !self.cf_id.read(cx).value().trim().is_empty() || !self.cf_secret.read(cx).value().trim().is_empty();
        let open = self.show_cloudflare;
        let server_icon: AnyElement = match &self.server_info {
            Some(info) if info.is_vaultwarden() => vaultwarden_mark(16., theme.primary).into_any_element(),
            _ => field_icon(Ico::Server, cx).into_any_element(),
        };
        let shield_color = if open || has_token { theme.primary } else { theme.muted_foreground };

        v_flex()
            .gap_5()
            .child(
                v_flex()
                    .gap_2()
                    .child(
                        field(&self.server).aria_label("Server URL").prefix(server_icon).suffix(
                            h_flex()
                                .gap_0p5()
                                .child(
                                    btn("toggle-cf")
                                        .ghost()
                                        .xsmall()
                                        .icon(icon(Ico::ShieldCheck).text_color(shield_color))
                                        .tooltip(if open {
                                            "Hide Cloudflare Access"
                                        } else {
                                            "Cloudflare Access (optional)"
                                        })
                                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                            this.show_cloudflare = !this.show_cloudflare;
                                            if this.show_cloudflare {
                                                this.cf_id.update(cx, |s, cx| s.focus(window, cx));
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    btn("check-server")
                                        .ghost()
                                        .xsmall()
                                        .label("Test")
                                        .loading(self.checking)
                                        .on_click(cx.listener(Self::check_server)),
                                ),
                        ),
                    )
                    .children(server_status)
                    .when(open, |el| el.child(self.render_cloudflare(cx))),
            )
            .child(
                v_flex().gap_2().child(field(&self.email).aria_label("Email").prefix(field_icon(Ico::Mail, cx))).child(
                    field(&self.password).aria_label("Master password").prefix(field_icon(Ico::Lock, cx)).mask_toggle(),
                ),
            )
            .child(
                btn("login")
                    .primary()
                    .label("Log in")
                    .w_full()
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.submit(window, cx))),
            )
    }
    fn render_two_factor(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let step = self.two_factor.as_ref().expect("two-factor step");
        let theme = cx.theme();
        let supported: Vec<TwoFactorKind> =
            step.pending.providers.iter().map(|p| p.kind).filter(|k| k.is_supported()).collect();
        let prompt: SharedString = match (&step.email_status, step.kind) {
            (Some(status), TwoFactorKind::Email) => status.clone(),
            (_, TwoFactorKind::Authenticator) => "Code from your authenticator app".into(),
            (_, TwoFactorKind::Email) => "Code from your email".into(),
            (_, TwoFactorKind::YubiKey) => "Touch your YubiKey".into(),
            _ => "Enter your code".into(),
        };
        let methods = (supported.len() > 1).then(|| {
            h_flex().gap_1().children(supported.iter().map(|&kind| {
                let active = kind == step.kind;
                btn(SharedString::from(format!("method-{}", kind.code())))
                    .small()
                    .label(kind.label())
                    .when(active, |b| b.primary())
                    .when(!active, |b| b.ghost())
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.select_method(kind, window, cx)))
            }))
        });
        let is_email = step.kind == TwoFactorKind::Email;

        v_flex()
            .gap_3()
            .children(methods)
            .child(div().px_1().text_sm().text_color(theme.muted_foreground).child(prompt))
            .child(field(&step.code).large().aria_label("Verification code"))
            .child(
                Checkbox::new("remember")
                    .cursor_pointer()
                    .label("Remember this device for 30 days")
                    .checked(step.remember)
                    .on_click(cx.listener(|this, checked: &bool, _, cx| {
                        if let Some(step) = this.two_factor.as_mut() {
                            step.remember = *checked;
                        }
                        cx.notify();
                    })),
            )
            .child(
                btn("verify")
                    .primary()
                    .label("Continue")
                    .w_full()
                    .mt_2()
                    .loading(self.busy)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.submit(window, cx))),
            )
            .child(
                h_flex()
                    .justify_between()
                    .child(btn("back").ghost().small().label("Back").on_click(cx.listener(Self::back)))
                    .when(is_email, |row| {
                        row.child(
                            btn("resend")
                                .ghost()
                                .small()
                                .label("Send code again")
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.send_email_code(cx))),
                        )
                    }),
            )
    }
}

impl Render for LoginView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let body: AnyElement = if self.two_factor.is_some() {
            self.render_two_factor(cx).into_any_element()
        } else {
            self.render_credentials(cx).into_any_element()
        };
        let error = self.error.clone().map(|e| error_text(e, cx).px_1());
        div().id("login-scroll").size_full().overflow_y_scroll().child(
            v_flex().min_h_full().items_center().justify_center().py_10().child(
                v_flex()
                    .w(px(360.))
                    .gap_8()
                    .child(
                        v_flex().gap_3().items_center().child(brand_mark(56., cx)).child(
                            v_flex()
                                .items_center()
                                .gap_1()
                                .child(div().text_2xl().font_semibold().child("VaultDesk"))
                                .child(
                                    h_flex()
                                        .gap_1p5()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("for")
                                        .child(vaultwarden_wordmark(13., cx.theme().muted_foreground)),
                                ),
                        ),
                    )
                    .child(v_flex().gap_3().child(body).children(error)),
            ),
        )
    }
}
