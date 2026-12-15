use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::api::{Header, ServerInfo, TwoFactorAnswer, TwoFactorKind};
use vault_desk_core::session::{self, LoginStep, PendingLogin, SsoUnlock};
use vault_desk_core::two_factor::{SecurityKeyRequest, duo_auth_url, duo_token};
use vault_desk_core::{Error, Result};
use zeroize::Zeroizing;

use crate::accounts;
use crate::app::AppView;
use crate::ui::{
    Ico, brand_mark, btn, error_text, field, field_icon, icon, mono_font, vaultwarden_mark, vaultwarden_wordmark,
};
use crate::{platform, security_key, state, theme};

const CF_ID: &str = "CF-Access-Client-Id";
const CF_SECRET: &str = "CF-Access-Client-Secret";

struct TwoFactorStep {
    pending: Arc<PendingLogin>,
    kind: TwoFactorKind,
    code: Entity<InputState>,
    remember: bool,
    email_status: Option<SharedString>,
    duo_opened: Option<bool>,
}

enum SsoStage {
    Identifier(Entity<InputState>),
    Waiting { cancel: Arc<AtomicBool>, url: String },
    Unlock { pending: Arc<SsoUnlock>, password: Entity<InputState> },
}

struct DeviceWait {
    cancel: Arc<AtomicBool>,
    phrase: SharedString,
}

pub struct LoginView {
    app: WeakEntity<AppView>,
    has_others: bool,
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
    check_gen: u64,
    attempt: u64,
    server_ok: Option<bool>,
    server_message: Option<SharedString>,
    server_info: Option<ServerInfo>,
    checked_url: Option<String>,
    error: Option<SharedString>,
    two_factor: Option<TwoFactorStep>,
    sso: Option<SsoStage>,
    device: Option<DeviceWait>,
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
        let saved = state::store(cx).load_account().ok().flatten();
        let has_others = accounts::has_others(cx);
        let email_value = match &saved {
            Some(account) => account.email.clone(),
            None if has_others => String::new(),
            None => settings.email.clone(),
        };
        let header_value = |name: &str| {
            headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.clone()).unwrap_or_default()
        };
        let (cf_id_value, cf_secret_value) = (header_value(CF_ID), header_value(CF_SECRET));

        let server_value = saved.as_ref().map_or(settings.server_url.clone(), |a| a.server_url.clone());
        let server = cx.new(|cx| {
            InputState::new(window, cx).placeholder("https://vault.example.com").default_value(server_value.clone())
        });
        let email = cx.new(|cx| InputState::new(window, cx).placeholder("Email").default_value(email_value.clone()));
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
                this.check_gen += 1;
                this.checking = false;
                this.checked_url = None;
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

        let focus_target = if server_value.is_empty() {
            &server
        } else if email_value.is_empty() {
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
            has_others,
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
            check_gen: 0,
            attempt: 0,
            server_ok: demo_error.as_ref().map(|_| false),
            server_message: demo_error,
            server_info: (demo_state == "vaultwarden")
                .then(|| ServerInfo { name: Some("Vaultwarden".into()), version: Some("1.37.5".into()) }),
            checked_url: None,
            error: message,
            two_factor: None,
            sso: None,
            device: None,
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
        if !explicit && (raw.is_empty() || self.checked_url.as_deref() == Some(raw.as_str())) {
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
        self.check_gen += 1;
        let check_gen = self.check_gen;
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
                if this.check_gen != check_gen {
                    return;
                }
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
        match &self.sso {
            Some(SsoStage::Identifier(input)) => {
                let identifier = Self::value(input, cx);
                self.start_sso(identifier, window, cx);
                return;
            }
            Some(SsoStage::Unlock { .. }) => {
                self.submit_sso_unlock(window, cx);
                return;
            }
            Some(SsoStage::Waiting { .. }) => return,
            None => {}
        }
        if self.device.is_some() {
            return;
        }
        if self.two_factor.is_some() {
            self.submit_two_factor(window, cx);
            return;
        }
        let email = Self::value(&self.email, cx);
        let password = Zeroizing::new(self.password.read(cx).value().to_string());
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

        self.attempt += 1;
        let attempt = self.attempt;
        self.busy = true;
        self.error = None;
        cx.notify();
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move { session::login(&store, &url, &device_id, &email, &password) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.attempt != attempt {
                    return;
                }
                this.handle_step(result, window, cx);
            });
        })
        .detach();
    }

    fn handle_step(&mut self, result: Result<LoginStep>, window: &mut Window, cx: &mut Context<Self>) {
        self.busy = false;
        match result {
            Ok(LoginStep::Done(session)) => {
                self.leave_two_factor();
                self.finish(*session, window, cx);
            }
            Ok(LoginStep::TwoFactor(pending)) => {
                self.sso = None;
                self.start_two_factor(Arc::from(pending), window, cx);
            }
            Ok(LoginStep::MasterPassword(unlock)) => {
                self.leave_two_factor();
                self.show_sso_unlock(Arc::from(unlock), window, cx);
            }
            Err(e @ (Error::TwoFactorRequired(_) | Error::Server { .. })) if self.two_factor.is_some() => {
                let reason = match &e {
                    Error::Server { message, .. } => format!(" ({message})"),
                    _ => String::new(),
                };
                self.error = Some(match self.two_factor.as_ref().map(|s| s.kind) {
                    Some(TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo) => {
                        if let Some(step) = self.two_factor.as_mut()
                            && step.duo_opened.take().is_some()
                        {
                            platform::release_link_scheme();
                        }
                        format!("Duo did not confirm the login{reason}. Open Duo and try again.").into()
                    }
                    Some(TwoFactorKind::WebAuthn) => {
                        format!("The security key was not accepted{reason}. Try again.").into()
                    }
                    _ if reason.is_empty() => "That code did not work. Try again.".into(),
                    _ => friendly(&e),
                })
            }
            Err(Error::CloudflareAccess) => {
                self.leave_two_factor();
                self.cancel_device_login();
                if let Some(SsoStage::Waiting { cancel, .. }) = self.sso.take() {
                    cancel.store(true, Ordering::Relaxed);
                }
                self.cloudflare_detected(true, window, cx);
            }
            Err(e) => self.error = Some(friendly(&e)),
        }
        cx.notify();
    }

    fn finish(&mut self, session: vault_desk_core::session::Session, window: &mut Window, cx: &mut Context<Self>) {
        self.password.update(cx, |s, cx| s.set_value("", window, cx));
        let app = self.app.clone();
        window.defer(cx, move |window, cx| {
            let _ = app.update(cx, |app, cx| app.show_vault(session, window, cx));
        });
    }

    fn leave_two_factor(&mut self) {
        if self.two_factor.take().is_some_and(|s| s.duo_opened.is_some()) {
            platform::release_link_scheme();
        }
    }

    fn start_two_factor(&mut self, pending: Arc<PendingLogin>, window: &mut Window, cx: &mut Context<Self>) {
        let providers = pending.providers();
        let Some(kind) = providers.iter().map(|p| p.kind).find(|k| k.is_supported()) else {
            let names: Vec<&str> = providers.iter().map(|p| p.kind.label()).collect();
            self.error = Some(
                format!(
                    "This account uses {} for two-step login, which VaultDesk does not support yet. Add an authenticator app or email in your web vault.",
                    names.join(" or ")
                )
                .into(),
            );
            return;
        };
        let code = cx.new(|cx| InputState::new(window, cx));
        self._subscriptions.push(cx.subscribe_in(&code, window, |this: &mut Self, _, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                this.submit(window, cx);
            }
        }));
        self.two_factor =
            Some(TwoFactorStep { pending, kind, code, remember: false, email_status: None, duo_opened: None });
        self.prepare_method(false, window, cx);
    }

    fn select_method(&mut self, kind: TwoFactorKind, window: &mut Window, cx: &mut Context<Self>) {
        let Some(step) = self.two_factor.as_mut() else { return };
        step.kind = kind;
        step.email_status = None;
        self.error = None;
        self.prepare_method(true, window, cx);
        cx.notify();
    }

    // Picking Duo or a security key by hand starts it at once; as the first method shown it waits for a click.
    fn prepare_method(&mut self, chosen: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(step) = self.two_factor.as_mut() else { return };
        let placeholder = match step.kind {
            TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo => "Paste the browser address",
            _ => "123456",
        };
        step.code.update(cx, |s, cx| {
            s.set_value("", window, cx);
            s.set_placeholder(placeholder, window, cx);
            s.focus(window, cx);
        });
        match step.kind {
            TwoFactorKind::Email => self.send_email_code(cx),
            TwoFactorKind::WebAuthn if chosen => self.use_security_key(window, cx),
            TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo if chosen => self.open_duo(cx),
            _ => {}
        }
    }

    fn provider_data(&self, kind: TwoFactorKind) -> Option<serde_json::Value> {
        let step = self.two_factor.as_ref()?;
        step.pending.providers().into_iter().find(|p| p.kind == kind).map(|p| p.data)
    }

    fn use_security_key(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(step) = self.two_factor.as_ref() else { return };
        let request = self
            .provider_data(TwoFactorKind::WebAuthn)
            .ok_or_else(|| "The server sent no security key challenge.".to_string())
            .and_then(|data| {
                SecurityKeyRequest::from_options(&data, step.pending.server_url()).map_err(|e| e.to_string())
            });
        let request = match request {
            Ok(r) => r,
            Err(e) => {
                self.error = Some(e.into());
                cx.notify();
                return;
            }
        };
        let Some(parent) = platform::window_handle(window) else {
            self.error = Some("Security keys are not supported on this platform.".into());
            cx.notify();
            return;
        };
        let (pending, remember) = (step.pending.clone(), step.remember);
        let store = state::store(cx);
        self.attempt += 1;
        let attempt = self.attempt;
        self.busy = true;
        self.error = None;
        cx.notify();
        let task = cx.background_spawn(async move {
            let assertion = security_key::get_assertion(parent, &request).map_err(Error::Unsupported)?;
            let token = assertion.token(&request.client_data_json);
            pending.submit(&store, &TwoFactorAnswer { kind: TwoFactorKind::WebAuthn, token, remember })
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.attempt != attempt {
                    return;
                }
                this.handle_step(result, window, cx);
            });
        })
        .detach();
    }

    fn open_duo(&mut self, cx: &mut Context<Self>) {
        let Some(kind) = self.two_factor.as_ref().map(|s| s.kind) else { return };
        let Some(url) = self.provider_data(kind).as_ref().and_then(duo_auth_url) else {
            self.error = Some(
                "This account uses the older Duo prompt, which VaultDesk does not support. Ask your administrator to turn on the Duo Universal Prompt."
                    .into(),
            );
            cx.notify();
            return;
        };
        let linked = platform::claim_link_scheme();
        if let Some(step) = self.two_factor.as_mut() {
            step.duo_opened = Some(linked);
        }
        self.error = None;
        cx.open_url(&url);
        cx.notify();
    }

    pub fn handle_link(&mut self, link: &str, window: &mut Window, cx: &mut Context<Self>) {
        let waiting_for_duo = self
            .two_factor
            .as_ref()
            .is_some_and(|s| matches!(s.kind, TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo));
        if waiting_for_duo && !self.busy && link.starts_with("bitwarden://duo-callback") {
            match duo_token(link) {
                Some(token) => self.send_two_factor(token, window, cx),
                None => self.error = Some("Duo sent back an incomplete answer. Open Duo and try again.".into()),
            }
            cx.notify();
        }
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
                        .providers()
                        .into_iter()
                        .find_map(|p| p.email_hint)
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
        let input = step.code.read(cx).value().trim().to_string();
        match step.kind {
            TwoFactorKind::WebAuthn => self.use_security_key(window, cx),
            TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo if input.is_empty() => self.open_duo(cx),
            TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo => match duo_token(&input) {
                Some(token) => self.send_two_factor(token, window, cx),
                None => {
                    self.error = Some(
                        "That address has no Duo answer. Copy the whole address of the page Duo showed last.".into(),
                    );
                    cx.notify();
                }
            },
            _ if input.is_empty() => {
                self.error = Some("Enter the code.".into());
                cx.notify();
            }
            _ => self.send_two_factor(input, window, cx),
        }
    }

    fn send_two_factor(&mut self, token: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(step) = self.two_factor.as_ref() else { return };
        let answer = TwoFactorAnswer { kind: step.kind, token, remember: step.remember };
        let pending = step.pending.clone();
        let store = state::store(cx);
        self.attempt += 1;
        let attempt = self.attempt;
        self.busy = true;
        self.error = None;
        cx.notify();
        let task = cx.background_spawn(async move { pending.submit(&store, &answer) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.attempt != attempt {
                    return;
                }
                this.handle_step(result, window, cx);
            });
        })
        .detach();
    }

    fn back(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.attempt += 1;
        self.leave_two_factor();
        self.cancel_device_login();
        if let Some(SsoStage::Waiting { cancel, .. }) = self.sso.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.busy = false;
        self.error = None;
        self.password.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn cancel_device_login(&mut self) {
        if let Some(wait) = self.device.take() {
            wait.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn begin_device_login(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let url = match self.save_connection(cx) {
            Ok(url) => url,
            Err(e) => {
                self.error = Some(e.to_string().into());
                cx.notify();
                return;
            }
        };
        let email = Self::value(&self.email, cx);
        if email.is_empty() || !email.contains('@') {
            self.error = Some("Enter the email address of your account.".into());
            self.email.update(cx, |s, cx| s.focus(window, cx));
            cx.notify();
            return;
        }
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        self.busy = true;
        self.error = None;
        cx.notify();
        let task = cx.background_spawn(async move {
            session::start_device_login(&store, &url, &device_id, &email).map(|login| (login, store))
        });
        cx.spawn_in(window, async move |this, cx| {
            let started = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match started {
                    Ok((login, store)) => this.wait_for_device(login, store, window, cx),
                    Err(Error::CloudflareAccess) => this.cloudflare_detected(true, window, cx),
                    Err(e) => this.error = Some(friendly(&e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn wait_for_device(
        &mut self,
        login: session::DeviceLogin,
        store: vault_desk_core::store::Store,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cancel = Arc::new(AtomicBool::new(false));
        self.device = Some(DeviceWait { cancel: cancel.clone(), phrase: login.fingerprint().to_string().into() });
        let flag = cancel.clone();
        let task = cx.background_spawn(async move { login.finish(&store, &flag) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if !this.device.as_ref().is_some_and(|w| Arc::ptr_eq(&w.cancel, &cancel)) {
                    return;
                }
                this.device = None;
                this.handle_step(result, window, cx);
            });
        })
        .detach();
    }

    fn begin_sso(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if let Err(e) = self.save_connection(cx) {
            self.error = Some(e.to_string().into());
            cx.notify();
            return;
        }
        let saved = state::settings(cx).sso_identifier.clone();
        if self.server_info.as_ref().is_some_and(|i| i.is_vaultwarden()) {
            self.start_sso(saved, window, cx);
            return;
        }
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("SSO identifier").default_value(saved));
        self._subscriptions.push(cx.subscribe_in(&input, window, |this: &mut Self, _, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                this.submit(window, cx);
            }
        }));
        input.update(cx, |s, cx| s.focus(window, cx));
        self.error = None;
        self.sso = Some(SsoStage::Identifier(input));
        cx.notify();
    }

    fn start_sso(&mut self, identifier: String, window: &mut Window, cx: &mut Context<Self>) {
        let url = match self.save_connection(cx) {
            Ok(url) => url,
            Err(e) => {
                self.error = Some(e.to_string().into());
                cx.notify();
                return;
            }
        };
        if !identifier.is_empty() {
            let saved = identifier.clone();
            state::update_settings(cx, move |s| s.sso_identifier = saved);
        }
        let email = Self::value(&self.email, cx);
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        self.attempt += 1;
        let attempt = self.attempt;
        self.busy = true;
        self.error = None;
        cx.notify();
        let task = cx.background_spawn(async move {
            session::start_sso(&store, &url, &device_id, &identifier, &email).map(|login| (login, store))
        });
        cx.spawn_in(window, async move |this, cx| {
            let started = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.attempt != attempt {
                    return;
                }
                this.busy = false;
                match started {
                    Ok((login, store)) => this.wait_for_sso(login, store, window, cx),
                    Err(Error::CloudflareAccess) => {
                        this.sso = None;
                        this.cloudflare_detected(true, window, cx);
                    }
                    Err(e) => this.error = Some(friendly(&e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn wait_for_sso(
        &mut self,
        login: session::SsoLogin,
        store: vault_desk_core::store::Store,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let url = login.authorize_url().to_string();
        let cancel = Arc::new(AtomicBool::new(false));
        cx.open_url(&url);
        self.sso = Some(SsoStage::Waiting { cancel: cancel.clone(), url });
        let flag = cancel.clone();
        let task = cx.background_spawn(async move { login.finish(&store, &flag) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let current = matches!(&this.sso, Some(SsoStage::Waiting { cancel: c, .. }) if Arc::ptr_eq(c, &cancel));
                if !current {
                    return;
                }
                if result.is_err() {
                    this.sso = None;
                }
                this.handle_step(result, window, cx);
            });
        })
        .detach();
    }

    fn show_sso_unlock(&mut self, pending: Arc<SsoUnlock>, window: &mut Window, cx: &mut Context<Self>) {
        let password = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Master password"));
        self._subscriptions.push(cx.subscribe_in(
            &password,
            window,
            |this: &mut Self, _, ev: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { .. } = ev {
                    this.submit(window, cx);
                }
            },
        ));
        password.update(cx, |s, cx| s.focus(window, cx));
        self.sso = Some(SsoStage::Unlock { pending, password });
    }

    fn submit_sso_unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(SsoStage::Unlock { pending, password }) = &self.sso else { return };
        let secret = Zeroizing::new(password.read(cx).value().to_string());
        if secret.is_empty() {
            self.error = Some("Enter your master password.".into());
            cx.notify();
            return;
        }
        let pending = pending.clone();
        let store = state::store(cx);
        self.attempt += 1;
        let attempt = self.attempt;
        self.busy = true;
        self.error = None;
        cx.notify();
        let task = cx.background_spawn(async move { pending.unlock(&store, &secret) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                if this.attempt != attempt {
                    return;
                }
                this.busy = false;
                match result {
                    Ok(session) => {
                        if let Some(SsoStage::Unlock { password, .. }) = &this.sso {
                            password.update(cx, |s, cx| s.set_value("", window, cx));
                        }
                        this.finish(session, window, cx);
                    }
                    Err(e) => this.error = Some(friendly(&e)),
                }
                cx.notify();
            });
        })
        .detach();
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
            .border_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .h(px(24.))
                    .px_1()
                    .gap_2()
                    .child(icon(Ico::ShieldCheck).size(px(14.)).text_color(theme.primary))
                    .child(div().flex_1().text_sm().child("Cloudflare Access"))
                    .child(div().text_xs().text_color(status_color).child(status)),
            )
            .child(field(&self.cf_id, cx).aria_label("Cloudflare Access client ID"))
            .child(field(&self.cf_secret, cx).aria_label("Cloudflare Access client secret").mask_toggle())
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
                        field(&self.server, cx).aria_label("Server URL").prefix(server_icon).suffix(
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
                v_flex()
                    .gap_2()
                    .child(field(&self.email, cx).aria_label("Email").prefix(field_icon(Ico::Mail, cx)))
                    .child(
                        field(&self.password, cx)
                            .aria_label("Master password")
                            .prefix(field_icon(Ico::Lock, cx))
                            .mask_toggle(),
                    ),
            )
            .child(
                v_flex()
                    .gap_2()
                    .child(
                        btn("login")
                            .primary()
                            .label("Log in")
                            .w_full()
                            .loading(self.busy)
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.submit(window, cx))),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                btn("device-login")
                                    .ghost()
                                    .label("Log in with device")
                                    .flex_1()
                                    .disabled(self.busy)
                                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                        this.begin_device_login(window, cx)
                                    })),
                            )
                            .child(
                                btn("sso").ghost().label("Log in with SSO").flex_1().disabled(self.busy).on_click(
                                    cx.listener(|this, _: &ClickEvent, window, cx| this.begin_sso(window, cx)),
                                ),
                            ),
                    ),
            )
    }

    fn render_device_wait(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let wait = self.device.as_ref().expect("device wait");
        let theme = cx.theme();
        v_flex()
            .gap_3()
            .child(div().px_1().text_sm().text_color(theme.muted_foreground).child(
                "VaultDesk sent a login request to your other devices. Approve it on one of them, after you check that it shows this phrase:",
            ))
            .child(
                div()
                    .px_3()
                    .py_2()
                    .rounded(theme.radius)
                    .bg(theme.secondary)
                    .font_family(mono_font(cx))
                    .child(wait.phrase.clone()),
            )
            .child(div().px_1().text_sm().text_color(theme.muted_foreground).child("Waiting for approval…"))
            .child(
                h_flex()
                    .justify_between()
                    .child(btn("device-back").ghost().small().label("Back").on_click(cx.listener(Self::back)))
                    .child(btn("device-resend").ghost().small().label("Send again").on_click(cx.listener(
                        |this, _: &ClickEvent, window, cx| {
                            this.cancel_device_login();
                            this.begin_device_login(window, cx);
                        },
                    ))),
            )
    }

    fn render_sso(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let note = |text: SharedString| div().px_1().text_sm().text_color(muted).child(text);
        let back = btn("sso-back").ghost().small().label("Back").on_click(cx.listener(Self::back));
        match self.sso.as_ref().expect("sso stage") {
            SsoStage::Identifier(input) => v_flex()
                .gap_3()
                .child(note("Enter your organization's SSO identifier. Your administrator can give it to you.".into()))
                .child(field(input, cx).aria_label("SSO identifier").prefix(field_icon(Ico::Building, cx)))
                .child(
                    btn("sso-continue")
                        .primary()
                        .label("Continue")
                        .w_full()
                        .mt_2()
                        .loading(self.busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.submit(window, cx))),
                )
                .child(h_flex().child(back)),
            SsoStage::Waiting { url, .. } => {
                let url = url.clone();
                v_flex()
                    .gap_3()
                    .child(note(
                        "Finish signing in in your browser. VaultDesk continues by itself when you are done.".into(),
                    ))
                    .child(
                        btn("sso-reopen")
                            .label("Open the browser again")
                            .w_full()
                            .on_click(move |_: &ClickEvent, _, cx| cx.open_url(&url)),
                    )
                    .child(
                        h_flex()
                            .child(btn("sso-cancel").ghost().small().label("Cancel").on_click(cx.listener(Self::back))),
                    )
            }
            SsoStage::Unlock { pending, password } => v_flex()
                .gap_3()
                .child(note(
                    format!("Signed in as {}. Enter your master password to decrypt your vault.", pending.email())
                        .into(),
                ))
                .child(
                    field(password, cx).aria_label("Master password").prefix(field_icon(Ico::Lock, cx)).mask_toggle(),
                )
                .child(
                    btn("sso-unlock")
                        .primary()
                        .label("Unlock")
                        .w_full()
                        .mt_2()
                        .loading(self.busy)
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.submit(window, cx))),
                )
                .child(h_flex().child(back)),
        }
    }

    fn render_two_factor(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let step = self.two_factor.as_ref().expect("two-factor step");
        let theme = cx.theme();
        let supported: Vec<TwoFactorKind> =
            step.pending.providers().into_iter().map(|p| p.kind).filter(|k| k.is_supported()).collect();
        let is_duo = matches!(step.kind, TwoFactorKind::Duo | TwoFactorKind::OrganizationDuo);
        let is_key = step.kind == TwoFactorKind::WebAuthn;
        let prompt: SharedString = match (&step.email_status, step.kind) {
            (Some(status), TwoFactorKind::Email) => status.clone(),
            (_, TwoFactorKind::Authenticator) => "Code from your authenticator app".into(),
            (_, TwoFactorKind::Email) => "Code from your email".into(),
            (_, TwoFactorKind::YubiKey) => "Touch your YubiKey".into(),
            (_, TwoFactorKind::WebAuthn) if self.busy => "Follow the Windows prompt to use your security key.".into(),
            (_, TwoFactorKind::WebAuthn) => "Use the security key you added to your account.".into(),
            _ if is_duo => match step.duo_opened {
                None => "Approve the login with Duo in your browser.".into(),
                Some(true) => "Approve the login in Duo. VaultDesk continues by itself when Duo is done. \
                    If it does not, paste the browser's address here."
                    .into(),
                Some(false) => {
                    "Approve the login in Duo. Then copy the address of the browser page and paste it here.".into()
                }
            },
            _ => "Enter your code".into(),
        };
        let methods = (supported.len() > 1).then(|| {
            h_flex().gap_1().flex_wrap().children(supported.iter().map(|&kind| {
                let active = kind == step.kind;
                btn(SharedString::from(format!("method-{}", kind.code())))
                    .small()
                    .label(kind.label())
                    .when(active, |b| b.primary())
                    .when(!active, |b| b.ghost())
                    .disabled(self.busy)
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.select_method(kind, window, cx)))
            }))
        });
        let is_email = step.kind == TwoFactorKind::Email;
        let action = match (is_key, is_duo, step.duo_opened) {
            (true, _, _) => "Use security key",
            (_, true, None) => "Open Duo",
            _ => "Continue",
        };
        let show_field = !is_key && !(is_duo && step.duo_opened.is_none());
        let field_label = if is_duo { "Browser address" } else { "Verification code" };

        v_flex()
            .gap_3()
            .children(methods)
            .child(div().px_1().text_sm().text_color(theme.muted_foreground).child(prompt))
            .when(show_field, |el| el.child(field(&step.code, cx).large().aria_label(field_label)))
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
                    .label(action)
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
                    })
                    .when(is_duo && step.duo_opened.is_some(), |row| {
                        row.child(
                            btn("reopen-duo")
                                .ghost()
                                .small()
                                .label("Open Duo again")
                                .disabled(self.busy)
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.open_duo(cx))),
                        )
                    }),
            )
    }
}

impl Render for LoginView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let body: AnyElement = if self.sso.is_some() {
            self.render_sso(cx).into_any_element()
        } else if self.device.is_some() {
            self.render_device_wait(cx).into_any_element()
        } else if self.two_factor.is_some() {
            self.render_two_factor(cx).into_any_element()
        } else {
            self.render_credentials(cx).into_any_element()
        };
        let error = self.error.clone().map(|e| error_text(e, cx).px_1());
        theme::above_horizon(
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
                        .child(v_flex().gap_3().child(body).children(error))
                        .when(self.has_others, |el| {
                            el.child(h_flex().justify_center().child(accounts::switcher(
                                btn("account-switcher").ghost().small().label("Switch account").dropdown_caret(true),
                                self.app.clone(),
                            )))
                        }),
                ),
            ),
            cx,
        )
    }
}

impl Drop for LoginView {
    fn drop(&mut self) {
        self.leave_two_factor();
        self.cancel_device_login();
        if let Some(SsoStage::Waiting { cancel, .. }) = self.sso.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}
