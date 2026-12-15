use gpui_kit::component::button::{ButtonVariant, ButtonVariants};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, StyledExt, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::Error;
use vault_desk_core::quick_unlock::{self, HelloUnlock};
use vault_desk_core::session::{self, Session};
use vault_desk_core::store::AccountState;
use zeroize::Zeroizing;

use crate::accounts;
use crate::app::AppView;
use crate::hello::{self, HelloError};
use crate::ui::{Ico, brand_mark, btn, error_text, field, icon};
use crate::{quick_unlock as quick, state, theme};

enum HelloFailure {
    Canceled,
    WrongKey,
    Other(String),
}

pub struct UnlockView {
    app: WeakEntity<AppView>,
    password: Entity<InputState>,
    pin: Entity<InputState>,
    account: Option<AccountState>,
    pin_key: Option<String>,
    use_pin: bool,
    hello: Option<HelloUnlock>,
    busy: bool,
    hello_busy: bool,
    error: Option<SharedString>,
    notice: Option<SharedString>,
    _subscriptions: Vec<Subscription>,
}

impl UnlockView {
    pub fn new(app: WeakEntity<AppView>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let store = state::store(cx);
        let account = store.load_account().ok().flatten();
        let pin_key = quick::pin_key(cx);
        let password = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Master password"));
        let pin = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("PIN"));
        let subscriptions = [&password, &pin]
            .map(|input| {
                cx.subscribe_in(input, window, |this: &mut Self, _, ev: &InputEvent, window, cx| match ev {
                    InputEvent::PressEnter { .. } => this.unlock(window, cx),
                    InputEvent::Change if this.error.is_some() => {
                        this.error = None;
                        cx.notify();
                    }
                    _ => {}
                })
            })
            .into();
        let use_pin = pin_key.is_some();
        let focused = if use_pin { &pin } else { &password };
        focused.update(cx, |s, cx| s.focus(window, cx));
        Self {
            app,
            password,
            pin,
            account,
            pin_key,
            use_pin,
            hello: store.hello_unlock(),
            busy: false,
            hello_busy: false,
            error: None,
            notice: None,
            _subscriptions: subscriptions,
        }
    }

    pub fn set_notice(&mut self, notice: Option<SharedString>, cx: &mut Context<Self>) {
        self.notice = notice;
        cx.notify();
    }

    fn use_pin(&mut self, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.hello_busy {
            return;
        }
        self.use_pin = on && self.pin_key.is_some();
        self.error = None;
        let input = if self.use_pin { &self.pin } else { &self.password };
        input.update(cx, |s, cx| s.focus(window, cx));
        cx.notify();
    }

    fn open(&mut self, session: Session, window: &mut Window, cx: &mut Context<Self>) {
        for input in [&self.password, &self.pin] {
            input.update(cx, |s, cx| s.set_value("", window, cx));
        }
        let app = self.app.clone();
        window.defer(cx, move |window, cx| {
            let _ = app.update(cx, |app, cx| app.show_vault(session, window, cx));
        });
    }

    fn unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || self.hello_busy {
            return;
        }
        let secret = Zeroizing::new(if self.use_pin { &self.pin } else { &self.password }.read(cx).value().to_string());
        if secret.is_empty() {
            return;
        }
        let pin = self.use_pin.then(|| (self.account.clone(), self.pin_key.clone()));
        self.busy = true;
        self.error = None;
        cx.notify();
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move {
            match pin {
                Some((Some(account), Some(wrapped))) => {
                    let user_key = quick_unlock::unwrap_with_pin(&secret, &account, &wrapped)?;
                    session::unlock_with_key(&store, &device_id, user_key)
                }
                Some(_) => Err(Error::Storage("PIN unlock is not set up".into())),
                None => session::unlock(&store, &device_id, &secret),
            }
        });
        let with_pin = self.use_pin;
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(session) => this.open(session, window, cx),
                    Err(Error::WrongPassword) if with_pin => {
                        this.pin.update(cx, |s, cx| s.set_value("", window, cx));
                        match quick::pin_failed(cx) {
                            0 => {
                                this.pin_key = None;
                                this.use_pin(false, window, cx);
                                this.error = Some("Too many wrong PINs. Unlock with your master password.".into());
                            }
                            1 => this.error = Some("Wrong PIN. 1 try left.".into()),
                            left => this.error = Some(format!("Wrong PIN. {left} tries left.").into()),
                        }
                    }
                    Err(Error::WrongPassword) => {
                        this.error = Some("Wrong master password.".into());
                        this.password.update(cx, |s, cx| s.focus(window, cx));
                    }
                    Err(e) => this.error = Some(e.to_string().into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn unlock_with_hello(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(saved) = self.hello.clone() else { return };
        if self.busy || self.hello_busy {
            return;
        }
        self.hello_busy = true;
        self.error = None;
        cx.notify();
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move {
            let challenge = saved.challenge().map_err(|e| HelloFailure::Other(e.to_string()))?;
            let signature = hello::sign(store.service(), &challenge, false).map_err(|e| match e {
                HelloError::Canceled => HelloFailure::Canceled,
                HelloError::Failed(message) => HelloFailure::Other(message),
            })?;
            let user_key = saved.unwrap(&signature).map_err(|_| HelloFailure::WrongKey)?;
            session::unlock_with_key(&store, &device_id, user_key).map_err(|e| HelloFailure::Other(e.to_string()))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.hello_busy = false;
                match result {
                    Ok(session) => this.open(session, window, cx),
                    Err(HelloFailure::Canceled) => {}
                    Err(HelloFailure::WrongKey) => {
                        let _ = state::store(cx).save_hello_unlock(None);
                        this.hello = None;
                        this.error = Some(
                            "Windows Hello could not unlock your vault. Unlock with your master password, then turn Windows Hello on again in Settings."
                                .into(),
                        );
                    }
                    Err(HelloFailure::Other(message)) => this.error = Some(message.into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn confirm_logout(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        let title = accounts::logout_title(cx);
        let app = self.app.clone();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let app = app.clone();
            alert
                .title(title.clone())
                .description("This removes the saved copy of your vault from this computer. You will need your server, email and master password to log in again.")
                .confirm()
                .ok_text("Log out")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, window, cx| {
                    let _ = app.update(cx, |app, cx| app.logout(window, cx));
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }
}

impl Render for UnlockView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let account = self.account.as_ref();
        let email = account.map(|a| a.email.clone()).unwrap_or_default();
        let host = accounts::host(account.map(|a| a.server_url.as_str()).unwrap_or_default());
        let secret = if self.use_pin {
            field(&self.pin, cx).large().aria_label("PIN").mask_toggle()
        } else {
            field(&self.password, cx).large().aria_label("Master password").mask_toggle()
        };
        let switch_label = match (self.use_pin, self.pin_key.is_some()) {
            (true, _) => Some("Use master password"),
            (false, true) => Some("Use PIN"),
            (false, false) => None,
        };
        theme::above_horizon(
            v_flex().size_full().items_center().justify_center().child(
                v_flex()
                    .w(px(340.))
                    .gap_6()
                    .child(
                        v_flex().items_center().gap_3().child(brand_mark(56., cx)).child(
                            v_flex()
                                .items_center()
                                .child(accounts::switcher(
                                    btn("account-switcher")
                                        .ghost()
                                        .child(accounts::trigger_label(email, cx).text_base().font_medium()),
                                    self.app.clone(),
                                ))
                                .child(div().text_xs().text_color(theme.muted_foreground).child(host)),
                        ),
                    )
                    .child(
                        v_flex()
                            .gap_3()
                            .when_some(self.notice.clone(), |el, notice| {
                                el.child(div().px_1().text_sm().text_color(theme.warning).child(notice))
                            })
                            .child(secret)
                            .children(self.error.clone().map(|e| error_text(e, cx).px_1()))
                            .child(
                                btn("unlock")
                                    .primary()
                                    .label("Unlock")
                                    .w_full()
                                    .loading(self.busy)
                                    .disabled(self.hello_busy)
                                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.unlock(window, cx))),
                            )
                            .when(self.hello.is_some(), |el| {
                                el.child(
                                    btn("unlock-hello")
                                        .outline()
                                        .icon(icon(Ico::ScanFace))
                                        .label("Unlock with Windows Hello")
                                        .w_full()
                                        .loading(self.hello_busy)
                                        .disabled(self.busy)
                                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| {
                                            this.unlock_with_hello(window, cx)
                                        })),
                                )
                            }),
                    )
                    .child(
                        h_flex()
                            .justify_center()
                            .gap_2()
                            .when_some(switch_label, |el, label| {
                                let to_pin = !self.use_pin;
                                el.child(
                                    btn("switch-secret")
                                        .ghost()
                                        .small()
                                        .label(label)
                                        .disabled(self.busy || self.hello_busy)
                                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                            this.use_pin(to_pin, window, cx)
                                        })),
                                )
                            })
                            .child(
                                btn("logout")
                                    .ghost()
                                    .small()
                                    .label("Log out")
                                    .on_click(cx.listener(Self::confirm_logout)),
                            ),
                    ),
            ),
            cx,
        )
    }
}
