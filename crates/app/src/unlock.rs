use gpui_kit::component::button::{ButtonVariant, ButtonVariants};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Sizable, StyledExt, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::Error;
use vault_desk_core::session;

use crate::app::AppView;
use crate::state;
use crate::ui::{brand_mark, btn, error_text, field};

pub struct UnlockView {
    app: WeakEntity<AppView>,
    password: Entity<InputState>,
    email: String,
    server: String,
    busy: bool,
    error: Option<SharedString>,
    _subscription: Subscription,
}

impl UnlockView {
    pub fn new(app: WeakEntity<AppView>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let account = state::store(cx).load_account().ok().flatten();
        let password = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Master password"));
        let subscription =
            cx.subscribe_in(&password, window, |this: &mut Self, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::PressEnter { .. } => this.unlock(window, cx),
                InputEvent::Change if this.error.is_some() => {
                    this.error = None;
                    cx.notify();
                }
                _ => {}
            });
        password.update(cx, |s, cx| s.focus(window, cx));
        Self {
            app,
            password,
            email: account.as_ref().map(|a| a.email.clone()).unwrap_or_default(),
            server: account.map(|a| a.server_url).unwrap_or_default(),
            busy: false,
            error: None,
            _subscription: subscription,
        }
    }

    fn unlock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let password = self.password.read(cx).value().to_string();
        if password.is_empty() {
            return;
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        let store = state::store(cx);
        let device_id = state::settings(cx).device_id.clone();
        let task = cx.background_spawn(async move { session::unlock(&store, &device_id, &password) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.busy = false;
                match result {
                    Ok(session) => {
                        this.password.update(cx, |s, cx| s.set_value("", window, cx));
                        let app = this.app.clone();
                        window.defer(cx, move |window, cx| {
                            let _ = app.update(cx, |app, cx| app.show_vault(session, window, cx));
                        });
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

    fn confirm_logout(&mut self, _: &ClickEvent, window: &mut Window, cx: &mut Context<Self>) {
        let app = self.app.clone();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let app = app.clone();
            alert
                .title("Log out?")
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
        let host = self.server.trim_start_matches("https://").trim_start_matches("http://").to_string();
        v_flex().size_full().items_center().justify_center().child(
            v_flex()
                .w(px(340.))
                .gap_6()
                .child(
                    v_flex().items_center().gap_3().child(brand_mark(56., cx)).child(
                        v_flex()
                            .items_center()
                            .child(div().text_base().font_medium().child(self.email.clone()))
                            .child(div().text_xs().text_color(theme.muted_foreground).child(host)),
                    ),
                )
                .child(
                    v_flex()
                        .gap_3()
                        .child(field(&self.password).large().aria_label("Master password").mask_toggle())
                        .children(self.error.clone().map(|e| error_text(e, cx).px_1()))
                        .child(
                            btn("unlock")
                                .primary()
                                .label("Unlock")
                                .w_full()
                                .loading(self.busy)
                                .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.unlock(window, cx))),
                        ),
                )
                .child(
                    h_flex().justify_center().child(
                        btn("logout").ghost().small().label("Log out").on_click(cx.listener(Self::confirm_logout)),
                    ),
                ),
        )
    }
}
