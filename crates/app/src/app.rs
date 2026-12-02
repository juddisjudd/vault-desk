use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui_kit::component::{ActiveTheme, WindowExt, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::session::Session;
use vault_desk_core::store::ThemePreference;

use crate::login::LoginView;
use crate::platform::{self, SystemEvent, TrayCommand};
use crate::state::AppState;
use crate::title_bar::TitleBar;
use crate::unlock::UnlockView;
use crate::vault_view::VaultView;
use crate::{state, theme};

mod agent;
mod autotype;

gpui_kit::actions!(
    vault_desk,
    [LockVault, FocusSearch, NewItem, SyncNow, CopyUsername, CopyPassword, CopyTotp, OpenGenerator]
);

pub fn init(cx: &mut App) {
    crate::settings::init(cx);
    cx.bind_keys([
        KeyBinding::new("ctrl-l", LockVault, None),
        KeyBinding::new("ctrl-f", FocusSearch, Some("VaultView")),
        KeyBinding::new("ctrl-n", NewItem, Some("VaultView")),
        KeyBinding::new("f5", SyncNow, Some("VaultView")),
        KeyBinding::new("ctrl-u", CopyUsername, Some("VaultView")),
        KeyBinding::new("ctrl-p", CopyPassword, Some("VaultView")),
        KeyBinding::new("ctrl-t", CopyTotp, Some("VaultView")),
        KeyBinding::new("ctrl-g", OpenGenerator, Some("VaultView")),
    ]);
}

enum Screen {
    Login(Entity<LoginView>),
    Unlock(Entity<UnlockView>),
    Vault(Entity<VaultView>),
}

pub struct AppView {
    screen: Screen,
    last_activity: Instant,
    tray: Option<platform::Tray>,
    show_requests: mpsc::Receiver<Option<String>>,
    system_events: mpsc::Receiver<SystemEvent>,
    window_flags: Option<(bool, bool)>,
    agent: agent::Agent,
    autotype: autotype::Autotype,
    _ticker: Task<()>,
    _platform_poll: Task<()>,
    _subscriptions: Vec<Subscription>,
}

impl AppView {
    pub fn new(show_requests: mpsc::Receiver<Option<String>>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        theme::apply(state::settings(cx).theme, Some(window), cx);

        let weak = cx.entity().downgrade();
        let keystrokes = cx.intercept_keystrokes(move |_, _, cx| {
            let _ = weak.update(cx, |this, _| this.last_activity = Instant::now());
        });
        let appearance = cx.observe_window_appearance(window, |_, window, cx| {
            if state::settings(cx).theme == ThemePreference::System {
                theme::apply(ThemePreference::System, Some(window), cx);
            }
        });
        let ticker = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(10)).await;
                if this.update_in(cx, |this, window, cx| this.check_idle(window, cx)).is_err() {
                    break;
                }
            }
        });

        let platform_poll = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(150)).await;
                if this.update_in(cx, |this, window, cx| this.poll_platform(window, cx)).is_err() {
                    break;
                }
            }
        });
        let settings_changed = cx.observe_global::<AppState>(|this, cx| {
            this.sync_tray(cx);
            this.sync_agent(cx);
            this.sync_autotype(cx);
        });
        let agent = agent::Agent::new(window, cx);
        let autotype = autotype::Autotype::new(window, cx);

        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let has_tray = weak.read_with(cx, |this, _| this.tray.is_some()).unwrap_or(false);
            if has_tray && state::settings(cx).close_to_tray {
                platform::hide_window(window);
                return false;
            }
            true
        });

        let app = cx.entity().downgrade();
        let has_account = state::store(cx).load_account().ok().flatten().is_some();
        let screen = if has_account {
            Screen::Unlock(cx.new(|cx| UnlockView::new(app, window, cx)))
        } else {
            Screen::Login(cx.new(|cx| LoginView::new(app, None, window, cx)))
        };

        let mut view = Self {
            screen,
            last_activity: Instant::now(),
            tray: None,
            show_requests,
            system_events: platform::watch_system_events(),
            window_flags: None,
            agent,
            autotype,
            _ticker: ticker,
            _platform_poll: platform_poll,
            _subscriptions: vec![keystrokes, appearance, settings_changed],
        };
        view.apply_window_flags(window, cx);
        view.sync_tray(cx);
        view.sync_agent(cx);
        view.sync_autotype(cx);
        if view.tray.is_none() {
            platform::show_window(window);
        }
        view
    }

    fn sync_tray(&mut self, cx: &mut Context<Self>) {
        let wanted = platform::TRAY_SUPPORTED && state::settings(cx).tray_icon;
        if wanted && self.tray.is_none() {
            match platform::Tray::new() {
                Ok(tray) => self.tray = Some(tray),
                Err(e) => log::error!("tray icon: {e}"),
            }
        } else if !wanted {
            self.tray = None;
        }
    }

    fn poll_platform(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut commands = self.tray.as_ref().map(|t| t.poll()).unwrap_or_default();
        let mut links = Vec::new();
        while let Ok(link) = self.show_requests.try_recv() {
            commands.push(TrayCommand::Show);
            links.extend(link);
        }
        if let Screen::Login(view) = &self.screen {
            for link in links {
                view.update(cx, |view, cx| view.handle_link(&link, window, cx));
            }
        }
        for command in commands {
            match command {
                TrayCommand::Show => {
                    platform::show_window(window);
                    self.touch();
                }
                TrayCommand::Lock => self.lock(window, cx),
                TrayCommand::Quit => cx.quit(),
            }
        }
        while let Ok(event) = self.system_events.try_recv() {
            let lock = state::settings(cx).lock_with_system;
            match event {
                SystemEvent::Locked if lock => self.lock(window, cx),
                SystemEvent::Locked => {}
                SystemEvent::Suspending(done) => {
                    if lock {
                        self.lock(window, cx);
                    }
                    let _ = done.send(());
                }
            }
        }
        self.apply_window_flags(window, cx);
    }

    fn apply_window_flags(&mut self, window: &Window, cx: &App) {
        let settings = state::settings(cx);
        let wanted = (!settings.allow_screen_capture, settings.always_on_top);
        if self.window_flags != Some(wanted) {
            platform::set_capture_protection(window, wanted.0);
            platform::set_always_on_top(window, wanted.1);
            self.window_flags = Some(wanted);
        }
    }

    fn check_idle(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let minutes = state::policies(cx).lock_minutes(state::settings(cx).auto_lock_minutes);
        if minutes > 0
            && matches!(self.screen, Screen::Vault(_))
            && self.last_activity.elapsed() >= Duration::from_secs(minutes as u64 * 60)
        {
            self.lock(window, cx);
        }
    }

    pub fn show_vault(&mut self, session: Session, window: &mut Window, cx: &mut Context<Self>) {
        crate::quick_unlock::arm(&session, cx);
        let app = cx.entity().downgrade();
        self.last_activity = Instant::now();
        self.screen = Screen::Vault(cx.new(|cx| VaultView::new(app, session, window, cx)));
        self.serve_waiting_agent_requests(window, cx);
        cx.notify();
    }

    #[cfg(debug_assertions)]
    pub fn demo_open(&mut self, id: &str, edit: bool, window: &mut Window, cx: &mut Context<Self>) {
        if let Screen::Vault(view) = &self.screen {
            view.update(cx, |view, cx| view.demo_open(id, edit, window, cx));
        }
    }

    pub fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !matches!(self.screen, Screen::Vault(_)) {
            return;
        }
        window.close_all_dialogs(cx);
        window.clear_notifications(cx);
        self.agent.forget_approvals();
        let app = cx.entity().downgrade();
        self.screen = Screen::Unlock(cx.new(|cx| UnlockView::new(app, window, cx)));
        cx.notify();
    }

    pub fn show_login(&mut self, message: Option<SharedString>, window: &mut Window, cx: &mut Context<Self>) {
        window.close_all_dialogs(cx);
        let app = cx.entity().downgrade();
        self.screen = Screen::Login(cx.new(|cx| LoginView::new(app, message, window, cx)));
        self.agent.forget_approvals();
        self.serve_waiting_agent_requests(window, cx);
        cx.notify();
    }

    pub fn logout(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(e) = vault_desk_core::session::logout(&state::store(cx)) {
            log::error!("logout cleanup failed: {e}");
        }
        crate::quick_unlock::forget(cx);
        state::set_policies(cx, Default::default());
        self.show_login(None, window, cx);
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }
}

impl Render for AppView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content: AnyElement = match &self.screen {
            Screen::Login(v) => v.clone().into_any_element(),
            Screen::Unlock(v) => v.clone().into_any_element(),
            Screen::Vault(v) => v.clone().into_any_element(),
        };
        v_flex()
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .font_family(cx.theme().font_family.clone())
            .on_mouse_move(cx.listener(|this, _: &MouseMoveEvent, _, _| this.touch()))
            .on_any_mouse_down(cx.listener(|this, _: &MouseDownEvent, _, _| this.touch()))
            .on_action(cx.listener(|this, _: &LockVault, window, cx| this.lock(window, cx)))
            .child(TitleBar)
            .child(div().flex_1().min_h_0().child(content))
    }
}
