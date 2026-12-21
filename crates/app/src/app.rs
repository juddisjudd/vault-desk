use std::collections::HashMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use gpui_kit::component::{ActiveTheme, WindowExt, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::session::{self, Session};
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
mod passkeys;

gpui_kit::actions!(
    vault_desk,
    [LockVault, FocusSearch, NewItem, SyncNow, CopyUsername, CopyPassword, CopyTotp, OpenGenerator]
);

// Shortcuts use Cmd on macOS and Ctrl elsewhere.
#[cfg(target_os = "macos")]
macro_rules! key {
    ($key:literal) => {
        concat!("cmd-", $key)
    };
}
#[cfg(not(target_os = "macos"))]
macro_rules! key {
    ($key:literal) => {
        concat!("ctrl-", $key)
    };
}

pub fn init(cx: &mut App) {
    crate::settings::init(cx);
    cx.bind_keys([
        KeyBinding::new(key!("l"), LockVault, None),
        KeyBinding::new(key!("f"), FocusSearch, Some("VaultView")),
        KeyBinding::new(key!("n"), NewItem, Some("VaultView")),
        KeyBinding::new("f5", SyncNow, Some("VaultView")),
        KeyBinding::new(key!("u"), CopyUsername, Some("VaultView")),
        KeyBinding::new(key!("p"), CopyPassword, Some("VaultView")),
        KeyBinding::new(key!("t"), CopyTotp, Some("VaultView")),
        KeyBinding::new(key!("g"), OpenGenerator, Some("VaultView")),
    ]);
}

enum Screen {
    Login(Entity<LoginView>),
    Unlock(Entity<UnlockView>),
    Vault(Entity<VaultView>),
}

pub struct AppView {
    screen: Screen,
    background: HashMap<String, Entity<VaultView>>,
    last_activity: Instant,
    tray: Option<platform::Tray>,
    show_requests: mpsc::Receiver<Option<String>>,
    system_events: mpsc::Receiver<SystemEvent>,
    window_flags: Option<(bool, bool)>,
    agent: agent::Agent,
    autotype: autotype::Autotype,
    passkeys: passkeys::Passkeys,
    _ticker: Task<()>,
    _platform_poll: Task<()>,
    _subscriptions: Vec<Subscription>,
}

impl AppView {
    pub fn new(show_requests: mpsc::Receiver<Option<String>>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        theme::apply(Some(window), cx);

        let weak = cx.entity().downgrade();
        let keystrokes = cx.intercept_keystrokes(move |_, _, cx| {
            let _ = weak.update(cx, |this, _| this.last_activity = Instant::now());
        });
        let appearance = cx.observe_window_appearance(window, |_, window, cx| {
            if state::settings(cx).theme == ThemePreference::System {
                theme::apply(Some(window), cx);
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
            this.sync_passkeys(cx);
        });
        let agent = agent::Agent::new(window, cx);
        let autotype = autotype::Autotype::new(window, cx);
        let passkeys = passkeys::Passkeys::new(window, cx);

        let weak = cx.entity().downgrade();
        window.on_window_should_close(cx, move |window, cx| {
            let has_tray = weak.read_with(cx, |this, _| this.tray.is_some()).unwrap_or(false);
            if has_tray && state::settings(cx).close_to_tray {
                platform::hide_window(window);
                return false;
            }
            true
        });

        let screen = Self::first_screen(cx.entity().downgrade(), window, cx);

        let mut view = Self {
            screen,
            background: HashMap::new(),
            last_activity: Instant::now(),
            tray: None,
            show_requests,
            system_events: platform::watch_system_events(),
            window_flags: None,
            agent,
            autotype,
            passkeys,
            _ticker: ticker,
            _platform_poll: platform_poll,
            _subscriptions: vec![keystrokes, appearance, settings_changed],
        };
        view.apply_window_flags(window, cx);
        view.sync_tray(cx);
        view.sync_agent(cx);
        view.sync_autotype(cx);
        view.sync_passkeys(cx);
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
                    // On macOS a window raised by an app that is not in front drops behind again.
                    #[cfg(target_os = "macos")]
                    cx.activate(true);
                    self.touch();
                }
                TrayCommand::Lock => self.lock_all(window, cx),
                TrayCommand::Quit => cx.quit(),
            }
        }
        while let Ok(event) = self.system_events.try_recv() {
            let lock = state::settings(cx).lock_with_system;
            match event {
                SystemEvent::Locked if lock => self.lock_all(window, cx),
                SystemEvent::Locked => {}
                SystemEvent::Suspending(done) => {
                    if lock {
                        self.lock_all(window, cx);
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
        let (chosen, idle) = (state::settings(cx).auto_lock_minutes, self.last_activity.elapsed());
        let expired = |view: &Entity<VaultView>, cx: &App| {
            let minutes = view.read(cx).policies().lock_minutes(chosen);
            minutes > 0 && idle >= Duration::from_secs(minutes as u64 * 60)
        };
        let open = self.background.len();
        self.background.retain(|_, view| !expired(view, cx));
        if self.background.len() != open {
            cx.notify();
        }
        if let Screen::Vault(view) = &self.screen
            && expired(view, cx)
        {
            self.lock(window, cx);
        }
    }

    pub fn unlocked_accounts(&self, cx: &App) -> Vec<String> {
        let mut ids: Vec<String> = self.background.keys().cloned().collect();
        if matches!(self.screen, Screen::Vault(_)) {
            ids.push(state::account_id(cx));
        }
        ids
    }

    fn first_screen(app: WeakEntity<Self>, window: &mut Window, cx: &mut Context<Self>) -> Screen {
        if state::store(cx).load_account().ok().flatten().is_some() {
            Screen::Unlock(cx.new(|cx| UnlockView::new(app, window, cx)))
        } else {
            Screen::Login(cx.new(|cx| LoginView::new(app, None, window, cx)))
        }
    }

    fn leave_account(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.cancel_passkey_prompt(window, cx);
        window.close_all_dialogs(cx);
        window.clear_notifications(cx);
        self.agent.forget_approvals();
        let id = state::account_id(cx);
        if let Screen::Vault(view) = &self.screen {
            self.background.insert(id, view.clone());
        } else if let Err(e) = session::remove_if_unused(&state::root(cx), &id) {
            log::error!("removing an unused account slot failed: {e}");
        }
    }

    fn open_account(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(e) = state::set_account(cx, id) {
            log::error!("opening account {id:?} failed: {e}");
        }
        self.screen = match self.background.remove(id) {
            Some(view) => {
                view.update(cx, |view, cx| view.resume(cx));
                Screen::Vault(view)
            }
            None => Self::first_screen(cx.entity().downgrade(), window, cx),
        };
        self.serve_waiting_requests(window, cx);
        cx.notify();
    }

    pub fn switch_account(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if id == state::account_id(cx) {
            return;
        }
        self.leave_account(window, cx);
        self.open_account(id, window, cx);
    }

    pub fn add_account(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.leave_account(window, cx);
        let id = state::root(cx).free_account_id();
        self.open_account(&id, window, cx);
    }

    fn drop_duplicates(&mut self, session: &Session, cx: &mut Context<Self>) {
        let (root, current) = (state::root(cx), state::account_id(cx));
        let same_server = |url: &str| {
            url.trim_end_matches('/').eq_ignore_ascii_case(session.account.server_url.trim_end_matches('/'))
        };
        for other in root.saved_accounts() {
            if other.id != current
                && other.email.eq_ignore_ascii_case(&session.account.email)
                && same_server(&other.server_url)
            {
                self.background.remove(&other.id);
                if let Ok(store) = root.account_store(&other.id) {
                    crate::quick_unlock::forget(&store, cx);
                }
                if let Err(e) = session::logout(&root, &other.id) {
                    log::error!("removing a duplicate account failed: {e}");
                }
            }
        }
    }

    pub fn show_vault(&mut self, session: Session, window: &mut Window, cx: &mut Context<Self>) {
        self.drop_duplicates(&session, cx);
        let store = state::store(cx);
        crate::quick_unlock::arm(&session, &store, cx);
        let app = cx.entity().downgrade();
        self.last_activity = Instant::now();
        self.screen = Screen::Vault(cx.new(|cx| VaultView::new(app, session, window, cx)));
        self.serve_waiting_requests(window, cx);
        cx.notify();
    }

    #[cfg(debug_assertions)]
    pub fn demo_open(&mut self, id: &str, edit: bool, window: &mut Window, cx: &mut Context<Self>) {
        if let Screen::Vault(view) = &self.screen {
            view.update(cx, |view, cx| view.demo_open(id, edit, window, cx));
        }
    }

    fn cancel_passkey_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Screen::Vault(view) = &self.screen {
            view.update(cx, |view, cx| view.cancel_passkey(window, cx));
        }
    }

    fn serve_waiting_requests(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.serve_waiting_agent_requests(window, cx);
        self.serve_waiting_passkey_request(window, cx);
    }

    pub fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !matches!(self.screen, Screen::Vault(_)) {
            return;
        }
        self.cancel_passkey_prompt(window, cx);
        window.close_all_dialogs(cx);
        window.clear_notifications(cx);
        self.agent.forget_approvals();
        let app = cx.entity().downgrade();
        self.screen = Screen::Unlock(cx.new(|cx| UnlockView::new(app, window, cx)));
        cx.notify();
    }

    pub fn lock_all(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.background.clear();
        self.lock(window, cx);
        cx.notify();
    }

    pub fn session_ended(
        &mut self,
        account_id: &str,
        message: Option<SharedString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if account_id == state::account_id(cx) {
            self.show_login(message, window, cx);
        } else if self.background.remove(account_id).is_some() {
            cx.notify();
        }
    }

    pub fn session_renewed(&mut self, account_id: &str, session: Session, window: &mut Window, cx: &mut Context<Self>) {
        if account_id == state::account_id(cx) {
            self.show_vault(session, window, cx);
        } else if self.background.remove(account_id).is_some() {
            cx.notify();
        }
    }

    fn show_login(&mut self, message: Option<SharedString>, window: &mut Window, cx: &mut Context<Self>) {
        window.close_all_dialogs(cx);
        let app = cx.entity().downgrade();
        self.screen = Screen::Login(cx.new(|cx| LoginView::new(app, message, window, cx)));
        self.agent.forget_approvals();
        self.serve_waiting_requests(window, cx);
        cx.notify();
    }

    pub fn logout(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let (root, id) = (state::root(cx), state::account_id(cx));
        crate::quick_unlock::forget(&state::store(cx), cx);
        if let Err(e) = session::logout(&root, &id) {
            log::error!("logout cleanup failed: {e}");
        }
        window.close_all_dialogs(cx);
        window.clear_notifications(cx);
        self.agent.forget_approvals();
        let next = self.background.keys().next().cloned();
        let next = next.or_else(|| root.saved_accounts().first().map(|a| a.id.clone())).unwrap_or_default();
        self.open_account(&next, window, cx);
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
