use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::{ActiveTheme, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::autotype::{self as matching, Key};
use vault_desk_core::store::AutotypeShortcut;
use vault_desk_core::vault::VaultItem;

use super::{AppView, Screen};
use crate::autotype::{Hotkey, Target, register, type_keys};
use crate::platform;
use crate::state::{self, ServiceStatus};
use crate::ui::{dialog_title, field};

const MAX_ROWS: usize = 8;

pub(super) struct Autotype {
    targets: async_channel::Sender<Target>,
    hotkey: Option<Hotkey>,
    registered: Option<AutotypeShortcut>,
    typing: bool,
    _listener: Task<()>,
}

impl Autotype {
    pub(super) fn new(window: &mut Window, cx: &mut Context<AppView>) -> Self {
        let (targets, incoming) = async_channel::unbounded::<Target>();
        let listener = cx.spawn_in(window, async move |this, cx| {
            while let Ok(target) = incoming.recv().await {
                if this.update_in(cx, |this, window, cx| this.autotype_request(target, window, cx)).is_err() {
                    break;
                }
            }
        });
        Self { targets, hotkey: None, registered: None, typing: false, _listener: listener }
    }
}

#[derive(Clone)]
struct Choice {
    id: String,
    name: String,
    username: String,
    search: String,
}

impl Choice {
    fn from(item: &VaultItem) -> Self {
        let username = item.value("username").to_string();
        let uris: Vec<&str> = item.uris.iter().map(|u| u.uri.as_str()).collect();
        let search = format!("{} {} {}", item.name, username, uris.join(" ")).to_lowercase();
        Self { id: item.id.clone(), name: item.name.clone(), username, search }
    }
}

pub struct Picker {
    app: WeakEntity<AppView>,
    target: Target,
    search: Entity<InputState>,
    matches: Vec<Choice>,
    all: Vec<Choice>,
    _subscription: Subscription,
}

impl Picker {
    fn visible(&self, cx: &App) -> Vec<Choice> {
        let query = self.search.read(cx).value().trim().to_lowercase();
        let pool = if query.is_empty() && !self.matches.is_empty() { &self.matches } else { &self.all };
        pool.iter().filter(|c| c.search.contains(&query)).take(MAX_ROWS).cloned().collect()
    }

    fn choose(&self, id: String, window: &mut Window, cx: &mut App) {
        let target = self.target.clone();
        window.close_dialog(cx);
        let _ = self.app.update(cx, |app, cx| app.autotype_item(target, &id, window, cx));
    }
}

impl Render for Picker {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let rows = self.visible(cx);
        let title =
            if self.target.title.trim().is_empty() { self.target.process.clone() } else { self.target.title.clone() };
        let intro = if self.matches.is_empty() {
            format!("No login matches \u{201c}{title}\u{201d}. Search for one to type there.")
        } else {
            format!("Several logins match \u{201c}{title}\u{201d}. Choose the one to type there.")
        };
        v_flex()
            .gap_3()
            .child(div().text_sm().text_color(theme.muted_foreground).child(intro))
            .child(field(&self.search, cx).aria_label("Search logins"))
            .child(v_flex().gap_1().children(rows.into_iter().enumerate().map(|(i, choice)| {
                let id = choice.id.clone();
                h_flex()
                    .id(("autotype-choice", i))
                    .px_3()
                    .py_2()
                    .gap_3()
                    .rounded(theme.radius)
                    .cursor_pointer()
                    .hover(|s| s.bg(theme.secondary))
                    .child(div().text_sm().flex_1().min_w_0().truncate().child(choice.name))
                    .child(div().text_xs().text_color(theme.muted_foreground).truncate().child(choice.username))
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.choose(id.clone(), window, cx)))
            })))
            .when(self.visible(cx).is_empty(), |el| {
                el.child(div().text_sm().text_color(theme.muted_foreground).child("No logins found."))
            })
    }
}

impl AppView {
    pub(super) fn sync_autotype(&mut self, cx: &mut Context<Self>) {
        let settings = state::settings(cx);
        let wanted = settings.autotype.then_some(settings.autotype_shortcut);
        if wanted == self.autotype.registered {
            return;
        }
        self.autotype.hotkey = None;
        self.autotype.registered = wanted;
        let status = match wanted {
            Some(shortcut) => match register(shortcut, self.autotype.targets.clone()) {
                Ok(hotkey) => {
                    self.autotype.hotkey = Some(hotkey);
                    ServiceStatus::Running
                }
                Err(e) => ServiceStatus::Failed(e.into()),
            },
            None => ServiceStatus::Off,
        };
        state::set_autotype_status(cx, status);
    }

    fn autotype_request(&mut self, target: Target, window: &mut Window, cx: &mut Context<Self>) {
        if !state::settings(cx).autotype || platform::window_handle(window) == Some(target.window) {
            return;
        }
        let shortcut = state::settings(cx).autotype_shortcut.label();
        match &self.screen {
            Screen::Vault(view) => {
                let vault = view.read(cx).vault();
                let found = matching::find(&target.title, &vault.items);
                if let [only] = found.as_slice() {
                    let id = only.id.clone();
                    self.autotype_item(target, &id, window, cx);
                    return;
                }
                let matches = found.iter().map(|i| Choice::from(i)).collect();
                let mut all: Vec<Choice> =
                    vault.items.iter().filter(|i| matching::can_type(i)).map(Choice::from).collect();
                all.sort_by_key(|c| c.name.to_lowercase());
                self.open_picker(target, matches, all, window, cx);
            }
            Screen::Unlock(view) => {
                let notice = format!("Unlock VaultDesk, then go back and press {shortcut} again.");
                view.update(cx, |view, cx| view.set_notice(Some(notice.into()), cx));
                platform::show_window(window);
            }
            Screen::Login(_) => platform::show_window(window),
        }
    }

    fn open_picker(
        &mut self,
        target: Target,
        matches: Vec<Choice>,
        all: Vec<Choice>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let app = cx.entity().downgrade();
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search logins"));
        let picker = cx.new(|cx| {
            let subscription =
                cx.subscribe_in(&search, window, |this: &mut Picker, _, ev: &InputEvent, window, cx| match ev {
                    InputEvent::PressEnter { .. } => {
                        if let Some(first) = this.visible(cx).into_iter().next() {
                            this.choose(first.id, window, cx);
                        }
                    }
                    InputEvent::Change => cx.notify(),
                    _ => {}
                });
            Picker { app, target, search: search.clone(), matches, all, _subscription: subscription }
        });
        platform::show_window(window);
        window.close_all_dialogs(cx);
        window.open_dialog(cx, move |dialog, _, _| {
            dialog.title(dialog_title("Choose a login to type")).w(px(480.)).child(picker.clone())
        });
        search.update(cx, |s, cx| s.focus(window, cx));
    }

    pub(super) fn autotype_item(&mut self, target: Target, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.autotype.typing {
            return;
        }
        let Screen::Vault(view) = &self.screen else { return };
        let Some(item) = view.read(cx).vault().item(id).filter(|i| matching::can_type(i)) else { return };
        let keys: Vec<Key> = matching::sequence(item, state::settings(cx).autotype_enter);
        self.autotype.typing = true;
        let (done, result) = async_channel::bounded(1);
        std::thread::spawn(move || {
            let _ = done.send_blocking(type_keys(target.window, &keys));
        });
        cx.spawn_in(window, async move |this, cx| {
            let outcome = result.recv().await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.autotype.typing = false;
                if let Ok(Err(e)) = outcome {
                    window.push_notification(Notification::error(e), cx);
                }
            });
        })
        .detach();
    }
}
