use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use gpui_kit::component::button::{ButtonVariant, ButtonVariants};
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, StyledExt, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use serde_json::Value;
use vault_desk_core::Error;
use vault_desk_core::health;
use vault_desk_core::icons;
use vault_desk_core::notifications::HubEvent;
use vault_desk_core::policy::Policies;
use vault_desk_core::quick_unlock::{self, HelloUnlock};
use vault_desk_core::session::{self, Session};
use vault_desk_core::store::{AccountState, Store};
use vault_desk_core::totp;
use vault_desk_core::transfer::{self, ExportFormat, ExportSet, ImportBundle, Parsed};
use vault_desk_core::vault::{AttachmentUpload, CustomFieldKind, ItemDraft, ItemKind, VaultItem};
use zeroize::Zeroizing;

use crate::accounts;
use crate::app::{AppView, CopyPassword, CopyTotp, CopyUsername, FocusSearch, NewItem, OpenGenerator, SyncNow};
use crate::assign::AssignPanel;
use crate::generator::GeneratorPanel;
use crate::hello::HelloError;
use crate::icons::IconLoader;
use crate::item_form::{FolderSelect, FormEvent, ItemForm, kind_icon};
use crate::live_sync::LiveSync;
use crate::send_form::SendForm;
use crate::settings::{ExportUi, ImportUi, SettingsEvent, SettingsPage};
use crate::state;
use crate::ui::{
    Ico, btn, copy_value, dialog_title, dialog_title_on_close, error_text, field, field_icon, format_date, format_size,
    icon, keycap, mono_font, selectable, time_ago,
};

mod account;
mod bulk;
mod passkeys;
mod sends;

const SIDEBAR_W: f32 = 236.;
const LIST_W: f32 = 320.;
const ROW_H: f32 = 54.;
const AUTO_SYNC: Duration = Duration::from_secs(10 * 60);
const SYNC_DEBOUNCE: Duration = Duration::from_secs(2);
const MAX_ATTACHMENT: u64 = 500 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Filter {
    All,
    Favorites,
    Trash,
    Archive,
    Kind(ItemKind),
    Folder(Option<String>),
    Collection(String),
    Sends,
}

fn filter_matches(filter: &Filter, item: &VaultItem) -> bool {
    match filter {
        Filter::Sends => false,
        Filter::Trash => item.deleted,
        _ if item.deleted => false,
        Filter::Archive => item.is_archived(),
        _ if item.is_archived() => false,
        Filter::All => true,
        Filter::Favorites => item.favorite,
        Filter::Kind(k) => item.kind == *k,
        Filter::Folder(None) => item.org_id.is_none() && item.folder_id.is_none(),
        Filter::Folder(Some(f)) => item.folder_id.as_deref() == Some(f.as_str()),
        Filter::Collection(c) => item.collection_ids.contains(c),
    }
}

#[derive(Default)]
struct SidebarCounts {
    all: usize,
    favorites: usize,
    trash: usize,
    archive: usize,
    unfiled: usize,
    kinds: [usize; 5],
    folders: HashMap<String, usize>,
    collections: HashMap<String, usize>,
}

impl SidebarCounts {
    fn compute(items: &[VaultItem]) -> Self {
        let mut out = Self::default();
        for item in items {
            if item.deleted {
                out.trash += 1;
                continue;
            }
            if item.is_archived() {
                out.archive += 1;
                continue;
            }
            out.all += 1;
            if item.favorite {
                out.favorites += 1;
            }
            out.kinds[item.kind.code() as usize - 1] += 1;
            match &item.folder_id {
                Some(folder) => *out.folders.entry(folder.clone()).or_default() += 1,
                None if item.org_id.is_none() => out.unfiled += 1,
                None => {}
            }
            for col in &item.collection_ids {
                *out.collections.entry(col.clone()).or_default() += 1;
            }
        }
        out
    }

    fn kind(&self, kind: ItemKind) -> usize {
        self.kinds[kind.code() as usize - 1]
    }
}

struct PendingImport {
    content: Vec<u8>,
    bundle: Option<ImportBundle>,
}

struct Nav {
    id: SharedString,
    lead: Lead,
    label: SharedString,
    count: usize,
    filter: Filter,
}

enum Lead {
    Icon(Ico),
    Dot(Hsla),
    Ring,
}

impl From<Ico> for Lead {
    fn from(ico: Ico) -> Self {
        Lead::Icon(ico)
    }
}

impl Nav {
    fn new(
        id: impl Into<SharedString>,
        lead: impl Into<Lead>,
        label: impl Into<SharedString>,
        count: usize,
        filter: Filter,
    ) -> Self {
        Self { id: id.into(), lead: lead.into(), label: label.into(), count, filter }
    }
}

struct DetailField {
    key: String,
    label: SharedString,
    value: String,
    secret: bool,
    mono: bool,
    lead: Option<Ico>,
}

struct LeakResult {
    id: String,
    revision: String,
    count: u64,
}

#[derive(Clone)]
enum Guarded {
    Reveal(String),
    Copy { label: String, value: String },
    CopyTotp,
    Edit,
    Clone,
    CheckLeaks,
    Download(String),
}

pub struct VaultView {
    app: WeakEntity<AppView>,
    store: Store,
    account_id: String,
    session: Session,
    filter: Filter,
    search: Entity<InputState>,
    query: String,
    visible: Vec<usize>,
    visible_sends: Vec<usize>,
    counts: SidebarCounts,
    selected: Option<String>,
    revealed: HashSet<String>,
    reprompt_passed: HashSet<String>,
    passkey_reply: passkeys::Reply,
    editor: Option<Entity<ItemForm>>,
    assign: Option<Entity<AssignPanel>>,
    marked: Vec<String>,
    bulk_folder: Option<Entity<FolderSelect>>,
    send_selected: Option<String>,
    send_editor: Option<Entity<SendForm>>,
    settings: Option<Entity<SettingsPage>>,
    pending_import: Option<PendingImport>,
    leak_check: Option<String>,
    leak_result: Option<LeakResult>,
    file_jobs: HashSet<String>,
    syncing: bool,
    sync_queued: bool,
    pending_sync: Option<Task<()>>,
    sync_error: Option<SharedString>,
    persist_in_flight: bool,
    persist_dirty: bool,
    persist_synced: bool,
    list_scroll: UniformListScrollHandle,
    send_list_scroll: UniformListScrollHandle,
    icons: Entity<IconLoader>,
    focus: FocusHandle,
    _live: Option<LiveSync>,
    _tasks: Vec<Task<()>>,
    editor_sub: Option<Subscription>,
    assign_sub: Option<Subscription>,
    send_editor_sub: Option<Subscription>,
    settings_sub: Option<Subscription>,
    folder_dialog_sub: Option<Subscription>,
    _subscriptions: Vec<Subscription>,
}

fn launch_url(uri: &str) -> Option<String> {
    let uri = uri.trim();
    if uri.is_empty() || uri.starts_with("androidapp://") || uri.starts_with("iosapp://") {
        return None;
    }
    if uri.contains("://") { Some(uri.to_string()) } else { Some(format!("https://{uri}")) }
}

fn group_code(code: &str) -> String {
    if code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {}", &code[..3], &code[3..])
    } else if code.len() == 8 && code.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

fn safe_file_name(name: &str) -> String {
    let cleaned: String =
        name.chars().map(|c| if c.is_control() || r#"\/:*?"<>|"#.contains(c) { '_' } else { c }).collect();
    let cleaned = cleaned.trim().trim_end_matches('.');
    if cleaned.is_empty() { "attachment".into() } else { cleaned.into() }
}

fn item_avatar(kind: ItemKind, favicon: Option<PathBuf>, glyph: f32, color: Hsla) -> AnyElement {
    let fallback = move || icon(kind_icon(kind)).size(px(glyph)).text_color(color).into_any_element();
    match favicon {
        Some(path) => img(path)
            .size(px(glyph + 4.))
            .rounded(px(3.))
            .object_fit(ObjectFit::Contain)
            .with_fallback(fallback)
            .into_any_element(),
        None => fallback(),
    }
}

fn masked(value: &str) -> String {
    "•".repeat(value.chars().count().clamp(8, 16))
}

fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl VaultView {
    pub fn vault(&self) -> &vault_desk_core::vault::Vault {
        &self.session.vault
    }

    pub fn account(&self) -> &AccountState {
        &self.session.account
    }

    pub fn new(app: WeakEntity<AppView>, session: Session, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let store = state::store(cx);
        let account_id = state::account_id(cx);
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search"));
        let search_sub = cx.subscribe_in(&search, window, |this: &mut Self, input, ev: &InputEvent, _, cx| match ev {
            InputEvent::Change => {
                this.query = input.read(cx).value().trim().to_lowercase();
                this.refresh_visible(cx);
            }
            InputEvent::PressEnter { .. } => {
                if let Some(&ix) = this.visible.first() {
                    let id = this.session.vault.items[ix].id.clone();
                    this.select(Some(id), cx);
                }
            }
            _ => {}
        });

        let ticker = cx.spawn(async move |this, cx| {
            let mut since_sync = Duration::ZERO;
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                since_sync += Duration::from_secs(1);
                let due = since_sync >= AUTO_SYNC;
                if due {
                    since_sync = Duration::ZERO;
                }
                let alive = this.update(cx, |this, cx| {
                    if due {
                        this.sync(cx);
                    }
                    if this.settings.is_none()
                        && this.editor.is_none()
                        && this.assign.is_none()
                        && this.filter != Filter::Sends
                        && this.marked.len() <= 1
                        && this.selected_item().is_some_and(|i| {
                            i.view_password
                                && !i.value("totp").is_empty()
                                && (!i.reprompt || this.reprompt_passed.contains(&i.id))
                        })
                    {
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        });

        let mut tasks = vec![ticker];
        let live = LiveSync::start(session.api.clone()).map(|(live, events)| {
            tasks.push(cx.spawn(async move |this, cx| {
                while let Ok(event) = events.recv().await {
                    if this.update(cx, |this, cx| this.on_hub_event(event, cx)).is_err() {
                        break;
                    }
                }
            }));
            live
        });
        let icons = cx.new(|_| IconLoader::new(session.api.clone(), store.icon_cache()));
        let icons_sub = icons.clone();
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let mut view = Self {
            app,
            store,
            account_id,
            session,
            filter: Filter::All,
            search,
            query: String::new(),
            visible: Vec::new(),
            visible_sends: Vec::new(),
            counts: SidebarCounts::default(),
            selected: None,
            revealed: HashSet::new(),
            reprompt_passed: HashSet::new(),
            passkey_reply: Default::default(),
            editor: None,
            assign: None,
            marked: Vec::new(),
            bulk_folder: None,
            send_selected: None,
            send_editor: None,
            settings: None,
            pending_import: None,
            leak_check: None,
            leak_result: None,
            file_jobs: HashSet::new(),
            syncing: false,
            sync_queued: false,
            pending_sync: None,
            sync_error: None,
            persist_in_flight: false,
            persist_dirty: false,
            persist_synced: false,
            list_scroll: UniformListScrollHandle::new(),
            send_list_scroll: UniformListScrollHandle::new(),
            icons,
            focus,
            _live: live,
            _tasks: tasks,
            editor_sub: None,
            assign_sub: None,
            send_editor_sub: None,
            settings_sub: None,
            folder_dialog_sub: None,
            _subscriptions: vec![
                search_sub,
                cx.observe(&icons_sub, |_, _, cx| cx.notify()),
                cx.observe(&crate::updater::entity(cx), |_, _, cx| cx.notify()),
            ],
        };
        view.refresh_visible(cx);
        view.apply_policies(cx);
        // Reserved .invalid hosts (the demo vault) can never answer.
        if !view.session.api.base_url().ends_with(".invalid") {
            view.sync(cx);
        }
        view
    }

    pub fn policies(&self) -> &Policies {
        &self.session.vault.policies
    }

    pub fn resume(&mut self, cx: &mut Context<Self>) {
        state::set_policies(cx, self.session.vault.policies.clone());
    }

    #[cfg(debug_assertions)]
    pub fn demo_open(&mut self, id: &str, edit: bool, window: &mut Window, cx: &mut Context<Self>) {
        match id {
            "settings" => self.open_settings(window, cx),
            "export" => {
                self.open_settings(window, cx);
                if let Some(page) = &self.settings {
                    page.update(cx, |p, cx| p.demo_transfer(window, cx));
                }
            }
            "generator" => self.open_generator(window, cx),
            _ => {
                self.select(Some(id.to_string()), cx);
                if edit {
                    self.perform(id.to_string(), Guarded::Edit, window, cx);
                }
            }
        }
    }

    fn selected_item(&self) -> Option<&VaultItem> {
        self.selected.as_deref().and_then(|id| self.session.vault.item(id))
    }

    fn matches_filter(&self, item: &VaultItem) -> bool {
        filter_matches(&self.filter, item)
    }

    fn refresh_visible(&mut self, cx: &mut Context<Self>) {
        let items = &self.session.vault.items;
        self.counts = SidebarCounts::compute(items);
        self.visible =
            (0..items.len()).filter(|&i| self.matches_filter(&items[i]) && items[i].matches(&self.query)).collect();
        self.visible_sends =
            (0..self.session.vault.sends.len()).filter(|&i| self.session.vault.sends[i].matches(&self.query)).collect();
        if !self.marked.is_empty() {
            let shown: HashSet<&str> = self.visible.iter().map(|&i| items[i].id.as_str()).collect();
            self.marked.retain(|id| shown.contains(id.as_str()));
            if self.marked.len() < 2 {
                self.marked.clear();
                self.bulk_folder = None;
            }
        }
        cx.notify();
    }

    fn select(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        if self.selected != id {
            self.revealed.clear();
        }
        self.selected = id;
        cx.notify();
    }

    fn set_filter(&mut self, filter: Filter, cx: &mut Context<Self>) {
        self.settings = None;
        self.marked.clear();
        self.bulk_folder = None;
        self.assign = None;
        self.filter = filter;
        self.refresh_visible(cx);
        self.list_scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    fn persist(&mut self, synced: bool, cx: &mut Context<Self>) {
        if synced {
            self.session.account.last_sync = Some(jiff::Timestamp::now().to_string());
        }
        if self.persist_in_flight {
            self.persist_dirty = true;
            self.persist_synced |= synced;
            return;
        }
        self.persist_in_flight = true;
        let store = self.store.clone();
        let cache = self.session.vault.to_cache();
        let account = self.session.account.clone();
        let refresh = self.session.api.refresh_token();
        let task = cx.background_spawn(async move {
            let result = (|| -> vault_desk_core::Result<()> {
                store.save_cache(&cache)?;
                store.save_account(&account)?;
                if let Some(refresh) = refresh
                    && store.get_secret("refresh-token")?.as_deref() != Some(refresh.as_str())
                {
                    store.set_secret("refresh-token", &refresh)?;
                }
                Ok(())
            })();
            if let Err(e) = result {
                log::error!("saving vault cache failed: {e}");
            }
        });
        cx.spawn(async move |this, cx| {
            task.await;
            let _ = this.update(cx, |this, cx| {
                this.persist_in_flight = false;
                if std::mem::take(&mut this.persist_dirty) {
                    let next_synced = std::mem::take(&mut this.persist_synced);
                    this.persist(next_synced, cx);
                }
            });
        })
        .detach();
    }

    fn handle_api_error(&mut self, e: &Error, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if matches!(e, Error::SessionExpired) {
            let (app, id) = (self.app.clone(), self.account_id.clone());
            window.defer(cx, move |window, cx| {
                let _ = app.update(cx, |app, cx| {
                    let message = "Your session expired. Log in again to keep syncing.";
                    app.session_ended(&id, Some(message.into()), window, cx)
                });
            });
            return true;
        }
        false
    }

    fn sync(&mut self, cx: &mut Context<Self>) {
        if self.syncing {
            return;
        }
        self.syncing = true;
        cx.notify();
        let api = self.session.api.clone();
        let key = self.session.vault.user_key().clone();
        let task = cx.background_spawn(async move { session::fetch_vault(&api, key) });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |this, cx| {
                this.syncing = false;
                if std::mem::take(&mut this.sync_queued) {
                    this.queue_sync(cx);
                }
                match result {
                    Ok(vault) => {
                        this.session.vault = vault;
                        this.bulk_folder = None;
                        this.sync_error = None;
                        this.refresh_visible(cx);
                        this.apply_policies(cx);
                        this.persist(true, cx);
                        if let Some(page) = &this.settings {
                            let last = this.session.account.last_sync.clone();
                            page.update(cx, |p, cx| p.set_last_sync(last, cx));
                        }
                    }
                    Err(Error::SessionExpired) => {
                        this.sync_error = Some("Session expired. Log in again to sync.".into());
                    }
                    Err(e) => this.sync_error = Some(e.to_string().into()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn queue_sync(&mut self, cx: &mut Context<Self>) {
        if self.syncing {
            self.sync_queued = true;
            return;
        }
        self.pending_sync = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(SYNC_DEBOUNCE).await;
            let _ = this.update(cx, |this, cx| {
                this.pending_sync = None;
                this.sync(cx);
            });
        }));
    }

    fn on_hub_event(&mut self, event: HubEvent, cx: &mut Context<Self>) {
        if self.syncing {
            self.sync_queued = true;
        }
        match event {
            HubEvent::Connected { reconnect } => {
                if reconnect || self.sync_error.is_some() {
                    self.queue_sync(cx);
                }
            }
            HubEvent::SyncNeeded => self.queue_sync(cx),
            HubEvent::CipherDeleted(id) => {
                self.session.vault.remove_item(&id);
                if self.selected.as_deref() == Some(id.as_str()) {
                    self.select(None, cx);
                }
                self.refresh_visible(cx);
                self.persist(false, cx);
            }
            HubEvent::CipherChanged(id) => {
                let api = self.session.api.clone();
                let task = cx.background_spawn(async move { api.get_cipher(&id) });
                cx.spawn(async move |this, cx| {
                    let result = task.await;
                    let _ = this.update(cx, |this, cx| match result {
                        Ok(raw) => {
                            this.apply_cipher(raw, cx);
                            cx.notify();
                        }
                        Err(e) => {
                            log::info!("live sync could not fetch a changed item: {e}");
                            this.queue_sync(cx);
                        }
                    });
                })
                .detach();
            }
        }
    }

    fn sync_now(&mut self, _: &SyncNow, _window: &mut Window, cx: &mut Context<Self>) {
        if matches!(&self.sync_error, Some(msg) if msg.starts_with("Session expired")) {
            let (app, id) = (self.app.clone(), self.account_id.clone());
            _window.defer(cx, move |window, cx| {
                let _ = app.update(cx, |app, cx| app.session_ended(&id, None, window, cx));
            });
            return;
        }
        self.sync(cx);
    }

    fn open_editor(&mut self, draft: ItemDraft, view_password: bool, window: &mut Window, cx: &mut Context<Self>) {
        let folders = self.session.vault.folders.clone();
        let email = self.session.account.email.clone();
        let context = self.form_context();
        self.assign = None;
        self.clear_marks(cx);
        let form = cx.new(|cx| ItemForm::new(draft, view_password, &folders, context, email, window, cx));
        self.editor_sub =
            Some(cx.subscribe_in(&form, window, |this: &mut Self, form, ev: &FormEvent, window, cx| match ev {
                FormEvent::Cancel => {
                    this.editor = None;
                    cx.notify();
                }
                FormEvent::Save(draft) => this.save_draft(form.clone(), (**draft).clone(), window, cx),
            }));
        self.editor = Some(form);
        cx.notify();
    }

    fn new_item(&mut self, _: &NewItem, window: &mut Window, cx: &mut Context<Self>) {
        if self.settings.is_some() || self.editor.is_some() || self.send_editor.is_some() {
            return;
        }
        if self.filter == Filter::Sends {
            self.new_send(window, cx);
            return;
        }
        let kind = match self.filter {
            Filter::Kind(k) => k,
            _ => ItemKind::Login,
        };
        let mut draft = ItemDraft::new(kind);
        match &self.filter {
            Filter::Folder(Some(folder)) => draft.folder_id = Some(folder.clone()),
            Filter::Collection(id) => {
                if let Some(c) = self.session.vault.collections.iter().find(|c| &c.id == id) {
                    draft.org_id = Some(c.org_id.clone());
                    if self.session.vault.writable_collections(&c.org_id).iter().any(|w| &w.id == id) {
                        draft.collection_ids.push(id.clone());
                    }
                }
            }
            _ => {}
        }
        draft.favorite = self.filter == Filter::Favorites;
        self.open_editor(draft, true, window, cx);
    }

    fn save_draft(&mut self, form: Entity<ItemForm>, draft: ItemDraft, window: &mut Window, cx: &mut Context<Self>) {
        let body = match self.session.vault.build_cipher_request(&draft) {
            Ok(body) => body,
            Err(e) => {
                form.update(cx, |f, cx| f.set_error(e.to_string(), cx));
                return;
            }
        };
        form.update(cx, |f, cx| f.set_saving(true, cx));
        let api = self.session.api.clone();
        let id = draft.id.clone();
        let (org, collection_ids) = (draft.org_id.clone(), draft.collection_ids.clone());
        let task = cx.background_spawn(async move {
            match (&id, org) {
                (Some(id), _) => api.update_cipher(id, &body),
                (None, Some(_)) => api.create_org_cipher(&body, &collection_ids),
                (None, None) => api.create_cipher(&body),
            }
        });
        let is_new = draft.id.is_none();
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(raw) => {
                    let saved_id = this.session.vault.upsert_raw_cipher(raw);
                    let same_editor = this.editor.as_ref() == Some(&form);
                    if same_editor {
                        this.editor = None;
                    }
                    this.refresh_visible(cx);
                    if same_editor {
                        this.select(saved_id, cx);
                    }
                    this.persist(false, cx);
                    let msg = if is_new { "Item created." } else { "Changes saved." };
                    window.push_notification(Notification::success(msg).autohide(true), cx);
                }
                Err(e) => {
                    if this.handle_api_error(&e, window, cx) {
                        return;
                    }
                    let message = match &e {
                        Error::Server { message, .. } if message.contains("out of date") => {
                            "This item changed on the server. Sync, then make your edit again.".to_string()
                        }
                        other => other.to_string(),
                    };
                    form.update(cx, |f, cx| f.set_error(message, cx));
                }
            });
        })
        .detach();
    }

    fn toggle_favorite(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.session.vault.item(&id) else { return };
        let mut draft = ItemDraft::from_item(item);
        draft.favorite = !draft.favorite;
        let body = match self.session.vault.build_cipher_request(&draft) {
            Ok(b) => b,
            Err(e) => {
                window.push_notification(Notification::error(e.to_string()), cx);
                return;
            }
        };
        let api = self.session.api.clone();
        let task = cx.background_spawn(async move { api.update_cipher(&id, &body) });
        self.run_mutation(
            task,
            None,
            |this, raw, _| {
                this.session.vault.upsert_raw_cipher(raw);
            },
            window,
            cx,
        );
    }

    fn run_mutation<T: Send + 'static>(
        &mut self,
        task: Task<vault_desk_core::Result<T>>,
        success: Option<&'static str>,
        apply: impl FnOnce(&mut Self, T, &mut Context<Self>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(value) => {
                    apply(this, value, cx);
                    this.refresh_visible(cx);
                    this.persist(false, cx);
                    if let Some(msg) = success {
                        window.push_notification(Notification::success(msg).autohide(true), cx);
                    }
                }
                Err(e) => {
                    if !this.handle_api_error(&e, window, cx) {
                        window.push_notification(Notification::error(e.to_string()), cx);
                    }
                }
            });
        })
        .detach();
    }

    fn move_to_trash(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let api = self.session.api.clone();
        let target = id.clone();
        let task = cx.background_spawn(async move { api.trash_cipher(&target) });
        self.run_mutation(
            task,
            Some("Moved to trash."),
            move |this, _, cx| {
                this.session.vault.set_deleted(&id, true);
                this.select(None, cx);
            },
            window,
            cx,
        );
    }

    fn restore(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let api = self.session.api.clone();
        let target = id.clone();
        let task = cx.background_spawn(async move { api.restore_cipher(&target) });
        self.run_mutation(
            task,
            Some("Item restored."),
            move |this, raw: Value, _| {
                if raw.get("id").is_some() {
                    this.session.vault.upsert_raw_cipher(raw);
                } else {
                    this.session.vault.set_deleted(&id, false);
                }
            },
            window,
            cx,
        );
    }

    fn set_archived(&mut self, id: String, archive: bool, window: &mut Window, cx: &mut Context<Self>) {
        let api = self.session.api.clone();
        let target = id.clone();
        let task = cx.background_spawn(async move {
            if archive { api.archive_cipher(&target) } else { api.unarchive_cipher(&target) }
        });
        self.run_mutation(
            task,
            Some(if archive { "Item archived." } else { "Item moved out of the archive." }),
            move |this, raw: Value, cx| {
                this.session.vault.apply_archive(&id, archive, &raw);
                if this.selected_item().is_some_and(|i| !this.matches_filter(i)) {
                    this.select(None, cx);
                }
            },
            window,
            cx,
        );
    }

    fn clone_item(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.session.vault.item(id) else { return };
        if !item.view_password {
            return;
        }
        let draft = ItemDraft::clone_of(item);
        let left_out = match (item.passkey_count > 0, !item.attachments.is_empty()) {
            (false, false) => {
                self.open_editor(draft, true, window, cx);
                return;
            }
            (true, false) => "the passkey",
            (false, true) => "attachments",
            (true, true) => "the passkey and attachments",
        };
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let draft = draft.clone();
            alert
                .title("Clone this item?")
                .description(format!("The clone gets everything except {left_out}. Those can't be copied."))
                .confirm()
                .ok_text("Clone")
                .on_ok(move |_, window, cx| {
                    let draft = draft.clone();
                    let _ = view.update(cx, |this, cx| this.open_editor(draft, true, window, cx));
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    fn check_leaks(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.session.vault.item(&id) else { return };
        let (password, revision) = (item.value("password").to_string(), item.revision_date.clone());
        if password.is_empty() || self.leak_check.is_some() {
            return;
        }
        self.leak_check = Some(id.clone());
        self.leak_result = None;
        cx.notify();
        let task = cx.background_spawn(async move { health::breach_count(&password) });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.leak_check = None;
                match result {
                    Ok(count) => this.leak_result = Some(LeakResult { id, revision, count }),
                    Err(e) => {
                        let message = match e {
                            Error::Network(e) => format!("Could not reach Have I Been Pwned: {e}"),
                            e => format!("Could not check the password: {e}"),
                        };
                        window.push_notification(Notification::error(message), cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn leak_row(&self, item: &VaultItem, cx: &App) -> Option<AnyElement> {
        let result = self.leak_result.as_ref().filter(|r| r.id == item.id && r.revision == item.revision_date)?;
        let theme = cx.theme();
        let (ico, color, text) = match result.count {
            0 => (Ico::ShieldCheck, theme.success, "Not found in any known data breach.".to_string()),
            1 => (Ico::TriangleAlert, theme.warning, "Found once in a data breach. Change this password.".to_string()),
            n => (
                Ico::TriangleAlert,
                theme.warning,
                format!("Found {} times in data breaches. Change this password.", group_thousands(n)),
            ),
        };
        Some(
            h_flex()
                .px_4()
                .py_2()
                .gap_3()
                .text_xs()
                .text_color(color)
                .child(icon(ico).size(px(15.)).text_color(color))
                .child(text)
                .into_any_element(),
        )
    }

    fn shortcut_item(&self) -> Option<&VaultItem> {
        if self.editor.is_some()
            || self.settings.is_some()
            || self.assign.is_some()
            || self.filter == Filter::Sends
            || self.marked.len() > 1
        {
            return None;
        }
        self.selected_item()
    }

    fn copy_username(&mut self, _: &CopyUsername, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.shortcut_item() else { return };
        match item.value("username") {
            "" => window.push_notification(Notification::info("This item has no username.").autohide(true), cx),
            username => copy_value("Username", username, false, window, cx),
        }
    }

    fn copy_password(&mut self, _: &CopyPassword, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.shortcut_item() else { return };
        let password = item.value("password").to_string();
        if item.kind != ItemKind::Login || password.is_empty() || !item.view_password {
            window.push_notification(Notification::info("This item has no password to copy.").autohide(true), cx);
            return;
        }
        let id = item.id.clone();
        self.guarded(&id, Guarded::Copy { label: "Password".into(), value: password }, window, cx);
    }

    fn copy_totp(&mut self, _: &CopyTotp, window: &mut Window, cx: &mut Context<Self>) {
        let Some(item) = self.shortcut_item() else { return };
        if !item.view_password || item.value("totp").is_empty() || totp::generate_now(item.value("totp")).is_err() {
            window.push_notification(Notification::info("This item has no verification code.").autohide(true), cx);
            return;
        }
        let id = item.id.clone();
        self.guarded(&id, Guarded::CopyTotp, window, cx);
    }

    fn confirm_delete_forever(&mut self, id: String, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let id = id.clone();
            alert
                .title(format!("Delete “{name}” forever?"))
                .description("You cannot undo this.")
                .confirm()
                .ok_text("Delete forever")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, window, cx| {
                    let id = id.clone();
                    let _ = view.update(cx, |this, cx| {
                        let api = this.session.api.clone();
                        let target = id.clone();
                        let task = cx.background_spawn(async move { api.delete_cipher(&target) });
                        this.run_mutation(
                            task,
                            Some("Item deleted."),
                            move |this, _, cx| {
                                this.session.vault.remove_item(&id);
                                this.select(None, cx);
                            },
                            window,
                            cx,
                        );
                    });
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    fn run_file_job<T: Send + 'static>(
        &mut self,
        job: String,
        task: Task<vault_desk_core::Result<T>>,
        done: impl FnOnce(&mut Self, T, &mut Window, &mut Context<Self>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.file_jobs.insert(job.clone());
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                this.file_jobs.remove(&job);
                match result {
                    Ok(value) => done(this, value, window, cx),
                    Err(e) => {
                        if !this.handle_api_error(&e, window, cx) {
                            window.push_notification(Notification::error(e.to_string()), cx);
                        }
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_cipher(&mut self, raw: Value, cx: &mut Context<Self>) {
        self.session.vault.upsert_raw_cipher(raw);
        self.refresh_visible(cx);
        self.persist(false, cx);
    }

    fn attach_file(&mut self, item_id: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.file_jobs.contains(&item_id) {
            return;
        }
        let item_key = match self.session.vault.item_key(&item_id) {
            Ok(key) => key,
            Err(e) => {
                window.push_notification(Notification::error(e.to_string()), cx);
                return;
            }
        };
        self.file_jobs.insert(item_id.clone());
        cx.notify();
        let prompt = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Attach".into()),
        });
        let api = self.session.api.clone();
        cx.spawn_in(window, async move |this, cx| {
            let path = match prompt.await {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => paths.remove(0),
                _ => {
                    let _ = this.update(cx, |this, cx| {
                        this.file_jobs.remove(&item_id);
                        cx.notify();
                    });
                    return;
                }
            };
            let _ = this.update_in(cx, |this, window, cx| {
                let target = item_id.clone();
                let task = cx.background_spawn(async move {
                    let unreadable = |e: std::io::Error| Error::Storage(format!("could not read the file: {e}"));
                    if std::fs::metadata(&path).map_err(unreadable)?.len() > MAX_ATTACHMENT {
                        return Err(Error::Protocol("Files can be up to 500 MB.".into()));
                    }
                    let name = path.file_name().map_or("attachment".into(), |n| n.to_string_lossy().into_owned());
                    let data = std::fs::read(&path).map_err(unreadable)?;
                    let upload = AttachmentUpload::encrypt(&item_key, &name, &data)?;
                    drop(data);
                    let raw = api.upload_attachment(&target, &upload)?;
                    if raw.get("id").is_some() { Ok(raw) } else { api.get_cipher(&target) }
                });
                this.run_file_job(
                    item_id,
                    task,
                    |this, raw, window, cx| {
                        this.apply_cipher(raw, cx);
                        window.push_notification(Notification::success("File attached.").autohide(true), cx);
                    },
                    window,
                    cx,
                );
            });
        })
        .detach();
    }

    fn download_attachment(
        &mut self,
        item_id: String,
        attachment_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.file_jobs.contains(&attachment_id) {
            return;
        }
        let Some(attachment) =
            self.session.vault.item(&item_id).and_then(|i| i.attachments.iter().find(|a| a.id == attachment_id))
        else {
            return;
        };
        let name = safe_file_name(&attachment.file_name);
        let key = match self.session.vault.attachment_key(&item_id, &attachment_id) {
            Ok(key) => key,
            Err(e) => {
                window.push_notification(Notification::error(e.to_string()), cx);
                return;
            }
        };
        self.file_jobs.insert(attachment_id.clone());
        cx.notify();
        let dir = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_default();
        let prompt = cx.prompt_for_new_path(&dir, Some(&name));
        let api = self.session.api.clone();
        cx.spawn_in(window, async move |this, cx| {
            let path = match prompt.await {
                Ok(Ok(Some(path))) => path,
                _ => {
                    let _ = this.update(cx, |this, cx| {
                        this.file_jobs.remove(&attachment_id);
                        cx.notify();
                    });
                    return;
                }
            };
            let _ = this.update_in(cx, |this, window, cx| {
                let target = attachment_id.clone();
                let task = cx.background_spawn(async move {
                    let data = api.download_attachment(&item_id, &target)?;
                    let plain = key.decrypt_file(&data).map_err(|_| {
                        Error::Crypto("the downloaded file could not be decrypted, so it was not saved".into())
                    })?;
                    std::fs::write(&path, plain)
                        .map_err(|e| Error::Storage(format!("could not save the file: {e}")))?;
                    Ok(path)
                });
                this.run_file_job(
                    attachment_id,
                    task,
                    |_, path, window, cx| {
                        let msg = format!("Saved to {}.", path.display());
                        window.push_notification(Notification::success(msg).autohide(true), cx);
                    },
                    window,
                    cx,
                );
            });
        })
        .detach();
    }

    fn confirm_delete_attachment(
        &mut self,
        item_id: String,
        attachment_id: String,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let (item_id, attachment_id) = (item_id.clone(), attachment_id.clone());
            alert
                .title(format!("Delete “{name}”?"))
                .description("You cannot undo this.")
                .confirm()
                .ok_text("Delete")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, window, cx| {
                    let (item_id, attachment_id) = (item_id.clone(), attachment_id.clone());
                    let _ = view.update(cx, |this, cx| this.delete_attachment(item_id, attachment_id, window, cx));
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    fn delete_attachment(
        &mut self,
        item_id: String,
        attachment_id: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.file_jobs.contains(&attachment_id) {
            return;
        }
        let api = self.session.api.clone();
        let target = attachment_id.clone();
        let task = cx.background_spawn(async move {
            let raw = api.delete_attachment(&item_id, &target)?;
            if raw.get("id").is_some() { Ok(raw) } else { api.get_cipher(&item_id) }
        });
        self.run_file_job(
            attachment_id,
            task,
            |this, raw, window, cx| {
                this.apply_cipher(raw, cx);
                window.push_notification(Notification::success("Attachment deleted.").autohide(true), cx);
            },
            window,
            cx,
        );
    }

    fn open_folder_dialog(&mut self, folder: Option<(String, String)>, window: &mut Window, cx: &mut Context<Self>) {
        let initial = folder.as_ref().map(|(_, n)| n.clone()).unwrap_or_default();
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("Folder name").default_value(initial));
        let first_focus = input.clone();
        let view = cx.entity().downgrade();
        let title = if folder.is_some() { "Edit folder" } else { "New folder" };
        let enter_id = folder.as_ref().map(|(id, _)| id.clone());
        self.folder_dialog_sub =
            Some(cx.subscribe_in(&input, window, move |this: &mut Self, input, ev: &InputEvent, window, cx| {
                if let InputEvent::PressEnter { .. } = ev {
                    let name = input.read(cx).value().trim().to_string();
                    if !name.is_empty() {
                        window.close_dialog(cx);
                        this.save_folder(enter_id.clone(), name, window, cx);
                    }
                }
            }));
        window.open_dialog(cx, move |dialog, _, cx| {
            let view = view.clone();
            let view_for_delete = view.clone();
            let input_for_save = input.clone();
            let folder_id = folder.as_ref().map(|(id, _)| id.clone());
            let save = move |window: &mut Window, cx: &mut App| {
                let name = input_for_save.read(cx).value().trim().to_string();
                if name.is_empty() {
                    return;
                }
                window.close_dialog(cx);
                let folder_id = folder_id.clone();
                let _ = view.update(cx, |this, cx| this.save_folder(folder_id, name, window, cx));
            };
            let save = std::rc::Rc::new(save);
            let save_click = save.clone();
            let delete = folder.clone().map(|(id, name)| {
                btn("folder-delete").ghost().icon(icon(Ico::Trash)).tooltip("Delete folder").on_click(
                    move |_, window, cx| {
                        window.close_dialog(cx);
                        let (id, name) = (id.clone(), name.clone());
                        let _ = view_for_delete.update(cx, |this, cx| this.confirm_delete_folder(id, name, window, cx));
                    },
                )
            });
            dialog
                .close_button(false)
                .title(dialog_title(title))
                .w(px(400.))
                .child(
                    v_flex().gap_4().child(field(&input, cx).aria_label("Folder name")).child(
                        h_flex()
                            .gap_2()
                            .children(delete)
                            .child(div().flex_1())
                            .child(
                                btn("folder-cancel")
                                    .ghost()
                                    .label("Cancel")
                                    .on_click(|_, window, cx| window.close_dialog(cx)),
                            )
                            .child(
                                btn("folder-save")
                                    .primary()
                                    .label("Save")
                                    .on_click(move |_, window, cx| save_click(window, cx)),
                            ),
                    ),
                )
                .text_color(cx.theme().foreground)
        });
        first_focus.update(cx, |s, cx| s.focus(window, cx));
    }

    fn save_folder(&mut self, id: Option<String>, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let encrypted = match self.session.vault.encrypt_folder_name(&name) {
            Ok(e) => e,
            Err(e) => {
                window.push_notification(Notification::error(e.to_string()), cx);
                return;
            }
        };
        let api = self.session.api.clone();
        let task = cx.background_spawn(async move {
            match &id {
                Some(id) => api.update_folder(id, &encrypted),
                None => api.create_folder(&encrypted),
            }
        });
        self.run_mutation(
            task,
            Some("Folder saved."),
            |this, raw: Value, cx| {
                this.session.vault.upsert_raw_folder(&raw);
                this.bulk_folder = None;
                cx.notify();
            },
            window,
            cx,
        );
    }

    fn confirm_delete_folder(&mut self, id: String, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            let id = id.clone();
            alert
                .title(format!("Delete folder “{name}”?"))
                .description("Items in this folder are kept and move to No folder.")
                .confirm()
                .ok_text("Delete folder")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, window, cx| {
                    let id = id.clone();
                    let _ = view.update(cx, |this, cx| {
                        let api = this.session.api.clone();
                        let target = id.clone();
                        let task = cx.background_spawn(async move { api.delete_folder(&target) });
                        this.run_mutation(
                            task,
                            Some("Folder deleted."),
                            move |this, _, cx| {
                                this.session.vault.remove_folder(&id);
                                this.set_filter(Filter::All, cx);
                            },
                            window,
                            cx,
                        );
                    });
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    fn open_generator(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let email = self.session.account.email.clone();
        let panel = cx.new(|cx| GeneratorPanel::new(email, window, cx));
        window.open_dialog(cx, move |dialog, _, _| {
            dialog.close_button(false).title(dialog_title("Generator")).w(px(460.)).child(panel.clone())
        });
    }

    fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.settings.take().is_some() {
            self.focus.focus(window, cx);
            cx.notify();
            return;
        }
        let account = &self.session.account;
        let (email, server, last) = (account.email.clone(), account.server_url.clone(), account.last_sync.clone());
        let api = self.session.api.clone();
        let page = cx.new(|cx| SettingsPage::new(email, server, last, api, window, cx));
        let sources = self.export_sources();
        page.update(cx, |p, cx| p.set_export_sources(sources, cx));
        let hint = self.session.vault.password_hint();
        page.update(cx, |p, cx| p.set_password_hint(hint, window, cx));
        self.settings_sub =
            Some(cx.subscribe_in(&page, window, |this: &mut Self, page, ev: &SettingsEvent, window, cx| match ev {
                SettingsEvent::Close => {
                    this.settings = None;
                    this.focus.focus(window, cx);
                    cx.notify();
                }
                SettingsEvent::SyncNow => this.sync(cx),
                SettingsEvent::Logout => {
                    let app = this.app.clone();
                    window.defer(cx, move |window, cx| {
                        let _ = app.update(cx, |app, cx| app.logout(window, cx));
                    });
                }
                SettingsEvent::Export { source, format, file_password, master_password } => this.export(
                    page.clone(),
                    source.clone(),
                    *format,
                    file_password.clone(),
                    master_password.clone(),
                    window,
                    cx,
                ),
                SettingsEvent::ChangePassword { current, new, hint } => {
                    this.change_master_password(page.clone(), current.clone(), new.clone(), hint.clone(), window, cx)
                }
                SettingsEvent::LoadDevices => this.load_devices(page.clone(), window, cx),
                SettingsEvent::ImportPick => this.import_pick(page.clone(), window, cx),
                SettingsEvent::ImportPassword(password) => {
                    let content = this.pending_import.as_ref().map(|p| p.content.clone()).unwrap_or_default();
                    this.parse_import(page.clone(), content, Some(password.clone()), window, cx);
                }
                SettingsEvent::ImportConfirm => this.import_confirm(page.clone(), window, cx),
                SettingsEvent::ImportCancel => this.pending_import = None,
                SettingsEvent::SaveConnection(headers) => {
                    if let Err(e) = this.store.clone().save_headers(headers) {
                        window.push_notification(Notification::error(e.to_string()), cx);
                        return;
                    }
                    this.session.api.set_headers(headers.clone());
                    page.update(cx, |p, cx| p.connection_saved(cx));
                    this.sync(cx);
                }
                SettingsEvent::EnablePin { pin, ask_on_start } => {
                    this.enable_pin(page.clone(), pin.clone(), *ask_on_start, window, cx)
                }
                SettingsEvent::DisablePin => this.disable_pin(page.clone(), window, cx),
                SettingsEvent::EnableHello => this.enable_hello(page.clone(), window, cx),
                SettingsEvent::DisableHello => this.disable_hello(page.clone(), window, cx),
            }));
        self.settings = Some(page);
        cx.notify();
    }

    fn quick_unlock_changed(
        &self,
        page: &Entity<SettingsPage>,
        message: &'static str,
        window: &mut Window,
        cx: &mut App,
    ) {
        let pin = self.session.account.pin.as_ref().map(|p| p.ask_on_start);
        let hello = self.store.clone().hello_unlock().is_some();
        page.update(cx, |p, cx| p.set_quick_unlock(pin, hello, cx));
        window.push_notification(Notification::success(message).autohide(true), cx);
    }

    fn enable_pin(
        &mut self,
        page: Entity<SettingsPage>,
        pin: Zeroizing<String>,
        ask_on_start: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (user_key, account) = (self.session.vault.user_key().clone(), self.session.account.clone());
        let task = cx.background_spawn(async move {
            let setup = quick_unlock::pin_setup(&user_key, &pin, ask_on_start)?;
            let wrapped = quick_unlock::wrap_with_pin(&user_key, &pin, &account)?;
            Ok::<_, Error>((setup, wrapped))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let store = this.store.clone();
                let saved = result.and_then(|(setup, wrapped)| {
                    this.session.account.pin = Some(setup);
                    store.save_account(&this.session.account)?;
                    store.save_pin_key(if ask_on_start { None } else { Some(&wrapped) })?;
                    crate::quick_unlock::set_pin_key(&this.store, Some(wrapped), cx);
                    Ok(())
                });
                match saved {
                    Ok(()) => this.quick_unlock_changed(&page, "PIN unlock is on.", window, cx),
                    Err(e) => {
                        this.session.account.pin = None;
                        window.push_notification(Notification::error(format!("Could not turn on PIN unlock: {e}")), cx);
                    }
                }
            });
        })
        .detach();
    }

    fn disable_pin(&mut self, page: Entity<SettingsPage>, window: &mut Window, cx: &mut Context<Self>) {
        self.session.account.pin = None;
        let store = self.store.clone();
        crate::quick_unlock::set_pin_key(&self.store, None, cx);
        if let Err(e) = store.save_account(&self.session.account).and_then(|_| store.save_pin_key(None)) {
            window.push_notification(Notification::error(format!("Could not turn off PIN unlock: {e}")), cx);
            return;
        }
        self.quick_unlock_changed(&page, "PIN unlock is off.", window, cx);
    }

    fn enable_hello(&mut self, page: Entity<SettingsPage>, window: &mut Window, cx: &mut Context<Self>) {
        page.update(cx, |p, cx| p.set_hello_busy(true, cx));
        let user_key = self.session.vault.user_key().clone();
        let store = self.store.clone();
        let task = cx.background_spawn(async move {
            let challenge = quick_unlock::new_hello_challenge();
            let signature = crate::hello::sign(store.service(), &challenge, true)?;
            HelloUnlock::new(&user_key, &challenge, &signature).map_err(|e| HelloError::Failed(e.to_string()))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let saved = result.and_then(|hello| {
                    this.store.clone().save_hello_unlock(Some(&hello)).map_err(|e| HelloError::Failed(e.to_string()))
                });
                match saved {
                    Ok(()) => this.quick_unlock_changed(&page, "Windows Hello unlock is on.", window, cx),
                    Err(e) => {
                        page.update(cx, |p, cx| p.set_hello_busy(false, cx));
                        if let HelloError::Failed(message) = e {
                            window.push_notification(Notification::error(message), cx);
                        }
                    }
                }
            });
        })
        .detach();
    }

    fn disable_hello(&mut self, page: Entity<SettingsPage>, window: &mut Window, cx: &mut Context<Self>) {
        let store = self.store.clone();
        if let Err(e) = store.save_hello_unlock(None) {
            window.push_notification(Notification::error(format!("Could not turn off Windows Hello: {e}")), cx);
            return;
        }
        let name = store.service().to_string();
        cx.background_spawn(async move { crate::hello::delete(&name) }).detach();
        self.quick_unlock_changed(&page, "Windows Hello unlock is off.", window, cx);
    }

    #[allow(clippy::too_many_arguments)]
    fn export(
        &mut self,
        page: Entity<SettingsPage>,
        source: Option<String>,
        format: ExportFormat,
        file_password: Option<Zeroizing<String>>,
        master_password: Zeroizing<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let account = self.session.account.clone();
        let kdf = account.kdf;
        let verify = cx.background_spawn(async move { session::verify_master_password(&account, &master_password) });
        let page_ui = |page: &Entity<SettingsPage>, ui: ExportUi, window: &mut Window, cx: &mut App| {
            page.update(cx, |p, cx| p.set_export_ui(ui, window, cx));
        };
        let api = self.session.api.clone();
        cx.spawn_in(window, async move |this, cx| {
            if !verify.await {
                let _ = cx
                    .update(|window, cx| page_ui(&page, ExportUi::Error("Wrong master password.".into()), window, cx));
                return;
            }
            let listing = match &source {
                Some(org_id) => {
                    let org_id = org_id.clone();
                    match cx.background_spawn(async move { api.org_export(&org_id) }).await {
                        Ok(listing) => Some(listing),
                        Err(e) => {
                            let message: SharedString = match &e {
                                Error::Server { status: 401 | 403 | 404, .. } => {
                                    "You don't have permission to export this organization.".into()
                                }
                                other => other.to_string().into(),
                            };
                            let _ = cx.update(|window, cx| page_ui(&page, ExportUi::Error(message), window, cx));
                            return;
                        }
                    }
                }
                None => None,
            };
            let export_input = this.update(cx, |this, _| match (&source, &listing) {
                (Some(org_id), Some(listing)) => {
                    Ok((this.session.vault.crypto_clone(), Some((org_id.clone(), listing.clone())), None))
                }
                _ => Ok::<_, Error>((
                    this.session.vault.crypto_clone(),
                    None,
                    Some(ExportSet::personal(&this.session.vault)),
                )),
            });
            let (vault_crypto, org_input, personal_set) = match export_input {
                Ok(Ok(parts)) => parts,
                Ok(Err(e)) => {
                    let _ = cx.update(|window, cx| page_ui(&page, ExportUi::Error(e.to_string().into()), window, cx));
                    return;
                }
                Err(_) => return,
            };
            let plain = cx
                .background_spawn(async move {
                    let set = match (org_input, personal_set) {
                        (Some((org_id, listing)), _) => ExportSet::organization(&vault_crypto, &org_id, &listing)?,
                        (_, Some(set)) => set,
                        _ => unreachable!(),
                    };
                    match format {
                        ExportFormat::Csv => transfer::export_csv(&set),
                        _ => serde_json::to_string_pretty(&transfer::export_json_value(&set)).map_err(Into::into),
                    }
                })
                .await;
            let plain = match plain {
                Ok(text) => text,
                Err(e) => {
                    let _ = cx.update(|window, cx| page_ui(&page, ExportUi::Error(e.to_string().into()), window, cx));
                    return;
                }
            };
            let content = match (format, file_password) {
                (ExportFormat::EncryptedJson, Some(pw)) => {
                    match cx.background_spawn(async move { transfer::encrypt_export(&plain, &pw, &kdf) }).await {
                        Ok(text) => text,
                        Err(e) => {
                            let _ = cx
                                .update(|window, cx| page_ui(&page, ExportUi::Error(e.to_string().into()), window, cx));
                            return;
                        }
                    }
                }
                _ => plain,
            };
            let date =
                jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::system()).strftime("%Y-%m-%d").to_string();
            let name = format!("vaultdesk-export-{date}.{}", format.extension());
            let dir = dirs::document_dir().or_else(dirs::home_dir).unwrap_or_default();
            let Ok(prompt) = cx.update(|_, cx| cx.prompt_for_new_path(&dir, Some(&name))) else { return };
            let path = match prompt.await {
                Ok(Ok(Some(path))) => path,
                _ => {
                    let _ = cx.update(|window, cx| page_ui(&page, ExportUi::Open, window, cx));
                    return;
                }
            };
            let written = cx.background_spawn(async move { std::fs::write(&path, content).map(|_| path) }).await;
            let ui = match written {
                Ok(path) => ExportUi::Done(format!("Saved to {}.", path.display()).into()),
                Err(e) => ExportUi::Error(format!("Could not save the file: {e}").into()),
            };
            let _ = cx.update(|window, cx| page_ui(&page, ui, window, cx));
        })
        .detach();
    }

    fn import_pick(&mut self, page: Entity<SettingsPage>, window: &mut Window, cx: &mut Context<Self>) {
        let prompt = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Import".into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let path = match prompt.await {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => paths.remove(0),
                _ => return,
            };
            let _ = cx.update(|window, cx| page.update(cx, |p, cx| p.set_import_ui(ImportUi::Reading, window, cx)));
            let content = cx.background_spawn(async move { std::fs::read(&path) }).await;
            let _ = this.update_in(cx, |this, window, cx| match content {
                Ok(content) => this.parse_import(page, content, None, window, cx),
                Err(e) => page.update(cx, |p, cx| {
                    p.set_import_ui(ImportUi::Error(format!("Could not read the file: {e}").into()), window, cx)
                }),
            });
        })
        .detach();
    }

    fn parse_import(
        &mut self,
        page: Entity<SettingsPage>,
        content: Vec<u8>,
        password: Option<Zeroizing<String>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        page.update(cx, |p, cx| p.set_import_ui(ImportUi::Reading, window, cx));
        let vault_crypto = self.session.vault.crypto_clone();
        let task = cx.background_spawn(async move {
            let parsed = transfer::parse(&content, password.as_deref().map(String::as_str), &vault_crypto);
            (content, parsed)
        });
        cx.spawn_in(window, async move |this, cx| {
            let (content, parsed) = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let ui = match parsed {
                    Ok(Parsed::NeedsPassword) => {
                        this.pending_import = Some(PendingImport { content, bundle: None });
                        ImportUi::NeedsPassword(None)
                    }
                    Ok(Parsed::Ready(bundle)) => {
                        let ui = ImportUi::Ready {
                            source: bundle.source,
                            items: bundle.items.len(),
                            folders: bundle.folders.len(),
                            skipped: bundle.skipped,
                        };
                        this.pending_import = Some(PendingImport { content: Vec::new(), bundle: Some(bundle) });
                        ui
                    }
                    Err(Error::WrongPassword) => {
                        this.pending_import = Some(PendingImport { content, bundle: None });
                        ImportUi::NeedsPassword(Some("Wrong file password.".into()))
                    }
                    Err(e) => {
                        this.pending_import = None;
                        ImportUi::Error(e.to_string().into())
                    }
                };
                page.update(cx, |p, cx| p.set_import_ui(ui, window, cx));
            });
        })
        .detach();
    }

    fn import_confirm(&mut self, page: Entity<SettingsPage>, window: &mut Window, cx: &mut Context<Self>) {
        let Some(bundle) = self.pending_import.take().and_then(|p| p.bundle) else { return };
        page.update(cx, |p, cx| p.set_import_ui(ImportUi::Importing, window, cx));
        let (count, plain_text) = (bundle.items.len(), bundle.plain_text);
        let vault_crypto = self.session.vault.crypto_clone();
        let api = self.session.api.clone();
        let task = cx.background_spawn(async move {
            let body = transfer::build_import_request(&vault_crypto, &bundle)?;
            api.import(&body)
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                let ui = match result {
                    Ok(()) => {
                        this.sync(cx);
                        let mut message = format!("Imported {}.", crate::ui::count(count, "item", "items"));
                        if plain_text {
                            message.push_str(" Now delete the file: anyone who opens it can read your passwords.");
                        }
                        ImportUi::Done(message.into())
                    }
                    Err(e) => {
                        if this.handle_api_error(&e, window, cx) {
                            return;
                        }
                        ImportUi::Error(format!("Import failed: {e}").into())
                    }
                };
                page.update(cx, |p, cx| p.set_import_ui(ui, window, cx));
            });
        })
        .detach();
    }

    fn lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let app = self.app.clone();
        window.defer(cx, move |window, cx| {
            let _ = app.update(cx, |app, cx| app.lock(window, cx));
        });
    }

    fn guarded(&mut self, item_id: &str, action: Guarded, window: &mut Window, cx: &mut Context<Self>) {
        let needs_prompt =
            self.session.vault.item(item_id).is_some_and(|i| i.reprompt) && !self.reprompt_passed.contains(item_id);
        if !needs_prompt {
            self.perform(item_id.to_string(), action, window, cx);
            return;
        }
        let input = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Master password"));
        input.update(cx, |s, cx| s.focus(window, cx));
        let view = cx.entity().downgrade();
        let item_id = item_id.to_string();
        let cancelled = Rc::new(RefCell::new(false));
        let in_flight = Rc::new(RefCell::new(false));
        window.open_dialog(cx, move |dialog, _, cx| {
            let view = view.clone();
            let input_for_verify = input.clone();
            let item_id = item_id.clone();
            let action = action.clone();
            let (verify_cancelled, verify_busy) = (cancelled.clone(), in_flight.clone());
            let verify = Rc::new(move |window: &mut Window, cx: &mut App| {
                if *verify_cancelled.borrow() || *verify_busy.borrow() {
                    return;
                }
                *verify_busy.borrow_mut() = true;
                let password = input_for_verify.read(cx).value().to_string();
                let item_id = item_id.clone();
                let action = action.clone();
                let (cancelled, busy) = (verify_cancelled.clone(), verify_busy.clone());
                let _ = view.update(cx, |this, cx| {
                    this.verify_reprompt(item_id, password, action, cancelled, busy, window, cx)
                });
            });
            let verify_click = verify.clone();
            let (x_flag, cancel_flag, close_flag) = (cancelled.clone(), cancelled.clone(), cancelled.clone());
            dialog
                .close_button(false)
                .title(dialog_title_on_close("Confirm master password", move |_, _| {
                    *x_flag.borrow_mut() = true;
                }))
                .w(px(400.))
                .child(
                    v_flex().gap_4().child(field(&input, cx).mask_toggle()).child(
                        h_flex()
                            .justify_end()
                            .gap_2()
                            .child(btn("rp-cancel").ghost().label("Cancel").on_click(move |_, window, cx| {
                                *cancel_flag.borrow_mut() = true;
                                window.close_dialog(cx);
                            }))
                            .child(
                                btn("rp-ok")
                                    .primary()
                                    .label("Continue")
                                    .on_click(move |_, window, cx| verify_click(window, cx)),
                            ),
                    ),
                )
                .on_close(move |_, _, _| {
                    *close_flag.borrow_mut() = true;
                })
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_reprompt(
        &mut self,
        item_id: String,
        password: String,
        action: Guarded,
        cancelled: Rc<RefCell<bool>>,
        in_flight: Rc<RefCell<bool>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let account = self.session.account.clone();
        let task = cx.background_spawn(async move { session::verify_master_password(&account, &password) });
        cx.spawn_in(window, async move |this, cx| {
            let ok = task.await;
            let _ = this.update_in(cx, |this, window, cx| {
                *in_flight.borrow_mut() = false;
                if *cancelled.borrow() {
                    return;
                }
                if ok {
                    window.close_dialog(cx);
                    this.reprompt_passed.insert(item_id.clone());
                    this.perform(item_id, action, window, cx);
                } else {
                    window.push_notification(Notification::error("Wrong master password."), cx);
                }
            });
        })
        .detach();
    }

    fn perform(&mut self, item_id: String, action: Guarded, window: &mut Window, cx: &mut Context<Self>) {
        match action {
            Guarded::Reveal(key) => {
                if !self.revealed.remove(&key) {
                    self.revealed.insert(key);
                }
                cx.notify();
            }
            Guarded::Copy { label, value } => copy_value(&label, &value, true, window, cx),
            Guarded::CopyTotp => {
                if let Some(item) = self.session.vault.item(&item_id)
                    && item.view_password
                    && let Ok(code) = totp::generate_now(item.value("totp"))
                {
                    copy_value("Verification code", &code.code, true, window, cx);
                }
            }
            Guarded::Edit => {
                if let Some(item) = self.session.vault.item(&item_id) {
                    let view_password = item.view_password;
                    let draft = ItemDraft::from_item(item);
                    self.open_editor(draft, view_password, window, cx);
                }
            }
            Guarded::Clone => self.clone_item(&item_id, window, cx),
            Guarded::CheckLeaks => self.check_leaks(item_id, window, cx),
            Guarded::Download(attachment_id) => self.download_attachment(item_id, attachment_id, window, cx),
        }
    }

    // MARK: sidebar

    fn folder_color(&self, id: &str, cx: &App) -> Option<Hsla> {
        let dots = crate::theme::dots(cx);
        let i = self.session.vault.folders.iter().position(|f| f.id == id)?;
        Some(dots[i % dots.len()])
    }

    fn nav_row(&self, nav: Nav, trailing: Option<AnyElement>, cx: &mut Context<Self>) -> impl IntoElement {
        let Nav { id, lead, label, count, filter } = nav;
        let theme = cx.theme();
        let active = self.filter == filter;
        let has_trailing = trailing.is_some();
        let lead_color = if active { theme.primary } else { theme.muted_foreground };
        let marker = || div().size(px(15.)).flex().flex_none().items_center().justify_center();
        let lead: AnyElement = match lead {
            Lead::Icon(ico) => icon(ico).size(px(15.)).text_color(lead_color).into_any_element(),
            Lead::Dot(color) => marker().child(div().size(px(8.)).rounded_full().bg(color)).into_any_element(),
            Lead::Ring => marker()
                .child(div().size(px(8.)).rounded_full().border_1().border_color(theme.muted_foreground))
                .into_any_element(),
        };
        selectable(h_flex().id(id.clone()), active, cx)
            .group(id.clone())
            .relative()
            .h(px(30.))
            .px_2()
            .gap_2()
            .text_sm()
            .when(!active, |el| el.text_color(theme.muted_foreground))
            .child(lead)
            .child(div().flex_1().truncate().child(label))
            .when(count > 0, |el| {
                el.child(
                    div()
                        .text_xs()
                        .font_family(theme.mono_font_family.clone())
                        .text_color(theme.muted_foreground)
                        .when(has_trailing, |d| d.group_hover(id.clone(), |s| s.opacity(0.)))
                        .child(count.to_string()),
                )
            })
            .when_some(trailing, |el, trailing| {
                el.child(
                    div()
                        .absolute()
                        .right(px(2.))
                        .top(px(2.))
                        .opacity(0.)
                        .group_hover(id.clone(), |s| s.opacity(1.))
                        .child(trailing),
                )
            })
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| this.set_filter(filter.clone(), cx)))
    }

    fn render_sidebar(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let gap = || div().h_4();
        let unfiled = self.counts.unfiled;
        let folder_count = self.session.vault.folders.len();
        let col_count = self.session.vault.collections.len();
        let multi_org = self.session.vault.organizations.len() > 1;

        let mut nav = v_flex()
            .gap_0p5()
            .child(self.nav_row(Nav::new("nav-all", Ico::Vault, "All items", self.counts.all, Filter::All), None, cx))
            .child(self.nav_row(
                Nav::new("nav-fav", Ico::Star, "Favorites", self.counts.favorites, Filter::Favorites),
                None,
                cx,
            ))
            .child(gap());
        for kind in ItemKind::ALL {
            let f = Filter::Kind(kind);
            let id = format!("nav-kind-{}", kind.code());
            nav = nav.child(self.nav_row(
                Nav::new(id, kind_icon(kind), kind.plural(), self.counts.kind(kind), f),
                None,
                cx,
            ));
        }
        let (dots, muted, mono) = {
            let theme = cx.theme();
            let dots = crate::theme::dots(cx);
            (dots, theme.muted_foreground, theme.mono_font_family.clone())
        };
        let section = move |title: &'static str| {
            h_flex().h(px(26.)).mt_3().px_2().text_xs().font_family(mono.clone()).text_color(muted).child(title)
        };
        let new_folder = btn("new-folder")
            .ghost()
            .xsmall()
            .icon(icon(Ico::Plus))
            .tooltip("New folder")
            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.open_folder_dialog(None, window, cx)));
        nav = nav.child(section("Folders").justify_between().child(new_folder));
        for i in 0..folder_count {
            let (fid, fname) = {
                let folder = &self.session.vault.folders[i];
                (folder.id.clone(), folder.name.clone())
            };
            let count = self.counts.folders.get(&fid).copied().unwrap_or(0);
            let f = Filter::Folder(Some(fid.clone()));
            let (edit_id, edit_name) = (fid.clone(), fname.clone());
            let edit = btn(SharedString::from(format!("edit-folder-{fid}")))
                .ghost()
                .xsmall()
                .icon(icon(Ico::Pencil))
                .tooltip("Edit folder")
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.open_folder_dialog(Some((edit_id.clone(), edit_name.clone())), window, cx)
                }))
                .into_any_element();
            let id = format!("nav-folder-{fid}");
            let lead = Lead::Dot(dots[i % dots.len()]);
            nav = nav.child(self.nav_row(Nav::new(id, lead, fname, count, f), Some(edit), cx));
        }
        if unfiled > 0 && folder_count > 0 {
            nav = nav.child(self.nav_row(
                Nav::new("nav-nofolder", Lead::Ring, "No folder", unfiled, Filter::Folder(None)),
                None,
                cx,
            ));
        }
        if col_count > 0 {
            nav = nav.child(section("Collections"));
            for i in 0..col_count {
                let (cid, label) = {
                    let col = &self.session.vault.collections[i];
                    let label = if multi_org {
                        let org = self.session.vault.org_name(&col.org_id).unwrap_or("");
                        format!("{org} / {}", col.name)
                    } else {
                        col.name.clone()
                    };
                    (col.id.clone(), label)
                };
                let count = self.counts.collections.get(&cid).copied().unwrap_or(0);
                let f = Filter::Collection(cid.clone());
                let id = format!("nav-col-{cid}");
                nav = nav.child(self.nav_row(Nav::new(id, Lead::Dot(dots[i % dots.len()]), label, count, f), None, cx));
            }
        }
        nav = nav.child(gap());
        nav = nav.child(self.nav_row(
            Nav::new("nav-sends", Ico::Send, "Send", self.session.vault.sends.len(), Filter::Sends),
            None,
            cx,
        ));
        nav = nav.child(gap());
        let archived = self.counts.archive;
        if self.session.vault.supports_archive || archived > 0 {
            nav = nav.child(self.nav_row(
                Nav::new("nav-archive", Ico::Archive, "Archive", archived, Filter::Archive),
                None,
                cx,
            ));
        }
        nav = nav.child(self.nav_row(
            Nav::new("nav-trash", Ico::Trash, "Trash", self.counts.trash, Filter::Trash),
            None,
            cx,
        ));

        let theme = cx.theme();
        let (sync_color, sync_tip): (Hsla, SharedString) =
            match (self.syncing, &self.sync_error, &self.session.account.last_sync) {
                (true, _, _) => (theme.warning, "Syncing…".into()),
                (false, Some(err), _) => (theme.danger, format!("Sync failed: {err} Click to retry.").into()),
                (false, None, Some(ts)) => (theme.success, format!("Synced {}. Sync now (F5)", time_ago(ts)).into()),
                (false, None, None) => (theme.muted_foreground, "Sync now (F5)".into()),
            };
        let settings_open = self.settings.is_some();
        let update_ready = crate::updater::entity(cx).read(cx).available().is_some();
        let sync_icon = icon(Ico::RefreshCw).size(px(15.)).text_color(sync_color);
        let sync_icon: AnyElement = if self.syncing {
            sync_icon
                .with_animation("sync-spin", Animation::new(Duration::from_millis(900)).repeat(), |icon, delta| {
                    icon.transform(Transformation::rotate(percentage(delta)))
                })
                .into_any_element()
        } else {
            sync_icon.into_any_element()
        };

        v_flex()
            .w(px(SIDEBAR_W))
            .h_full()
            .flex_none()
            .bg(theme.sidebar)
            .border_r_1()
            .border_color(theme.sidebar_border)
            .child(
                h_flex().px_2().h(px(60.)).flex_none().border_b_1().border_color(theme.sidebar_border).child(
                    accounts::switcher(
                        btn("account-switcher")
                            .ghost()
                            .w(px(SIDEBAR_W - 16.))
                            .tooltip(accounts::host(&self.session.account.server_url))
                            .child(
                                accounts::trigger_label(self.session.account.email.clone(), cx)
                                    .text_sm()
                                    .text_color(theme.muted_foreground),
                            ),
                        self.app.clone(),
                    ),
                ),
            )
            .child(div().id("sidebar-scroll").flex_1().overflow_y_scroll().px_2().py_2().child(nav))
            .child(
                h_flex()
                    .px_2()
                    .h(px(48.))
                    .flex_none()
                    .border_t_1()
                    .border_color(theme.sidebar_border)
                    .gap_1()
                    .child(
                        div()
                            .id("sync")
                            .size(px(28.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(theme.radius)
                            .cursor_pointer()
                            .hover(|s| s.bg(theme.list_hover))
                            .tooltip(move |window, cx| Tooltip::new(sync_tip.clone()).build(window, cx))
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, window, cx| this.sync_now(&SyncNow, window, cx)),
                            )
                            .child(sync_icon),
                    )
                    .child(
                        btn("generator")
                            .ghost()
                            .small()
                            .icon(icon(Ico::WandSparkles))
                            .tooltip(format!("Generator ({})", crate::platform::shortcut("G")))
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.open_generator(window, cx))),
                    )
                    .child(
                        div()
                            .relative()
                            .child(
                                btn("settings")
                                    .ghost()
                                    .small()
                                    .icon(icon(Ico::Settings).when(settings_open, |i| i.text_color(theme.primary)))
                                    .tooltip(match (settings_open, update_ready) {
                                        (true, _) => "Close settings",
                                        (false, true) => "Settings: an update is available",
                                        (false, false) => "Settings",
                                    })
                                    .on_click(
                                        cx.listener(|this, _: &ClickEvent, window, cx| this.open_settings(window, cx)),
                                    ),
                            )
                            .when(update_ready, |el| {
                                el.child(
                                    div()
                                        .absolute()
                                        .top(px(3.))
                                        .right(px(3.))
                                        .size(px(7.))
                                        .rounded_full()
                                        .bg(theme.primary),
                                )
                            }),
                    )
                    .child(div().flex_1())
                    .child(
                        btn("lock")
                            .ghost()
                            .small()
                            .icon(icon(Ico::Lock))
                            .tooltip(format!("Lock ({})", crate::platform::shortcut("L")))
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.lock(window, cx))),
                    ),
            )
    }

    // MARK: list

    fn render_list(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let count = self.visible.len();

        let body: AnyElement =
            if count == 0 {
                let message: SharedString = if !self.query.is_empty() {
                    format!("No items match “{}”.", self.query).into()
                } else if self.filter == Filter::Trash {
                    "Trash is empty.".into()
                } else if self.filter == Filter::Archive {
                    "Nothing is archived. Archive items you want to keep but rarely use.".into()
                } else {
                    "Nothing here yet.".into()
                };
                v_flex()
                    .flex_1()
                    .items_center()
                    .justify_center()
                    .gap_3()
                    .px_6()
                    .text_sm()
                    .text_center()
                    .text_color(theme.muted_foreground)
                    .child(message)
                    .when(self.query.is_empty() && !matches!(self.filter, Filter::Trash | Filter::Archive), |el| {
                        el.child(btn("empty-new").ghost().small().icon(icon(Ico::Plus)).label("New item").on_click(
                            cx.listener(|this, _: &ClickEvent, window, cx| this.new_item(&NewItem, window, cx)),
                        ))
                    })
                    .into_any_element()
            } else {
                uniform_list(
                    "items",
                    count,
                    cx.processor(|this, range: Range<usize>, _window, cx| this.render_rows(range, cx)),
                )
                .track_scroll(&self.list_scroll)
                .flex_1()
                .into_any_element()
            };

        v_flex()
            .w(px(LIST_W))
            .h_full()
            .flex_none()
            .border_r_1()
            .border_color(theme.border)
            .child(
                h_flex()
                    .px_3()
                    .h(px(60.))
                    .gap_2()
                    .child(
                        div().flex_1().child(
                            field(&self.search, cx)
                                .aria_label("Search")
                                .prefix(field_icon(Ico::Search, cx))
                                .when(self.query.is_empty(), |f| {
                                    f.suffix(keycap(if cfg!(target_os = "macos") { "⌘F" } else { "Ctrl F" }, cx))
                                })
                                .cleanable(true),
                        ),
                    )
                    .child(
                        btn("new")
                            .primary()
                            .icon(icon(Ico::Plus))
                            .tooltip(format!("New item ({})", crate::platform::shortcut("N")))
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, window, cx| this.new_item(&NewItem, window, cx)),
                            ),
                    ),
            )
            .child(body)
    }
    fn favicon(&self, item: &VaultItem, cx: &mut Context<Self>) -> Option<PathBuf> {
        if !state::settings(cx).show_icons {
            return None;
        }
        let host = icons::item_icon_host(item)?;
        self.icons.update(cx, |loader, cx| loader.get(&host, cx))
    }

    fn render_rows(&mut self, range: Range<usize>, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme().clone();
        range
            .filter_map(|ix| {
                let item = &self.session.vault.items[*self.visible.get(ix)?];
                let favicon = self.favicon(item, cx);
                let id = item.id.clone();
                let active = if self.marked.is_empty() {
                    self.selected.as_deref() == Some(item.id.as_str())
                } else {
                    self.marked.contains(&item.id)
                };
                let subtitle = item.subtitle();
                Some(
                    div()
                        .w_full()
                        .px_2()
                        .child(
                            selectable(h_flex().id(SharedString::from(format!("row-{}", item.id))), active, cx)
                                .w_full()
                                .h(px(ROW_H))
                                .px_2()
                                .gap_3()
                                .child(
                                    div()
                                        .size(px(32.))
                                        .flex_none()
                                        .rounded(px(8.))
                                        .bg(if active { theme.primary.opacity(0.18) } else { theme.secondary })
                                        .flex()
                                        .items_center()
                                        .justify_center()
                                        .child(item_avatar(
                                            item.kind,
                                            favicon,
                                            16.,
                                            if active { theme.primary } else { theme.muted_foreground },
                                        )),
                                )
                                .child(
                                    v_flex()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .child(
                                            h_flex()
                                                .gap_1()
                                                .child(
                                                    div().text_sm().font_medium().truncate().child(item.name.clone()),
                                                )
                                                .when(item.favorite, |el| {
                                                    el.child(
                                                        icon(Ico::StarFill).size(px(11.)).text_color(theme.primary),
                                                    )
                                                })
                                                .when(item.org_id.is_some(), |el| {
                                                    el.child(
                                                        icon(Ico::Inbox)
                                                            .size(px(11.))
                                                            .text_color(theme.muted_foreground),
                                                    )
                                                }),
                                        )
                                        .when(!subtitle.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .truncate()
                                                    .child(subtitle),
                                            )
                                        }),
                                )
                                .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| {
                                    this.click_row(id.clone(), ev.modifiers(), window, cx)
                                })),
                        )
                        .into_any_element(),
                )
            })
            .collect()
    }

    // MARK: detail

    fn field_row(&self, item: &VaultItem, field: DetailField, cx: &mut Context<Self>) -> AnyElement {
        let DetailField { key, label, value, secret, mono, lead } = field;
        let theme = cx.theme();
        let revealed = self.revealed.contains(&key);
        let shown = if secret && !revealed { masked(&value) } else { value.clone() };
        let can_copy = !(secret && !item.view_password);
        let (reveal_id, copy_id, leak_id) = (item.id.clone(), item.id.clone(), item.id.clone());
        let (reveal_key, copy_label, copy_value_owned) = (key.clone(), label.to_string(), value.clone());
        let shortcut = match (item.kind, key.as_str()) {
            (_, "username") => format!(" ({})", crate::platform::shortcut("U")),
            (ItemKind::Login, "password") => format!(" ({})", crate::platform::shortcut("P")),
            _ => String::new(),
        };
        let leak_checkable = item.kind == ItemKind::Login && key == "password" && item.view_password;
        let checking = self.leak_check.as_deref() == Some(item.id.as_str());

        let value_el = div()
            .flex_1()
            .min_w_0()
            .text_sm()
            .when(mono || secret, |el| el.font_family(mono_font(cx)))
            .when(secret && !revealed, |el| el.text_color(theme.muted_foreground))
            .child(shown);
        let actions = h_flex()
            .gap_0p5()
            .flex_none()
            .when(secret && item.view_password, |el| {
                el.child(
                    btn(SharedString::from(format!("reveal-{key}")))
                        .ghost()
                        .xsmall()
                        .icon(icon(if revealed { Ico::EyeOff } else { Ico::Eye }))
                        .tooltip(if revealed { "Hide" } else { "Show" })
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.guarded(&reveal_id, Guarded::Reveal(reveal_key.clone()), window, cx)
                        })),
                )
            })
            .when(leak_checkable, |el| {
                el.child(
                    btn("check-leaks")
                        .ghost()
                        .xsmall()
                        .icon(icon(Ico::ShieldQuestionMark))
                        .tooltip("Check if this password leaked")
                        .loading(checking)
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.guarded(&leak_id, Guarded::CheckLeaks, window, cx)
                        })),
                )
            })
            .when(can_copy, |el| {
                el.child(
                    btn(SharedString::from(format!("copy-{key}")))
                        .ghost()
                        .xsmall()
                        .icon(icon(Ico::Copy))
                        .tooltip(format!("Copy {}{shortcut}", copy_label.to_lowercase()))
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            if secret {
                                let action =
                                    Guarded::Copy { label: copy_label.clone(), value: copy_value_owned.clone() };
                                this.guarded(&copy_id, action, window, cx);
                            } else {
                                copy_value(&copy_label, &copy_value_owned, false, window, cx);
                            }
                        })),
                )
            });

        match lead {
            Some(ico) => h_flex()
                .px_4()
                .py_2p5()
                .gap_3()
                .items_start()
                .child(
                    div()
                        .id(SharedString::from(format!("lead-{key}")))
                        .pt_0p5()
                        .child(field_icon(ico, cx))
                        .tooltip(move |window, cx| Tooltip::new(label.clone()).build(window, cx)),
                )
                .child(value_el)
                .child(actions)
                .into_any_element(),
            None => v_flex()
                .px_4()
                .py_2p5()
                .gap_0p5()
                .child(div().text_xs().text_color(theme.muted_foreground).child(label))
                .child(h_flex().gap_2().items_start().child(value_el).child(actions))
                .into_any_element(),
        }
    }

    fn group(children: Vec<AnyElement>, cx: &App) -> Option<AnyElement> {
        if children.is_empty() {
            return None;
        }
        let theme = cx.theme();
        let mut el = v_flex().rounded(theme.radius_lg).bg(theme.popover).border_1().border_color(theme.border);
        for (i, child) in children.into_iter().enumerate() {
            el = el.child(div().when(i > 0, |d| d.border_t_1().border_color(theme.border)).child(child));
        }
        Some(el.into_any_element())
    }

    fn render_totp(&self, item: &VaultItem, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let secret = item.value("totp").to_string();
        let lead = div()
            .id("lead-totp")
            .child(field_icon(Ico::Timer, cx))
            .tooltip(|window, cx| Tooltip::new("Verification code").build(window, cx));
        if item.reprompt && !self.reprompt_passed.contains(&item.id) {
            let (reveal_id, copy_id) = (item.id.clone(), item.id.clone());
            return h_flex()
                .px_4()
                .py_2p5()
                .gap_3()
                .child(lead)
                .child(
                    div()
                        .flex_1()
                        .text_lg()
                        .font_family(mono_font(cx))
                        .text_color(theme.muted_foreground)
                        .child("••• •••"),
                )
                .child(btn("reveal-totp").ghost().xsmall().icon(icon(Ico::Eye)).tooltip("Show").on_click(cx.listener(
                    move |this, _: &ClickEvent, window, cx| {
                        this.guarded(&reveal_id, Guarded::Reveal("totp".into()), window, cx)
                    },
                )))
                .child(
                    btn("copy-totp")
                        .ghost()
                        .xsmall()
                        .icon(icon(Ico::Copy))
                        .tooltip(format!("Copy verification code ({})", crate::platform::shortcut("T")))
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.guarded(&copy_id, Guarded::CopyTotp, window, cx)
                        })),
                )
                .into_any_element();
        }
        match totp::generate_now(&secret) {
            Ok(code) => {
                let fraction = code.remaining as f32 / code.period as f32;
                let urgent = code.remaining <= 5;
                let copy_id = item.id.clone();
                h_flex()
                    .px_4()
                    .py_2p5()
                    .gap_3()
                    .child(lead)
                    .child(div().text_lg().font_family(mono_font(cx)).font_medium().child(group_code(&code.code)))
                    .child(div().w(px(48.)).h(px(3.)).rounded_full().bg(theme.secondary).child(
                        div().h_full().rounded_full().w(relative(fraction)).bg(if urgent {
                            theme.danger
                        } else {
                            theme.primary
                        }),
                    ))
                    .child(
                        div()
                            .flex_1()
                            .text_xs()
                            .text_color(if urgent { theme.danger } else { theme.muted_foreground })
                            .child(format!("{}s", code.remaining)),
                    )
                    .child(
                        btn("copy-totp")
                            .ghost()
                            .xsmall()
                            .icon(icon(Ico::Copy))
                            .tooltip(format!("Copy verification code ({})", crate::platform::shortcut("T")))
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.guarded(&copy_id, Guarded::CopyTotp, window, cx)
                            })),
                    )
                    .into_any_element()
            }
            Err(e) => h_flex()
                .px_4()
                .py_2p5()
                .gap_3()
                .child(lead)
                .child(div().text_sm().text_color(theme.danger).child(e.to_string()))
                .into_any_element(),
        }
    }

    fn render_detail(&mut self, item: VaultItem, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let favicon = self.favicon(&item, cx);
        let mut groups: Vec<AnyElement> = Vec::new();

        let mut primary = Vec::new();
        for spec in item.kind.fields() {
            let value = item.value(spec.key).to_string();
            if value.is_empty() || spec.key == "totp" {
                continue;
            }
            let lead = match (item.kind, spec.key) {
                (ItemKind::Login, "username") => Some(Ico::User),
                (ItemKind::Login, "password") => Some(Ico::KeyRound),
                _ => None,
            };
            let field = DetailField {
                key: spec.key.to_string(),
                label: spec.label.into(),
                value,
                secret: spec.secret,
                mono: spec.multiline,
                lead,
            };
            primary.push(self.field_row(&item, field, cx));
            if item.kind == ItemKind::Login && spec.key == "password" {
                primary.extend(self.leak_row(&item, cx));
            }
        }
        if item.view_password && !item.value("totp").is_empty() {
            primary.push(self.render_totp(&item, cx));
        }
        groups.extend(Self::group(primary, cx));

        let uris: Vec<AnyElement> = item
            .uris
            .iter()
            .enumerate()
            .filter(|(_, u)| !u.uri.is_empty())
            .map(|(i, u)| {
                let (uri_copy, uri_open) = (u.uri.clone(), launch_url(&u.uri));
                let link = div()
                    .id(SharedString::from(format!("uri-{i}")))
                    .flex_1()
                    .min_w_0()
                    .text_sm()
                    .truncate()
                    .child(u.uri.clone())
                    .when_some(uri_open, |el, url| {
                        el.cursor_pointer()
                            .hover(|s| s.text_color(theme.primary))
                            .tooltip(|window, cx| Tooltip::new("Open in browser").build(window, cx))
                            .on_click(move |_, _, cx| cx.open_url(&url))
                    });
                h_flex()
                    .px_4()
                    .py_2p5()
                    .gap_3()
                    .child(field_icon(Ico::Globe, cx))
                    .child(link)
                    .child(
                        btn(SharedString::from(format!("copy-uri-{i}")))
                            .ghost()
                            .xsmall()
                            .icon(icon(Ico::Copy))
                            .tooltip("Copy website")
                            .on_click(move |_, window, cx| copy_value("Website", &uri_copy, false, window, cx)),
                    )
                    .into_any_element()
            })
            .collect();
        groups.extend(Self::group(uris, cx));

        let custom: Vec<AnyElement> = item
            .fields
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let label: SharedString = if f.name.is_empty() { "Custom field".into() } else { f.name.clone().into() };
                let value =
                    if f.kind == CustomFieldKind::Linked { "Linked field".to_string() } else { f.value.clone() };
                let secret = f.kind == CustomFieldKind::Hidden;
                let field = DetailField { key: format!("field-{i}"), label, value, secret, mono: false, lead: None };
                self.field_row(&item, field, cx)
            })
            .collect();
        groups.extend(Self::group(custom, cx));

        if !item.notes.is_empty() {
            let field = DetailField {
                key: "notes".into(),
                label: "Notes".into(),
                value: item.notes.clone(),
                secret: false,
                mono: false,
                lead: Some(Ico::StickyNote),
            };
            let note = self.field_row(&item, field, cx);
            groups.extend(Self::group(vec![note], cx));
        }

        let can_change_files = item.editable && !item.deleted && !item.decrypt_failed;
        let files: Vec<AnyElement> = item
            .attachments
            .iter()
            .map(|a| {
                let busy = self.file_jobs.contains(&a.id);
                let (dl_item, dl_id) = (item.id.clone(), a.id.clone());
                let (del_item, del_id, del_name) = (item.id.clone(), a.id.clone(), a.file_name.clone());
                h_flex()
                    .px_4()
                    .py_2()
                    .gap_3()
                    .child(field_icon(Ico::File, cx))
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(div().text_sm().truncate().child(a.file_name.clone()))
                            .child(div().text_xs().text_color(theme.muted_foreground).child(format_size(a.size))),
                    )
                    .child(
                        btn(SharedString::from(format!("download-{}", a.id)))
                            .ghost()
                            .xsmall()
                            .icon(icon(Ico::Download))
                            .tooltip("Download")
                            .loading(busy)
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.guarded(&dl_item, Guarded::Download(dl_id.clone()), window, cx)
                            })),
                    )
                    .when(can_change_files, |el| {
                        el.child(
                            btn(SharedString::from(format!("delete-file-{}", a.id)))
                                .ghost()
                                .xsmall()
                                .icon(icon(Ico::Trash))
                                .tooltip("Delete attachment")
                                .disabled(busy)
                                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                    this.confirm_delete_attachment(
                                        del_item.clone(),
                                        del_id.clone(),
                                        del_name.clone(),
                                        window,
                                        cx,
                                    )
                                })),
                        )
                    })
                    .into_any_element()
            })
            .collect();
        groups.extend(Self::group(files, cx));

        let history: Vec<AnyElement> = item
            .password_history
            .iter()
            .enumerate()
            .map(|(i, h)| {
                let label: SharedString = if h.last_used.is_empty() {
                    "Previous password".into()
                } else {
                    format!("Used until {}", format_date(&h.last_used)).into()
                };
                let field = DetailField {
                    key: format!("history-{i}"),
                    label,
                    value: h.password.clone(),
                    secret: true,
                    mono: true,
                    lead: None,
                };
                self.field_row(&item, field, cx)
            })
            .collect();
        groups.extend(Self::group(history, cx));

        let mut meta: Vec<String> = Vec::new();
        if !item.revision_date.is_empty() {
            meta.push(format!("Updated {}", format_date(&item.revision_date)));
        }
        if item.passkey_count > 0 {
            meta.push("Has a passkey".into());
        }
        if let Some(date) = &item.archived_date {
            meta.push(format!("Archived {}", format_date(date)));
        }

        let folder_dot = match (&item.org_id, &item.folder_id) {
            (None, Some(folder)) => self.folder_color(folder, cx),
            _ => None,
        };
        let location: Option<String> = match (&item.org_id, &item.folder_id) {
            (Some(org), _) => self.session.vault.org_name(org).map(String::from),
            (None, Some(folder)) => self.session.vault.folder_name(folder).map(String::from),
            _ => None,
        };

        let id = item.id.clone();
        let actions = if item.deleted {
            let (restore_id, delete_id, delete_name) = (id.clone(), id.clone(), item.name.clone());
            h_flex()
                .gap_2()
                .child(
                    btn("restore")
                        .ghost()
                        .small()
                        .icon(icon(Ico::ArchiveRestore))
                        .label("Restore")
                        .disabled(!item.editable)
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.restore(restore_id.clone(), window, cx)
                        })),
                )
                .child(
                    btn("delete-forever").danger().small().label("Delete forever").disabled(!item.editable).on_click(
                        cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.confirm_delete_forever(delete_id.clone(), delete_name.clone(), window, cx)
                        }),
                    ),
                )
        } else {
            let (fav_id, edit_id, trash_id) = (id.clone(), id.clone(), id.clone());
            let (clone_id, archive_id, attach_id, org_id) = (id.clone(), id.clone(), id.clone(), id.clone());
            let uploading = self.file_jobs.contains(&item.id);
            let archived = item.is_archived();
            let can_archive = self.session.vault.supports_archive || archived;
            let can_organize = item.editable
                && !item.decrypt_failed
                && (item.org_id.is_some() || !self.session.vault.item_owners().is_empty());
            h_flex()
                .gap_1()
                .child(
                    btn("favorite")
                        .ghost()
                        .small()
                        .icon(
                            icon(if item.favorite { Ico::StarFill } else { Ico::Star })
                                .when(item.favorite, |i| i.text_color(theme.primary)),
                        )
                        .tooltip(if item.favorite { "Remove from favorites" } else { "Add to favorites" })
                        .disabled(!item.editable || item.decrypt_failed)
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.toggle_favorite(fav_id.clone(), window, cx)
                        })),
                )
                .child(
                    btn("clone")
                        .ghost()
                        .small()
                        .icon(icon(Ico::CopyPlus))
                        .tooltip("Clone")
                        .disabled(item.decrypt_failed || !item.view_password)
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.guarded(&clone_id, Guarded::Clone, window, cx)
                        })),
                )
                .when(can_organize, |el| {
                    el.child(
                        btn("organize")
                            .ghost()
                            .small()
                            .icon(icon(Ico::Building2))
                            .tooltip(if item.org_id.is_some() { "Collections" } else { "Move to an organization" })
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.open_assign(vec![org_id.clone()], window, cx)
                            })),
                    )
                })
                .when(can_archive, |el| {
                    el.child(
                        btn("archive")
                            .ghost()
                            .small()
                            .icon(icon(if archived { Ico::ArchiveRestore } else { Ico::Archive }))
                            .tooltip(if archived { "Move out of the archive" } else { "Archive" })
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.set_archived(archive_id.clone(), !archived, window, cx)
                            })),
                    )
                })
                .when(can_change_files, |el| {
                    el.child(
                        btn("attach")
                            .ghost()
                            .small()
                            .icon(icon(Ico::Paperclip))
                            .tooltip(if uploading { "Uploading…" } else { "Attach a file" })
                            .loading(uploading)
                            .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                this.attach_file(attach_id.clone(), window, cx)
                            })),
                    )
                })
                .child(
                    btn("trash")
                        .ghost()
                        .small()
                        .icon(icon(Ico::Trash))
                        .tooltip("Move to trash")
                        .disabled(!item.editable)
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.move_to_trash(trash_id.clone(), window, cx)
                        })),
                )
                .child(
                    btn("edit")
                        .ghost()
                        .small()
                        .icon(icon(Ico::Pencil))
                        .label("Edit")
                        .disabled(!item.editable || item.decrypt_failed)
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.guarded(&edit_id, Guarded::Edit, window, cx)
                        })),
                )
        };
        let protected = item.reprompt && !self.reprompt_passed.contains(&item.id);

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .px_6()
                    .h(px(72.))
                    .gap_3()
                    .flex_none()
                    .child(
                        div()
                            .size(px(40.))
                            .flex_none()
                            .rounded(px(10.))
                            .bg(theme.secondary)
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(item_avatar(item.kind, favicon, 20., theme.muted_foreground)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .child(div().text_lg().font_semibold().truncate().child(item.name.clone()))
                                    .when(protected, |el| {
                                        el.child(div().id("protected").child(field_icon(Ico::ShieldCheck, cx)).tooltip(
                                            |window, cx| {
                                                Tooltip::new("Asks for your master password before showing secrets")
                                                    .build(window, cx)
                                            },
                                        ))
                                    }),
                            )
                            .when_some(location, |el, loc| {
                                el.child(
                                    h_flex()
                                        .gap_1p5()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .when_some(folder_dot, |row, color| {
                                            row.child(div().size(px(6.)).rounded_full().bg(color))
                                        })
                                        .child(loc),
                                )
                            }),
                    )
                    .child(actions),
            )
            .child(
                div().id("detail-scroll").flex_1().overflow_y_scroll().child(
                    v_flex()
                        .px_6()
                        .pt_2()
                        .pb_6()
                        .gap_3()
                        .max_w(px(760.))
                        .when(item.decrypt_failed, |el| {
                            el.child(error_text(
                                "Some fields could not be decrypted, so editing is turned off for this item.",
                                cx,
                            ))
                        })
                        .children(groups)
                        .when(!meta.is_empty(), |el| {
                            el.child(
                                v_flex()
                                    .pt_1()
                                    .px_1()
                                    .gap_0p5()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .children(meta),
                            )
                        }),
                ),
            )
    }

    fn render_empty_detail(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let empty = self.session.vault.items.iter().all(|i| i.deleted || i.is_archived());
        v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap_4()
            .child(icon(Ico::Vault).size(px(48.)).text_color(theme.secondary))
            .when(empty, |el| {
                el.child(
                    btn("first-item")
                        .primary()
                        .icon(icon(Ico::Plus))
                        .label("New item")
                        .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.new_item(&NewItem, window, cx))),
                )
            })
    }
}
impl Focusable for VaultView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for VaultView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let root = h_flex()
            .size_full()
            .track_focus(&self.focus)
            .key_context("VaultView")
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                if this.settings.is_none() {
                    this.search.update(cx, |s, cx| s.focus(window, cx));
                }
            }))
            .on_action(cx.listener(Self::new_item))
            .on_action(cx.listener(Self::sync_now))
            .on_action(cx.listener(Self::copy_username))
            .on_action(cx.listener(Self::copy_password))
            .on_action(cx.listener(Self::copy_totp))
            .on_action(cx.listener(|this, _: &OpenGenerator, window, cx| this.open_generator(window, cx)));

        if let Some(page) = self.settings.clone() {
            return root.child(div().flex_1().h_full().min_w_0().child(page));
        }
        let root = root.child(self.render_sidebar(cx));
        if self.filter == Filter::Sends {
            let pane = self.render_send_pane(cx);
            return root.child(self.render_send_list(cx)).child(div().flex_1().h_full().min_w_0().child(pane));
        }

        let detail: AnyElement = if let Some(panel) = &self.assign {
            panel.clone().into_any_element()
        } else if let Some(editor) = &self.editor {
            editor.clone().into_any_element()
        } else if self.marked.len() > 1 {
            self.render_bulk(cx)
        } else if let Some(item) = self.selected_item().cloned() {
            self.render_detail(item, cx).into_any_element()
        } else {
            self.render_empty_detail(cx).into_any_element()
        };
        root.child(self.render_list(cx)).child(div().flex_1().h_full().min_w_0().child(detail))
    }
}

#[cfg(test)]
mod tests {
    use super::group_thousands;

    #[test]
    fn groups_thousands() {
        assert_eq!(group_thousands(7), "7");
        assert_eq!(group_thousands(1000), "1,000");
        assert_eq!(group_thousands(9_659_365), "9,659,365");
    }
}
