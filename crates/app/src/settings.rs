use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gpui_kit::component::button::{ButtonVariant, ButtonVariants};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::InputState;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, StyledExt, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::api::{ApiClient, Header, ServerInfo};
use vault_desk_core::quick_unlock::MIN_PIN_LENGTH;
use vault_desk_core::store::ThemePreference;
use vault_desk_core::transfer::ExportFormat;

use crate::platform;
use crate::ui::{
    Ico, btn, count, dialog_title, error_text, field, field_icon, icon, selectable, time_ago, vaultwarden_mark,
};
use crate::updater::{self, UpdateStatus, Updater};
use crate::{quick_unlock, state, theme};
use zeroize::Zeroizing;

mod account;
mod autotype;
mod passkeys;
mod ssh;

pub use account::{DevicesUi, PasswordUi};

gpui_kit::actions!(settings_page, [CloseSettings]);

pub fn init(cx: &mut App) {
    cx.bind_keys([KeyBinding::new("escape", CloseSettings, Some("SettingsPage"))]);
}

const CF_ID: &str = "CF-Access-Client-Id";
const CF_SECRET: &str = "CF-Access-Client-Secret";

const LOCK_CHOICES: [(u32, &str); 6] =
    [(1, "1 min"), (5, "5 min"), (15, "15 min"), (30, "30 min"), (60, "1 hour"), (0, "Never")];
const CLIPBOARD_CHOICES: [(u32, &str); 5] = [(10, "10 s"), (30, "30 s"), (60, "1 min"), (120, "2 min"), (0, "Never")];
const THEME_CHOICES: [(ThemePreference, &str); 3] =
    [(ThemePreference::System, "System"), (ThemePreference::Light, "Light"), (ThemePreference::Dark, "Dark")];

const FORMAT_CHOICES: [(ExportFormat, &str); 3] =
    [(ExportFormat::EncryptedJson, "Encrypted JSON"), (ExportFormat::Json, "JSON"), (ExportFormat::Csv, "CSV")];

pub enum SettingsEvent {
    Close,
    Logout,
    SyncNow,
    SaveConnection(Vec<Header>),
    Export {
        source: Option<String>,
        format: ExportFormat,
        file_password: Option<Zeroizing<String>>,
        master_password: Zeroizing<String>,
    },
    ImportPick,
    ImportPassword(Zeroizing<String>),
    ImportConfirm,
    ImportCancel,
    EnablePin {
        pin: Zeroizing<String>,
        ask_on_start: bool,
    },
    DisablePin,
    EnableHello,
    DisableHello,
    ChangePassword {
        current: Zeroizing<String>,
        new: Zeroizing<String>,
        hint: String,
    },
    LoadDevices,
}

#[derive(Clone, PartialEq)]
pub enum ExportUi {
    Closed,
    Open,
    Working,
    Done(SharedString),
    Error(SharedString),
}

#[derive(Clone, PartialEq)]
pub enum ImportUi {
    Idle,
    Reading,
    NeedsPassword(Option<SharedString>),
    Ready { source: &'static str, items: usize, folders: usize, skipped: usize },
    Importing,
    Done(SharedString),
    Error(SharedString),
}

pub struct SettingsPage {
    email: String,
    server: String,
    last_sync: Option<String>,
    cf_id: Entity<InputState>,
    cf_secret: Entity<InputState>,
    autostart: bool,
    connection_saved: bool,
    server_info: Option<ServerInfo>,
    error: Option<SharedString>,
    focus: FocusHandle,
    export_ui: ExportUi,
    export_sources: Vec<(Option<String>, SharedString)>,
    export_source: usize,
    export_format: ExportFormat,
    export_password: Entity<InputState>,
    export_confirm: Entity<InputState>,
    master_password: Entity<InputState>,
    import_ui: ImportUi,
    import_password: Entity<InputState>,
    updater: Entity<Updater>,
    pin: Option<bool>,
    hello: bool,
    hello_busy: bool,
    passkey_provider: Option<Result<crate::passkey_pipe::ProviderState, String>>,
    passkey_busy: bool,
    passkey_gen: u64,
    password: account::PasswordInputs,
    password_ui: PasswordUi,
    devices_ui: DevicesUi,
    section: Section,
    _fetch: Task<()>,
    _updater_sub: Subscription,
    _password_sub: Subscription,
}

impl EventEmitter<SettingsEvent> for SettingsPage {}

impl Focusable for SettingsPage {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl SettingsPage {
    pub fn new(
        email: String,
        server: String,
        last_sync: Option<String>,
        api: ApiClient,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let task = cx.background_spawn(async move { api.server_info() });
        let fetch = cx.spawn(async move |this, cx| {
            if let Ok(info) = task.await {
                let _ = this.update(cx, |page, cx| {
                    page.server_info = Some(info);
                    cx.notify();
                });
            }
        });
        let headers = state::store(cx).load_headers();
        let value = |name: &str| {
            headers.iter().find(|h| h.name.eq_ignore_ascii_case(name)).map(|h| h.value.clone()).unwrap_or_default()
        };
        let (id, secret) = (value(CF_ID), value(CF_SECRET));
        let cf_id = cx.new(|cx| InputState::new(window, cx).placeholder("Client ID").default_value(id));
        let cf_secret =
            cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("Client secret").default_value(secret));
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let masked = |placeholder: &'static str, window: &mut Window, cx: &mut Context<Self>| {
            cx.new(|cx| InputState::new(window, cx).masked(true).placeholder(placeholder))
        };
        let export_password = masked("File password", window, cx);
        let export_confirm = masked("Confirm file password", window, cx);
        let master_password = masked("Master password", window, cx);
        let import_password = masked("File password", window, cx);
        let updater = updater::entity(cx);
        let updater_sub = cx.observe(&updater, |_, _, cx| cx.notify());
        let (password, password_sub) = account::PasswordInputs::new(window, cx);
        Self {
            email,
            server,
            last_sync,
            cf_id,
            cf_secret,
            autostart: platform::autostart_enabled(),
            connection_saved: false,
            server_info: None,
            error: None,
            focus,
            export_ui: ExportUi::Closed,
            export_sources: vec![(None, "My vault".into())],
            export_source: 0,
            export_format: ExportFormat::EncryptedJson,
            export_password,
            export_confirm,
            master_password,
            import_ui: ImportUi::Idle,
            import_password,
            updater,
            pin: state::store(cx).load_account().ok().flatten().and_then(|a| a.pin).map(|p| p.ask_on_start),
            hello: state::store(cx).hello_unlock().is_some(),
            hello_busy: false,
            passkey_provider: None,
            passkey_busy: false,
            passkey_gen: 0,
            password,
            password_ui: PasswordUi::Closed,
            devices_ui: DevicesUi::Idle,
            section: Section::all()[0],
            _fetch: fetch,
            _updater_sub: updater_sub,
            _password_sub: password_sub,
        }
    }

    pub fn set_export_sources(&mut self, sources: Vec<(Option<String>, SharedString)>, cx: &mut Context<Self>) {
        let current = self.export_sources.get(self.export_source).map(|(id, _)| id.clone());
        self.export_source = current.and_then(|id| sources.iter().position(|(s, _)| *s == id)).unwrap_or(0);
        self.export_sources = sources;
        cx.notify();
    }

    pub fn set_quick_unlock(&mut self, pin: Option<bool>, hello: bool, cx: &mut Context<Self>) {
        self.pin = pin;
        self.hello = hello;
        self.hello_busy = false;
        cx.notify();
    }

    pub fn set_hello_busy(&mut self, busy: bool, cx: &mut Context<Self>) {
        self.hello_busy = busy;
        cx.notify();
    }

    fn open_pin_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let input = cx.new(|cx| InputState::new(window, cx).masked(true).placeholder("PIN"));
        let first_focus = input.clone();
        let ask_on_start = Rc::new(Cell::new(true));
        let error: Rc<RefCell<Option<SharedString>>> = Rc::new(RefCell::new(None));
        let page = cx.entity().downgrade();
        let save = {
            let (input, ask_on_start, error) = (input.clone(), ask_on_start.clone(), error.clone());
            Rc::new(move |window: &mut Window, cx: &mut App| -> bool {
                let pin = Zeroizing::new(input.read(cx).value().to_string());
                if pin.chars().count() < MIN_PIN_LENGTH {
                    *error.borrow_mut() = Some(format!("Use at least {MIN_PIN_LENGTH} characters.").into());
                    window.refresh();
                    return false;
                }
                let ask_on_start = ask_on_start.get();
                let _ = page.update(cx, |_, cx| cx.emit(SettingsEvent::EnablePin { pin, ask_on_start }));
                true
            })
        };
        window.open_dialog(cx, move |dialog, _, cx| {
            let (save, on_ok) = (save.clone(), save.clone());
            let toggle = ask_on_start.clone();
            dialog
                .close_button(false)
                .title(dialog_title("Set a PIN"))
                .w(px(420.))
                .on_ok(move |_, window, cx| on_ok(window, cx))
                .child(
                    v_flex()
                        .gap_4()
                        .child(
                            div()
                                .text_sm()
                                .text_color(cx.theme().muted_foreground)
                                .child("Unlock VaultDesk with this PIN instead of your master password."),
                        )
                        .child(field(&input, cx).mask_toggle())
                        .children(error.borrow().clone().map(|e| error_text(e, cx)))
                        .child(
                            Checkbox::new("pin-ask-on-start")
                                .cursor_pointer()
                                .label("Ask for master password when VaultDesk starts")
                                .checked(ask_on_start.get())
                                .on_click(move |on: &bool, window, _| {
                                    toggle.set(*on);
                                    window.refresh();
                                }),
                        )
                        .child(
                            h_flex()
                                .justify_end()
                                .gap_2()
                                .child(btn("pin-cancel").ghost().label("Cancel").on_click(|_, window, cx| {
                                    window.close_dialog(cx);
                                }))
                                .child(btn("pin-save").primary().label("Turn on").on_click(move |_, window, cx| {
                                    if save(window, cx) {
                                        window.close_dialog(cx);
                                    }
                                })),
                        ),
                )
        });
        first_focus.update(cx, |s, cx| s.focus(window, cx));
    }

    pub fn set_last_sync(&mut self, last_sync: Option<String>, cx: &mut Context<Self>) {
        self.last_sync = last_sync;
        cx.notify();
    }

    pub fn connection_saved(&mut self, cx: &mut Context<Self>) {
        self.connection_saved = true;
        cx.notify();
    }

    fn set_autostart(&mut self, enabled: bool, cx: &mut Context<Self>) {
        let hidden = state::settings(cx).start_hidden;
        self.error =
            platform::set_autostart(enabled, hidden).err().map(|e| format!("Could not change startup: {e}").into());
        self.autostart = platform::autostart_enabled();
        cx.notify();
    }

    fn save_connection(&mut self, cx: &mut Context<Self>) {
        let id = self.cf_id.read(cx).value().trim().to_string();
        let secret = self.cf_secret.read(cx).value().trim().to_string();
        let headers = if id.is_empty() && secret.is_empty() {
            Vec::new()
        } else {
            vec![Header { name: CF_ID.into(), value: id }, Header { name: CF_SECRET.into(), value: secret }]
        };
        self.connection_saved = false;
        cx.emit(SettingsEvent::SaveConnection(headers));
    }

    fn confirm_logout(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let title = crate::accounts::logout_title(cx);
        let page = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let page = page.clone();
            alert
                .title(title.clone())
                .description("This removes the saved copy of your vault from this computer.")
                .confirm()
                .ok_text("Log out")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, _, cx| {
                    let _ = page.update(cx, |_, cx| cx.emit(SettingsEvent::Logout));
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    pub fn set_export_ui(&mut self, ui: ExportUi, window: &mut Window, cx: &mut Context<Self>) {
        if matches!(ui, ExportUi::Done(_) | ExportUi::Closed) {
            for input in [&self.export_password, &self.export_confirm, &self.master_password] {
                input.update(cx, |s, cx| s.set_value("", window, cx));
            }
        }
        self.export_ui = ui;
        cx.notify();
    }

    pub fn set_import_ui(&mut self, ui: ImportUi, window: &mut Window, cx: &mut Context<Self>) {
        self.import_password.update(cx, |s, cx| {
            s.set_value("", window, cx);
            if matches!(ui, ImportUi::NeedsPassword(_)) {
                s.focus(window, cx);
            }
        });
        self.import_ui = ui;
        cx.notify();
    }

    fn start_export(&mut self, cx: &mut Context<Self>) {
        let master = Zeroizing::new(self.master_password.read(cx).value().to_string());
        let file_password = match self.export_format {
            ExportFormat::EncryptedJson => {
                let pw = Zeroizing::new(self.export_password.read(cx).value().to_string());
                if pw.is_empty() {
                    self.export_ui = ExportUi::Error("Choose a password for the file.".into());
                    cx.notify();
                    return;
                }
                if *pw != *self.export_confirm.read(cx).value() {
                    self.export_ui = ExportUi::Error("The file passwords don't match.".into());
                    cx.notify();
                    return;
                }
                Some(pw)
            }
            _ => None,
        };
        if master.is_empty() {
            self.export_ui = ExportUi::Error("Enter your master password to export.".into());
            cx.notify();
            return;
        }
        let Some((source, _)) = self.export_sources.get(self.export_source) else { return };
        let source = source.clone();
        self.export_ui = ExportUi::Working;
        cx.notify();
        cx.emit(SettingsEvent::Export { source, format: self.export_format, file_password, master_password: master });
    }

    fn render_export(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let none = self.export_sources.is_empty();
        let open = !none && matches!(self.export_ui, ExportUi::Open | ExportUi::Working | ExportUi::Error(_));
        let personal = self.export_sources.iter().any(|(id, _)| id.is_none());
        let detail: SharedString = match &self.export_ui {
            ExportUi::Done(msg) => msg.clone(),
            _ if none => "Your organization's policy turns off exporting your vault.".into(),
            _ if !open && self.export_sources.len() > 1 && personal => {
                "Your personal items, or all items in an organization.".into()
            }
            _ if !open && !personal => {
                "All items in an organization. Your organization's policy turns off exporting your own items.".into()
            }
            _ => match self.export_sources.get(self.export_source) {
                Some((Some(_), name)) => format!("All items in {name}.").into(),
                _ => "Your personal items. Organization items are not included.".into(),
            },
        };
        let header = h_flex()
            .gap_4()
            .child(
                v_flex().flex_1().min_w_0().gap_0p5().child(div().text_sm().child("Export vault")).child(
                    div()
                        .text_xs()
                        .text_color(if matches!(self.export_ui, ExportUi::Done(_)) {
                            theme.success
                        } else {
                            theme.muted_foreground
                        })
                        .child(detail),
                ),
            )
            .child(
                btn("toggle-export")
                    .ghost()
                    .small()
                    .label(if open { "Cancel" } else { "Export…" })
                    .disabled(none || self.export_ui == ExportUi::Working)
                    .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                        let next = if open { ExportUi::Closed } else { ExportUi::Open };
                        this.set_export_ui(next, window, cx);
                    })),
            );
        if !open {
            return v_flex().px_4().py_3().child(header).into_any_element();
        }
        let picked = self.export_source;
        let sources = (self.export_sources.len() > 1).then(|| {
            h_flex().gap_1().flex_wrap().children(self.export_sources.iter().enumerate().map(|(i, (_, name))| {
                btn(SharedString::from(format!("source-{i}")))
                    .small()
                    .icon(icon(if i == 0 && self.export_sources[0].0.is_none() { Ico::Vault } else { Ico::Building2 }))
                    .label(name.clone())
                    .when(i == picked, |b| b.primary())
                    .when(i != picked, |b| b.ghost())
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.export_source = i;
                        if matches!(this.export_ui, ExportUi::Error(_)) {
                            this.export_ui = ExportUi::Open;
                        }
                        cx.notify();
                    }))
            }))
        });
        let format = self.export_format;
        let formats = h_flex().gap_1().children(FORMAT_CHOICES.iter().enumerate().map(|(i, &(value, label))| {
            let active = value == format;
            btn(SharedString::from(format!("format-{i}")))
                .small()
                .label(label)
                .when(active, |b| b.primary())
                .when(!active, |b| b.ghost())
                .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.export_format = value;
                    if matches!(this.export_ui, ExportUi::Error(_)) {
                        this.export_ui = ExportUi::Open;
                    }
                    cx.notify();
                }))
        }));
        let warning: Option<&str> = match format {
            ExportFormat::EncryptedJson => None,
            ExportFormat::Json => Some("Anyone who opens this file can read every password."),
            ExportFormat::Csv => {
                Some("Anyone who opens this file can read every password. CSV holds logins and notes only.")
            }
        };
        v_flex()
            .px_4()
            .py_3()
            .gap_3()
            .child(header)
            .children(sources)
            .child(formats)
            .when(format == ExportFormat::EncryptedJson, |el| {
                el.child(field(&self.export_password, cx).aria_label("File password").mask_toggle())
                    .child(field(&self.export_confirm, cx).aria_label("Confirm file password").mask_toggle())
            })
            .children(warning.map(|w| div().text_xs().text_color(theme.warning).child(w)))
            .child(field(&self.master_password, cx).aria_label("Master password").prefix(field_icon(Ico::Lock, cx)))
            .when_some(
                match &self.export_ui {
                    ExportUi::Error(e) => Some(e.clone()),
                    _ => None,
                },
                |el, e| el.child(error_text(e, cx)),
            )
            .child(
                h_flex().justify_end().child(
                    btn("do-export")
                        .primary()
                        .small()
                        .label("Export")
                        .loading(self.export_ui == ExportUi::Working)
                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.start_export(cx))),
                ),
            )
            .into_any_element()
    }

    fn render_import(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let busy = matches!(self.import_ui, ImportUi::Reading | ImportUi::Importing);
        let (detail, detail_color): (SharedString, Hsla) = match &self.import_ui {
            ImportUi::Reading => ("Reading the file…".into(), theme.muted_foreground),
            ImportUi::Done(msg) => (msg.clone(), theme.success),
            ImportUi::Error(msg) => (msg.clone(), theme.danger),
            _ => (
                "Exports from Bitwarden, Chrome, Edge, 1Password, LastPass, KeePass and more.".into(),
                theme.muted_foreground,
            ),
        };
        let mut body = v_flex().px_4().py_3().gap_3().child(
            h_flex()
                .gap_4()
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap_0p5()
                        .child(div().text_sm().child("Import"))
                        .child(div().text_xs().text_color(detail_color).child(detail)),
                )
                .child(
                    btn("pick-import")
                        .ghost()
                        .small()
                        .label("Choose file…")
                        .disabled(busy)
                        .on_click(cx.listener(|_, _: &ClickEvent, _, cx| cx.emit(SettingsEvent::ImportPick))),
                ),
        );
        match self.import_ui.clone() {
            ImportUi::NeedsPassword(error) => {
                body = body
                    .child(div().text_xs().text_color(theme.muted_foreground).child("This file is password protected."))
                    .child(field(&self.import_password, cx).aria_label("File password").mask_toggle())
                    .children(error.map(|e| error_text(e, cx)))
                    .child(h_flex().justify_end().child(
                        btn("import-unlock").primary().small().label("Continue").on_click(cx.listener(
                            |this, _: &ClickEvent, _, cx| {
                                let pw = Zeroizing::new(this.import_password.read(cx).value().to_string());
                                cx.emit(SettingsEvent::ImportPassword(pw));
                            },
                        )),
                    ));
            }
            ImportUi::Ready { source, items, folders, skipped } => {
                let mut summary = format!("Found {}", count(items, "item", "items"));
                if folders > 0 {
                    summary.push_str(&format!(" and {}", count(folders, "folder", "folders")));
                }
                summary.push_str(&format!(" in this {source} export."));
                if skipped > 0 {
                    summary.push_str(&format!(
                        " {} will be skipped.",
                        count(skipped, "unsupported entry", "unsupported entries")
                    ));
                }
                body = body.child(div().text_sm().child(summary)).child(
                    h_flex()
                        .justify_end()
                        .gap_2()
                        .child(btn("import-cancel").ghost().small().label("Cancel").on_click(cx.listener(
                            |this, _: &ClickEvent, window, cx| {
                                this.set_import_ui(ImportUi::Idle, window, cx);
                                cx.emit(SettingsEvent::ImportCancel);
                            },
                        )))
                        .child(
                            btn("import-go")
                                .primary()
                                .small()
                                .label(format!("Import {}", count(items, "item", "items")))
                                .disabled(items == 0)
                                .on_click(
                                    cx.listener(|_, _: &ClickEvent, _, cx| cx.emit(SettingsEvent::ImportConfirm)),
                                ),
                        ),
                );
            }
            ImportUi::Importing => {
                body = body.child(
                    h_flex().justify_end().child(btn("import-busy").primary().small().label("Importing").loading(true)),
                );
            }
            _ => {}
        }
        body.into_any_element()
    }

    fn render_about(&mut self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = cx.theme().clone();
        let status = self.updater.read(cx).status.clone();
        let (detail, color): (SharedString, Hsla) = match &status {
            UpdateStatus::Disabled => {
                ("Automatic updates are not set up for this build.".into(), theme.muted_foreground)
            }
            UpdateStatus::Idle => ("".into(), theme.muted_foreground),
            UpdateStatus::Checking => ("Checking for updates…".into(), theme.muted_foreground),
            UpdateStatus::UpToDate => ("You have the latest version.".into(), theme.muted_foreground),
            UpdateStatus::Available(r) => (format!("Version {} is available.", r.version).into(), theme.primary),
            UpdateStatus::Installing(r) => (
                format!("Downloading and verifying {}… VaultDesk restarts when it is done.", r.version).into(),
                theme.primary,
            ),
            UpdateStatus::Failed(e) => (format!("Update failed: {e}").into(), theme.danger),
        };
        let updater = self.updater.clone();
        let controls: AnyElement = match &status {
            UpdateStatus::Available(release) => {
                let page = release.page_url.clone();
                let installer = updater.clone();
                h_flex()
                    .gap_2()
                    .when(!page.is_empty(), |el| {
                        el.child(
                            btn("release-notes")
                                .ghost()
                                .small()
                                .label("Release notes")
                                .on_click(move |_, _, cx| cx.open_url(&page)),
                        )
                    })
                    .child(
                        btn("install-update")
                            .primary()
                            .small()
                            .label("Install and restart")
                            .on_click(move |_, _, cx| installer.update(cx, |u, cx| u.install(cx))),
                    )
                    .into_any_element()
            }
            UpdateStatus::Disabled => div().into_any_element(),
            _ => btn("check-update")
                .ghost()
                .small()
                .label("Check now")
                .loading(matches!(status, UpdateStatus::Checking | UpdateStatus::Installing(_)))
                .on_click(move |_, _, cx| updater.update(cx, |u, cx| u.check(cx)))
                .into_any_element(),
        };
        let version_row = h_flex()
            .px_4()
            .py_3()
            .gap_4()
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(div().text_sm().child(format!("VaultDesk {}", env!("CARGO_PKG_VERSION"))))
                    .when(!detail.is_empty(), |el| el.child(div().text_xs().text_color(color).child(detail))),
            )
            .child(controls)
            .into_any_element();
        let mut rows = vec![version_row];
        if !matches!(status, UpdateStatus::Disabled) {
            let auto = Self::toggle("auto-update", state::settings(cx).check_for_updates, false, cx, |_, v, _, cx| {
                state::update_settings(cx, |s| s.check_for_updates = v)
            });
            rows.push(row("Check for updates automatically", None, auto, cx));
        }
        let data_dir = state::root(cx).dir().to_path_buf();
        let open_folder = btn("open-data")
            .ghost()
            .small()
            .label("Open")
            .on_click(move |_, _, cx| platform::open_folder(&data_dir, cx));
        rows.push(row("Data folder", None, open_folder, cx));
        rows
    }

    fn render_server_row(&self, cx: &App) -> AnyElement {
        let theme = cx.theme();
        let (mark, name): (AnyElement, SharedString) = match &self.server_info {
            Some(info) if info.is_vaultwarden() => (
                vaultwarden_mark(18., theme.primary).into_any_element(),
                info.label().unwrap_or_else(|| "Vaultwarden".into()).into(),
            ),
            Some(info) => {
                (field_icon(Ico::Server, cx).into_any_element(), info.label().unwrap_or_else(|| "Server".into()).into())
            }
            None => (field_icon(Ico::Server, cx).into_any_element(), "Server".into()),
        };
        h_flex()
            .px_4()
            .py_3()
            .gap_3()
            .child(mark)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .gap_0p5()
                    .child(div().text_sm().child(name))
                    .child(div().text_xs().text_color(theme.muted_foreground).truncate().child(self.server.clone())),
            )
            .into_any_element()
    }

    fn toggle(
        id: &'static str,
        checked: bool,
        disabled: bool,
        cx: &mut Context<Self>,
        on_change: impl Fn(&mut Self, bool, &mut Window, &mut Context<Self>) + 'static,
    ) -> AnyElement {
        Switch::new(id)
            .checked(checked)
            .disabled(disabled)
            .when(!disabled, |s| s.cursor_pointer())
            .on_click(cx.listener(move |this, value: &bool, window, cx| {
                on_change(this, *value, window, cx);
                cx.notify();
            }))
            .into_any_element()
    }
}

fn segmented<T: Copy + PartialEq + 'static>(
    id: &'static str,
    choices: &[(T, &'static str)],
    current: T,
    cx: &mut Context<SettingsPage>,
    on_pick: fn(T, &mut Window, &mut App),
) -> AnyElement {
    h_flex()
        .gap_1()
        .flex_wrap()
        .children(choices.iter().enumerate().map(|(i, &(value, label))| {
            let active = value == current;
            btn(SharedString::from(format!("{id}-{i}")))
                .small()
                .label(label)
                .when(active, |b| b.primary())
                .when(!active, |b| b.ghost())
                .on_click(cx.listener(move |_, _: &ClickEvent, window, cx| {
                    on_pick(value, window, cx);
                    cx.notify();
                }))
        }))
        .into_any_element()
}

impl SettingsPage {
    fn render_palettes(cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let (current, dark) = theme::current(cx);
        let tiles = theme::PALETTES.iter().map(|palette| {
            let active = palette.id == current.id;
            let scheme = palette.scheme(dark);
            v_flex()
                .id(SharedString::from(format!("palette-{}", palette.id)))
                .rounded(theme.radius_lg)
                .border_1()
                .border_color(if active { theme.primary } else { theme.border })
                .when(!active, |el| el.hover(|s| s.border_color(theme.list_active_border)))
                .overflow_hidden()
                .cursor_pointer()
                .child(
                    div()
                        .relative()
                        .h(px(64.))
                        .bg(scheme.bg)
                        .child(theme::horizon(palette, dark).absolute().left_0().bottom_0().w_full().h(px(46.)))
                        .child(
                            div()
                                .absolute()
                                .top(px(10.))
                                .left(px(10.))
                                .w(px(20.))
                                .h(px(6.))
                                .rounded_full()
                                .bg(scheme.accent),
                        ),
                )
                .child(
                    div()
                        .px_2p5()
                        .py_1p5()
                        .text_xs()
                        .when(active, |d| d.text_color(theme.foreground))
                        .when(!active, |d| d.text_color(theme.muted_foreground))
                        .child(palette.name),
                )
                .on_click(cx.listener(move |_, _: &ClickEvent, window, cx| {
                    state::update_settings(cx, |s| s.palette = palette.id.into());
                    theme::apply(Some(window), cx);
                    cx.notify();
                }))
        });
        v_flex()
            .px_4()
            .py_3()
            .gap_3()
            .child(div().text_sm().child("Theme"))
            .child(div().grid().grid_cols(4).gap_3().children(tiles))
            .into_any_element()
    }
}

fn row(
    title: impl Into<SharedString>,
    detail: Option<SharedString>,
    control: impl IntoElement,
    cx: &App,
) -> AnyElement {
    let theme = cx.theme();
    h_flex()
        .px_4()
        .py_3()
        .gap_4()
        .child(
            v_flex()
                .flex_1()
                .min_w_0()
                .gap_0p5()
                .child(div().text_sm().child(title.into()))
                .children(detail.map(|d| div().text_xs().text_color(theme.muted_foreground).child(d))),
        )
        .child(div().flex_none().child(control))
        .into_any_element()
}

fn card(rows: Vec<AnyElement>, cx: &App) -> AnyElement {
    let theme = cx.theme();
    let mut card = v_flex().rounded(theme.radius_lg).bg(theme.popover).border_1().border_color(theme.border);
    for (i, r) in rows.into_iter().enumerate() {
        card = card.child(div().when(i > 0, |d| d.border_t_1().border_color(theme.border)).child(r));
    }
    card.into_any_element()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Section {
    General,
    Security,
    Appearance,
    Transfer,
    Connection,
    Account,
    Devices,
    Passkeys,
    SshAgent,
    Autotype,
    About,
}

impl Section {
    fn all() -> Vec<Section> {
        let mut all = Vec::new();
        if platform::TRAY_SUPPORTED {
            all.push(Section::General);
        }
        all.extend([Section::Security, Section::Appearance, Section::Transfer]);
        if crate::passkey_pipe::SUPPORTED {
            all.push(Section::Passkeys);
        }
        if crate::ssh_agent::SUPPORTED {
            all.push(Section::SshAgent);
        }
        if crate::autotype::SUPPORTED {
            all.push(Section::Autotype);
        }
        all.extend([Section::Connection, Section::Account, Section::Devices, Section::About]);
        all
    }

    fn label(self) -> &'static str {
        match self {
            Section::General => "General",
            Section::Security => "Security",
            Section::Appearance => "Appearance",
            Section::Transfer => "Import & export",
            Section::Connection => "Connection",
            Section::Account => "Account",
            Section::Devices => "Devices",
            Section::Passkeys => "Passkeys",
            Section::SshAgent => "SSH agent",
            Section::Autotype => "Autotype",
            Section::About => "About",
        }
    }

    fn icon(self) -> Ico {
        match self {
            Section::General => Ico::Settings,
            Section::Security => Ico::ShieldCheck,
            Section::Appearance => Ico::Palette,
            Section::Transfer => Ico::ArrowUpDown,
            Section::Connection => Ico::Server,
            Section::Account => Ico::User,
            Section::Devices => Ico::MonitorSmartphone,
            Section::Passkeys => Ico::FingerprintPattern,
            Section::SshAgent => Ico::KeyRound,
            Section::Autotype => Ico::Keyboard,
            Section::About => Ico::Info,
        }
    }
}

impl SettingsPage {
    #[cfg(debug_assertions)]
    pub fn demo_transfer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.section = Section::Transfer;
        self.set_export_ui(ExportUi::Open, window, cx);
    }

    fn section_rows(&mut self, section: Section, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let settings = state::settings(cx).clone();
        match section {
            Section::General => {
                let tray = Self::toggle("tray-icon", settings.tray_icon, false, cx, |_, v, _, cx| {
                    state::update_settings(cx, |s| s.tray_icon = v)
                });
                let close =
                    Self::toggle("close-to-tray", settings.close_to_tray, !settings.tray_icon, cx, |_, v, _, cx| {
                        state::update_settings(cx, |s| s.close_to_tray = v)
                    });
                let autostart =
                    Self::toggle("autostart", self.autostart, false, cx, |this, v, _, cx| this.set_autostart(v, cx));
                let hidden_disabled = !self.autostart || !settings.tray_icon;
                let start_hidden =
                    Self::toggle("start-hidden", settings.start_hidden, hidden_disabled, cx, |this, v, _, cx| {
                        state::update_settings(cx, |s| s.start_hidden = v);
                        if this.autostart {
                            this.set_autostart(true, cx);
                        }
                    });
                let on_top = Self::toggle("always-on-top", settings.always_on_top, false, cx, |_, v, _, cx| {
                    state::update_settings(cx, |s| s.always_on_top = v)
                });
                let minimize = Self::toggle("minimize-on-copy", settings.minimize_on_copy, false, cx, |_, v, _, cx| {
                    state::update_settings(cx, |s| s.minimize_on_copy = v)
                });
                vec![
                    row("Show icon in the system tray", None, tray, cx),
                    row(
                        "Close to tray",
                        Some("Closing the window keeps VaultDesk running in the tray.".into()),
                        close,
                        cx,
                    ),
                    row("Start with Windows", None, autostart, cx),
                    row("Start in the tray", Some("Applies when Windows starts VaultDesk.".into()), start_hidden, cx),
                    row("Keep VaultDesk on top of other windows", None, on_top, cx),
                    row(
                        "Minimize after copying",
                        Some("Gets VaultDesk out of the way when you paste.".into()),
                        minimize,
                        cx,
                    ),
                ]
            }
            Section::Security => {
                let policies = state::policies(cx).clone();
                let lock_choices: Vec<(u32, &str)> = match policies.max_vault_timeout {
                    Some(max) => LOCK_CHOICES.into_iter().filter(|&(v, _)| v != 0 && v <= max).collect(),
                    None => LOCK_CHOICES.to_vec(),
                };
                let lock_minutes = policies.lock_minutes(settings.auto_lock_minutes);
                let lock = segmented("lock", &lock_choices, lock_minutes, cx, |v, _, cx| {
                    state::update_settings(cx, |s| s.auto_lock_minutes = v)
                });
                let lock_detail = policies
                    .max_vault_timeout
                    .map(|max| format!("Your organization allows at most {max} minutes.").into());
                let clip = segmented("clip", &CLIPBOARD_CHOICES, settings.clipboard_clear_seconds, cx, |v, _, cx| {
                    state::update_settings(cx, |s| s.clipboard_clear_seconds = v)
                });
                let mut rows = vec![row("Lock after inactivity", lock_detail, lock, cx)];
                if platform::SYSTEM_EVENTS {
                    let system =
                        Self::toggle("lock-with-system", settings.lock_with_system, false, cx, |_, v, _, cx| {
                            state::update_settings(cx, |s| s.lock_with_system = v)
                        });
                    let label = if cfg!(target_os = "macos") {
                        "Lock when your Mac locks or sleeps"
                    } else {
                        "Lock when Windows locks or sleeps"
                    };
                    rows.push(row(label, None, system, cx));
                }
                let pin_blocked = policies.disable_pin_unlock && self.pin.is_none();
                let pin = Self::toggle("pin-unlock", self.pin.is_some(), pin_blocked, cx, |this, on, window, cx| {
                    if on {
                        this.open_pin_dialog(window, cx);
                    } else {
                        cx.emit(SettingsEvent::DisablePin);
                    }
                });
                let pin_detail = match self.pin {
                    _ if policies.disable_pin_unlock => Some("Your organization turned off PIN unlock.".into()),
                    Some(true) => Some("Asks for your master password when VaultDesk starts.".into()),
                    Some(false) => Some("Also works after VaultDesk restarts.".into()),
                    None => None,
                };
                rows.push(row("Unlock with PIN", pin_detail, pin, cx));
                if quick_unlock::hello_supported(cx) || self.hello {
                    let hello = Self::toggle("hello-unlock", self.hello, self.hello_busy, cx, |_, on, _, cx| {
                        cx.emit(if on { SettingsEvent::EnableHello } else { SettingsEvent::DisableHello })
                    });
                    rows.push(row(
                        "Unlock with Windows Hello",
                        Some("Uses your face, fingerprint or Windows Hello PIN.".into()),
                        hello,
                        cx,
                    ));
                }
                rows.push(row("Clear copied passwords after", None, clip, cx));
                if platform::NATIVE_HOOKS {
                    let capture =
                        Self::toggle("allow-capture", settings.allow_screen_capture, false, cx, |_, v, _, cx| {
                            state::update_settings(cx, |s| s.allow_screen_capture = v)
                        });
                    rows.push(row(
                        "Allow screenshots and screen sharing",
                        Some("When off, VaultDesk is left out of screenshots, recordings and shared screens.".into()),
                        capture,
                        cx,
                    ));
                }
                rows
            }
            Section::Appearance => {
                let mode = segmented("theme", &THEME_CHOICES, settings.theme, cx, |v, window, cx| {
                    state::update_settings(cx, |s| s.theme = v);
                    theme::apply(Some(window), cx);
                });
                let icons = Self::toggle("show-icons", settings.show_icons, false, cx, |_, v, _, cx| {
                    state::update_settings(cx, |s| s.show_icons = v)
                });
                vec![
                    row("Mode", None, mode, cx),
                    Self::render_palettes(cx),
                    row(
                        "Show website icons",
                        Some("Your server fetches them, so it can see which websites are in your vault.".into()),
                        icons,
                        cx,
                    ),
                ]
            }
            Section::Transfer => vec![self.render_import(cx), self.render_export(cx)],
            Section::Connection => vec![self.render_server_row(cx), self.render_cloudflare(cx)],
            Section::Account => {
                let synced: SharedString = match &self.last_sync {
                    Some(ts) => format!("Last synced {}", time_ago(ts)).into(),
                    None => "Not synced yet".into(),
                };
                let actions =
                    h_flex()
                        .gap_2()
                        .child(
                            btn("settings-sync")
                                .ghost()
                                .small()
                                .icon(icon(Ico::RefreshCw))
                                .label("Sync now")
                                .on_click(cx.listener(|_, _: &ClickEvent, _, cx| cx.emit(SettingsEvent::SyncNow))),
                        )
                        .child(
                            btn("settings-logout").danger().small().label("Log out").on_click(
                                cx.listener(|this, _: &ClickEvent, window, cx| this.confirm_logout(window, cx)),
                            ),
                        );
                vec![row(self.email.clone(), Some(synced), actions, cx), self.render_password(cx)]
            }
            Section::Devices => self.render_devices(cx),
            Section::Passkeys => self.render_passkeys(cx),
            Section::SshAgent => self.render_ssh_agent(cx),
            Section::Autotype => self.render_autotype(cx),
            Section::About => self.render_about(cx),
        }
    }

    fn render_cloudflare(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        v_flex()
            .px_4()
            .py_3()
            .gap_2()
            .child(
                h_flex()
                    .gap_4()
                    .child(
                        v_flex()
                            .flex_1()
                            .gap_0p5()
                            .child(div().text_sm().child("Cloudflare Access service token"))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .child("Only needed when the server sits behind Cloudflare Access."),
                            ),
                    )
                    .when(self.connection_saved, |el| {
                        el.child(
                            h_flex()
                                .gap_1()
                                .text_xs()
                                .text_color(theme.success)
                                .child(icon(Ico::Check).size(px(12.)))
                                .child("Saved"),
                        )
                    })
                    .child(
                        btn("save-connection")
                            .ghost()
                            .small()
                            .label("Save")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save_connection(cx))),
                    ),
            )
            .child(field(&self.cf_id, cx).aria_label("Cloudflare Access client ID"))
            .child(field(&self.cf_secret, cx).aria_label("Cloudflare Access client secret").mask_toggle())
            .into_any_element()
    }

    fn render_nav(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        v_flex()
            .w(px(236.))
            .h_full()
            .flex_none()
            .bg(theme.sidebar)
            .border_r_1()
            .border_color(theme.sidebar_border)
            .child(
                h_flex().px_2().h(px(60.)).flex_none().border_b_1().border_color(theme.sidebar_border).child(
                    btn("settings-back")
                        .ghost()
                        .small()
                        .icon(icon(Ico::ArrowLeft))
                        .label("Back")
                        .tooltip("Back to vault (Esc)")
                        .on_click(cx.listener(|_, _: &ClickEvent, _, cx| cx.emit(SettingsEvent::Close))),
                ),
            )
            .child(v_flex().px_2().py_2().gap_0p5().children(Section::all().into_iter().map(|section| {
                let active = self.section == section;
                selectable(h_flex().id(SharedString::from(format!("settings-nav-{}", section.label()))), active, cx)
                    .h(px(30.))
                    .px_2()
                    .gap_2()
                    .text_sm()
                    .when(!active, |el| el.text_color(theme.muted_foreground))
                    .child(icon(section.icon()).size(px(15.)).text_color(if active {
                        theme.primary
                    } else {
                        theme.muted_foreground
                    }))
                    .child(section.label())
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.section = section;
                        if section == Section::Devices {
                            this.load_devices(cx);
                        }
                        if section == Section::Passkeys {
                            this.load_passkey_state(cx);
                        }
                        cx.notify();
                    }))
            })))
    }
}

impl Render for SettingsPage {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let section = self.section;
        let rows = self.section_rows(section, cx);
        h_flex()
            .size_full()
            .track_focus(&self.focus)
            .key_context("SettingsPage")
            .on_action(cx.listener(|_, _: &CloseSettings, _, cx| cx.emit(SettingsEvent::Close)))
            .child(self.render_nav(cx))
            .child(
                div().id("settings-scroll").flex_1().h_full().min_w_0().overflow_y_scroll().child(
                    v_flex()
                        .px_8()
                        .pb_8()
                        .gap_4()
                        .max_w(px(880.))
                        .child(h_flex().h(px(60.)).child(div().text_xl().font_semibold().child(section.label())))
                        .children(self.error.clone().map(|e| error_text(e, cx).px_1()))
                        .child(card(rows, cx)),
                ),
            )
    }
}
