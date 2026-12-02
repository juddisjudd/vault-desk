use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::input::{InputEvent, InputState, Textarea, TextareaState};
use gpui_kit::component::select::{SearchableVec, Select, SelectItem, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, IndexPath, Sizable, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::generator::{PasswordKind, generate_username};
use vault_desk_core::health::{self, Strength};
use vault_desk_core::vault::{CustomField, CustomFieldKind, FieldSpec, Folder, ItemDraft, ItemKind, UriEntry};

use crate::generator::generate_secret;
use crate::state;
use crate::ui::{Ico, btn, error_text, field, field_icon, icon, strength_meter};

pub enum FormEvent {
    Save(ItemDraft),
    Cancel,
}

#[derive(Clone)]
pub struct FolderChoice {
    id: String,
    name: SharedString,
}

impl SelectItem for FolderChoice {
    type Value = String;

    fn title(&self) -> SharedString {
        self.name.clone()
    }

    fn value(&self) -> &String {
        &self.id
    }
}

enum FieldInput {
    Line(Entity<InputState>),
    Multi(Entity<TextareaState>),
}

impl FieldInput {
    fn value(&self, cx: &App) -> String {
        match self {
            FieldInput::Line(s) => s.read(cx).value().to_string(),
            FieldInput::Multi(s) => s.read(cx).value().to_string(),
        }
    }
}

struct UriRow {
    id: usize,
    input: Entity<InputState>,
    match_type: Option<u8>,
}

struct CustomRow {
    id: usize,
    name: Entity<InputState>,
    value: Entity<InputState>,
    kind: CustomFieldKind,
    linked_id: Option<u64>,
}

type FolderSelect = SelectState<SearchableVec<FolderChoice>>;

pub struct ItemForm {
    base: ItemDraft,
    is_new: bool,
    name: Entity<InputState>,
    notes: Entity<TextareaState>,
    fields: Vec<(FieldSpec, FieldInput)>,
    uris: Vec<UriRow>,
    custom: Vec<CustomRow>,
    next_id: usize,
    folder: Entity<FolderSelect>,
    favorite: bool,
    reprompt: bool,
    strength: Option<Strength>,
    account_email: String,
    error: Option<SharedString>,
    saving: bool,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<FormEvent> for ItemForm {}

impl ItemForm {
    pub fn new(
        draft: ItemDraft,
        folders: &[Folder],
        account_email: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let is_new = draft.id.is_none();
        let name = cx.new(|cx| InputState::new(window, cx).placeholder("Name").default_value(draft.name.clone()));
        let notes = cx.new(|cx| {
            TextareaState::new(window, cx).auto_grow(3, 12).placeholder("Notes").default_value(draft.notes.clone())
        });

        let mut choices = vec![FolderChoice { id: String::new(), name: "No folder".into() }];
        choices.extend(folders.iter().map(|f| FolderChoice { id: f.id.clone(), name: f.name.clone().into() }));
        let selected = draft.folder_id.as_ref().and_then(|id| choices.iter().position(|c| &c.id == id)).unwrap_or(0);
        let folder =
            cx.new(|cx| SelectState::new(SearchableVec::new(choices), Some(IndexPath::new(selected)), window, cx));

        let save_on_enter = cx.subscribe_in(&name, window, |this: &mut Self, _, ev: &InputEvent, window, cx| {
            if let InputEvent::PressEnter { .. } = ev {
                this.save(window, cx);
            }
        });
        name.update(cx, |s, cx| s.focus(window, cx));

        let mut form = Self {
            fields: Vec::new(),
            uris: Vec::new(),
            custom: Vec::new(),
            next_id: 0,
            is_new,
            name,
            notes,
            folder,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            strength: None,
            account_email,
            error: None,
            saving: false,
            base: draft.clone(),
            _subscriptions: vec![save_on_enter],
        };
        form.fields = Self::build_fields(draft.kind, &draft, window, cx);
        form.watch_password(window, cx);
        for uri in &draft.uris {
            form.push_uri(&uri.uri, uri.match_type, window, cx);
        }
        if draft.kind == ItemKind::Login && form.uris.is_empty() {
            form.push_uri("", None, window, cx);
        }
        for field in &draft.fields {
            form.push_custom(field, window, cx);
        }
        form
    }

    fn build_fields(
        kind: ItemKind,
        draft: &ItemDraft,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<(FieldSpec, FieldInput)> {
        kind.fields()
            .iter()
            .map(|spec| {
                let value = draft.values.get(spec.key).cloned().unwrap_or_default();
                let input = if spec.multiline {
                    FieldInput::Multi(cx.new(|cx| {
                        TextareaState::new(window, cx).auto_grow(2, 10).placeholder(spec.label).default_value(value)
                    }))
                } else {
                    FieldInput::Line(cx.new(|cx| {
                        InputState::new(window, cx).masked(spec.secret).placeholder(spec.label).default_value(value)
                    }))
                };
                (*spec, input)
            })
            .collect()
    }

    fn line_input(&self, key: &str) -> Option<&Entity<InputState>> {
        self.fields.iter().find_map(|(spec, input)| match input {
            FieldInput::Line(s) if spec.key == key => Some(s),
            _ => None,
        })
    }

    fn watch_password(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(input) = self.line_input("password").cloned() {
            let sub = cx.subscribe_in(&input, window, |this: &mut Self, _, ev: &InputEvent, _, cx| {
                if let InputEvent::Change = ev {
                    this.update_strength(cx);
                }
            });
            self._subscriptions.push(sub);
        }
        self.update_strength(cx);
    }

    fn update_strength(&mut self, cx: &mut Context<Self>) {
        let value = |key: &str| self.line_input(key).map(|s| s.read(cx).value().to_string()).unwrap_or_default();
        let (password, username) = (value("password"), value("username"));
        let name = self.name.read(cx).value().to_string();
        self.strength = health::strength(&password, &[&username, &name]);
        cx.notify();
    }

    fn push_uri(&mut self, value: &str, match_type: Option<u8>, window: &mut Window, cx: &mut Context<Self>) {
        let value = value.to_string();
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("https://example.com").default_value(value));
        self.next_id += 1;
        self.uris.push(UriRow { id: self.next_id, input, match_type });
    }

    fn push_custom(&mut self, field: &CustomField, window: &mut Window, cx: &mut Context<Self>) {
        let (n, v) = (field.name.clone(), field.value.clone());
        let name = cx.new(|cx| InputState::new(window, cx).placeholder("Field name").default_value(n));
        let masked = field.kind == CustomFieldKind::Hidden;
        let value = cx.new(|cx| InputState::new(window, cx).placeholder("Value").masked(masked).default_value(v));
        self.next_id += 1;
        self.custom.push(CustomRow { id: self.next_id, name, value, kind: field.kind, linked_id: field.linked_id });
    }

    fn collect(&self, cx: &App) -> ItemDraft {
        let mut draft = self.base.clone();
        draft.name = self.name.read(cx).value().trim().to_string();
        draft.notes = self.notes.read(cx).value().to_string();
        draft.favorite = self.favorite;
        draft.reprompt = self.reprompt;
        draft.folder_id = self.folder.read(cx).selected_value().filter(|id| !id.is_empty()).cloned();
        draft.values.clear();
        for (spec, input) in &self.fields {
            let v = input.value(cx);
            if !v.is_empty() {
                draft.values.insert(spec.key.to_string(), v);
            }
        }
        draft.uris = self
            .uris
            .iter()
            .map(|row| UriEntry { uri: row.input.read(cx).value().trim().to_string(), match_type: row.match_type })
            .filter(|u| !u.uri.is_empty())
            .collect();
        draft.fields = self
            .custom
            .iter()
            .map(|row| CustomField {
                name: row.name.read(cx).value().trim().to_string(),
                value: row.value.read(cx).value().to_string(),
                kind: row.kind,
                linked_id: row.linked_id,
            })
            .collect();
        draft
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let draft = self.collect(cx);
        if draft.name.is_empty() {
            self.error = Some("Give the item a name.".into());
            self.name.update(cx, |s, cx| s.focus(window, cx));
            cx.notify();
            return;
        }
        self.error = None;
        cx.emit(FormEvent::Save(draft));
    }

    pub fn set_saving(&mut self, saving: bool, cx: &mut Context<Self>) {
        self.saving = saving;
        cx.notify();
    }

    pub fn set_error(&mut self, error: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.saving = false;
        self.error = Some(error.into());
        cx.notify();
    }

    fn set_kind(&mut self, kind: ItemKind, window: &mut Window, cx: &mut Context<Self>) {
        if !self.is_new || self.base.kind == kind {
            return;
        }
        let mut draft = self.collect(cx);
        draft.kind = kind;
        self.base.kind = kind;
        self.fields = Self::build_fields(kind, &draft, window, cx);
        self.watch_password(window, cx);
        if kind == ItemKind::Login && self.uris.is_empty() {
            self.push_uri("", None, window, cx);
        }
        cx.notify();
    }

    fn generate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let password = generate_secret(state::settings(cx));
        if let Some(input) = self.line_input("password") {
            input.update(cx, |s, cx| {
                s.set_value(password, window, cx);
                s.set_masked(false, window, cx);
            });
        }
        self.update_strength(cx);
    }

    fn generate_username(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(username) = generate_username(&state::settings(cx).username_generator, &self.account_email) else {
            self.error = Some("Add an email address or domain in the generator's Username tab first.".into());
            cx.notify();
            return;
        };
        self.error = None;
        if let Some(input) = self.line_input("username") {
            input.update(cx, |s, cx| s.set_value(username, window, cx));
        }
        self.update_strength(cx);
    }

    fn render_type_picker(&self, cx: &mut Context<Self>) -> impl IntoElement {
        h_flex().gap_1().flex_wrap().children(ItemKind::ALL.iter().map(|&kind| {
            let active = self.base.kind == kind;
            btn(SharedString::from(format!("kind-{}", kind.code())))
                .small()
                .icon(icon(kind_icon(kind)))
                .label(kind.label())
                .when(active, |b| b.primary())
                .when(!active, |b| b.ghost())
                .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| this.set_kind(kind, window, cx)))
        }))
    }

    fn render_control(
        &self,
        spec: &FieldSpec,
        input: &FieldInput,
        with_icon: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        match input {
            FieldInput::Multi(s) => Textarea::new(s).bordered(false).into_any_element(),
            FieldInput::Line(s) => {
                let mut el = field(s).aria_label(spec.label);
                if with_icon {
                    let ico = match spec.key {
                        "username" => Ico::User,
                        "password" => Ico::KeyRound,
                        "totp" => Ico::Timer,
                        _ => Ico::Ellipsis,
                    };
                    el = el.prefix(field_icon(ico, cx));
                }
                if spec.secret {
                    el = el.mask_toggle();
                }
                if spec.key == "password" {
                    let tooltip = match state::settings(cx).password_kind {
                        PasswordKind::Password => "Generate a password",
                        PasswordKind::Passphrase => "Generate a passphrase",
                    };
                    el = el.suffix(
                        btn("generate")
                            .ghost()
                            .xsmall()
                            .icon(icon(Ico::Dices))
                            .tooltip(tooltip)
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.generate(window, cx))),
                    );
                }
                if spec.key == "username" && self.base.kind == ItemKind::Login {
                    el = el.suffix(
                        btn("generate-username")
                            .ghost()
                            .xsmall()
                            .icon(icon(Ico::Dices))
                            .tooltip("Generate a username")
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, window, cx| this.generate_username(window, cx)),
                            ),
                    );
                }
                el.into_any_element()
            }
        }
    }

    fn render_section_fields(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let kind = self.base.kind;
        if kind == ItemKind::Login {
            let mut rows = Vec::new();
            for (spec, input) in &self.fields {
                rows.push(self.render_control(spec, input, true, cx));
                if spec.key == "password" && self.strength.is_some() {
                    rows.push(strength_meter(self.strength, cx).px_1().into_any_element());
                }
            }
            return v_flex().gap_2().children(rows).into_any_element();
        }
        let rows: Vec<AnyElement> = self
            .fields
            .iter()
            .map(|(spec, input)| {
                labeled(spec.label, self.render_control(spec, input, false, cx), cx).into_any_element()
            })
            .collect();
        if matches!(kind, ItemKind::Card | ItemKind::Identity) {
            div().grid().grid_cols(2).gap_x_4().gap_y_3().children(rows).into_any_element()
        } else {
            v_flex().gap_3().children(rows).into_any_element()
        }
    }

    fn render_uris(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .gap_2()
            .children(self.uris.iter().map(|row| {
                let id = row.id;
                field(&row.input).aria_label("Website").prefix(field_icon(Ico::Globe, cx)).suffix(
                    btn(SharedString::from(format!("rm-uri-{id}")))
                        .ghost()
                        .xsmall()
                        .icon(icon(Ico::X))
                        .tooltip("Remove website")
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.uris.retain(|r| r.id != id);
                            cx.notify();
                        })),
                )
            }))
            .child(h_flex().child(btn("add-uri").ghost().small().icon(icon(Ico::Plus)).label("Website").on_click(
                cx.listener(|this, _: &ClickEvent, window, cx| {
                    this.push_uri("", None, window, cx);
                    if let Some(row) = this.uris.last() {
                        row.input.update(cx, |s, cx| s.focus(window, cx));
                    }
                    cx.notify();
                }),
            )))
    }

    fn render_custom_fields(&self, cx: &mut Context<Self>) -> impl IntoElement {
        v_flex()
            .gap_2()
            .children(self.custom.iter().map(|row| {
                let id = row.id;
                let hidden = row.kind == CustomFieldKind::Hidden;
                let linked = row.kind == CustomFieldKind::Linked;
                h_flex().gap_2().child(div().w(px(180.)).child(field(&row.name).aria_label("Field name"))).child(
                    div().flex_1().child(
                        field(&row.value).aria_label("Field value").disabled(linked).suffix(
                            h_flex()
                                .child(
                                    btn(SharedString::from(format!("hide-{id}")))
                                        .ghost()
                                        .xsmall()
                                        .icon(icon(if hidden { Ico::EyeOff } else { Ico::Eye }))
                                        .tooltip(if hidden { "Hidden field" } else { "Visible field" })
                                        .disabled(linked || row.kind == CustomFieldKind::Boolean)
                                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                                            if let Some(row) = this.custom.iter_mut().find(|r| r.id == id) {
                                                row.kind = if row.kind == CustomFieldKind::Hidden {
                                                    CustomFieldKind::Text
                                                } else {
                                                    CustomFieldKind::Hidden
                                                };
                                                let masked = row.kind == CustomFieldKind::Hidden;
                                                row.value.update(cx, |s, cx| s.set_masked(masked, window, cx));
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    btn(SharedString::from(format!("rm-field-{id}")))
                                        .ghost()
                                        .xsmall()
                                        .icon(icon(Ico::X))
                                        .tooltip("Remove field")
                                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                            this.custom.retain(|r| r.id != id);
                                            cx.notify();
                                        })),
                                ),
                        ),
                    ),
                )
            }))
            .child(h_flex().child(
                btn("add-field").ghost().small().icon(icon(Ico::Plus)).label("Custom field").on_click(cx.listener(
                    |this, _: &ClickEvent, window, cx| {
                        let blank = CustomField {
                            name: String::new(),
                            value: String::new(),
                            kind: CustomFieldKind::Text,
                            linked_id: None,
                        };
                        this.push_custom(&blank, window, cx);
                        if let Some(row) = this.custom.last() {
                            row.name.update(cx, |s, cx| s.focus(window, cx));
                        }
                        cx.notify();
                    },
                )),
            ))
    }
}

pub fn kind_icon(kind: ItemKind) -> Ico {
    match kind {
        ItemKind::Login => Ico::Globe,
        ItemKind::SecureNote => Ico::StickyNote,
        ItemKind::Card => Ico::CreditCard,
        ItemKind::Identity => Ico::IdCard,
        ItemKind::SshKey => Ico::KeyRound,
    }
}

fn labeled(label: &'static str, control: impl IntoElement, cx: &App) -> impl IntoElement {
    v_flex().gap_1().child(div().px_1().text_xs().text_color(cx.theme().muted_foreground).child(label)).child(control)
}

impl Render for ItemForm {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let kind = self.base.kind;
        let favorite = self.favorite;

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .px_6()
                    .h(px(72.))
                    .gap_2()
                    .flex_none()
                    .child(div().flex_1().min_w_0().child(
                        field(&self.name).appearance(false).large().text_xl().font_semibold().aria_label("Name"),
                    ))
                    .child(
                        btn("favorite")
                            .ghost()
                            .icon(
                                icon(if favorite { Ico::StarFill } else { Ico::Star })
                                    .when(favorite, |i| i.text_color(theme.primary)),
                            )
                            .tooltip(if favorite { "Remove from favorites" } else { "Add to favorites" })
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.favorite = !this.favorite;
                                cx.notify();
                            })),
                    )
                    .child(
                        btn("cancel")
                            .ghost()
                            .label("Cancel")
                            .disabled(self.saving)
                            .on_click(cx.listener(|_, _: &ClickEvent, _, cx| cx.emit(FormEvent::Cancel))),
                    )
                    .child(
                        btn("save")
                            .primary()
                            .label("Save")
                            .loading(self.saving)
                            .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.save(window, cx))),
                    ),
            )
            .child(
                div().id("form-scroll").flex_1().overflow_y_scroll().child(
                    v_flex()
                        .px_6()
                        .pt_2()
                        .pb_6()
                        .gap_5()
                        .max_w(px(720.))
                        .when(self.is_new, |el| el.child(self.render_type_picker(cx)))
                        .children(self.error.clone().map(|e| error_text(e, cx).px_1()))
                        .child(h_flex().gap_2().child(field_icon(Ico::Folder, cx)).child(
                            div().w(px(260.)).child(Select::new(&self.folder).appearance(false).cursor_pointer()),
                        ))
                        .when(!self.fields.is_empty(), |el| el.child(self.render_section_fields(cx)))
                        .when(kind == ItemKind::Login, |el| el.child(self.render_uris(cx)))
                        .child(Textarea::new(&self.notes).bordered(false))
                        .child(self.render_custom_fields(cx))
                        .child(
                            Checkbox::new("reprompt")
                                .cursor_pointer()
                                .label("Ask for master password")
                                .checked(self.reprompt)
                                .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                    this.reprompt = *checked;
                                    cx.notify();
                                })),
                        ),
                ),
            )
    }
}
