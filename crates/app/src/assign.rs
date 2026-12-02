use gpui_kit::component::button::ButtonVariants;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::select::{SearchableVec, Select, SelectEvent, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, IndexPath, StyledExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use vault_desk_core::vault::{Collection, Organization};

use crate::item_form::{FolderChoice, FolderSelect};
use crate::ui::{Ico, btn, error_text, field_icon};

pub enum AssignEvent {
    Save { org_id: String, collection_ids: Vec<String> },
    Cancel,
}

pub struct AssignPanel {
    pub item_ids: Vec<String>,
    title: SharedString,
    org: Option<Entity<FolderSelect>>,
    org_id: String,
    collections: Vec<Collection>,
    locked: Vec<String>,
    chosen: Vec<String>,
    error: Option<SharedString>,
    saving: bool,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<AssignEvent> for AssignPanel {}

impl AssignPanel {
    pub fn moving(
        item_ids: Vec<String>,
        owners: &[Organization],
        collections: Vec<Collection>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let title = match item_ids.len() {
            1 => "Move to an organization".to_string(),
            n => format!("Move {n} items to an organization"),
        };
        let choices: Vec<FolderChoice> =
            owners.iter().map(|o| FolderChoice::new(o.id.clone(), o.name.clone())).collect();
        let org = cx.new(|cx| SelectState::new(SearchableVec::new(choices), Some(IndexPath::new(0)), window, cx));
        let sub = cx.subscribe_in(
            &org,
            window,
            |this: &mut Self, _, ev: &SelectEvent<SearchableVec<FolderChoice>>, _, cx| {
                let SelectEvent::Confirm(value) = ev;
                if let Some(id) = value.clone().filter(|id| *id != this.org_id) {
                    this.org_id = id;
                    this.chosen = this.default_choice();
                    cx.notify();
                }
            },
        );
        let mut panel = Self {
            item_ids,
            title: title.into(),
            org: Some(org),
            org_id: owners.first().map(|o| o.id.clone()).unwrap_or_default(),
            collections,
            locked: Vec::new(),
            chosen: Vec::new(),
            error: None,
            saving: false,
            _subscriptions: vec![sub],
        };
        panel.chosen = panel.default_choice();
        panel
    }

    pub fn collections(
        item_id: String,
        item_name: &str,
        org_id: String,
        writable: Vec<Collection>,
        all: &[Collection],
        current: &[String],
    ) -> Self {
        let mut collections = writable;
        let locked: Vec<String> =
            current.iter().filter(|id| !collections.iter().any(|c| &c.id == *id)).cloned().collect();
        collections.extend(all.iter().filter(|c| locked.contains(&c.id)).cloned());
        collections.sort_by_cached_key(|c| c.name.to_lowercase());
        Self {
            item_ids: vec![item_id],
            title: format!("Collections for “{item_name}”").into(),
            org: None,
            org_id,
            collections,
            locked,
            chosen: current.to_vec(),
            error: None,
            saving: false,
            _subscriptions: Vec::new(),
        }
    }

    fn default_choice(&self) -> Vec<String> {
        let mut options = self.collections.iter().filter(|c| c.org_id == self.org_id);
        match (options.next(), options.next()) {
            (Some(only), None) => vec![only.id.clone()],
            _ => Vec::new(),
        }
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

    fn save(&mut self, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        if !self.chosen.iter().any(|id| self.collections.iter().any(|c| &c.id == id && c.org_id == self.org_id)) {
            self.error = Some("Choose at least one collection.".into());
            cx.notify();
            return;
        }
        self.error = None;
        // Servers keep view-only links themselves; Vaultwarden refuses a request that names one.
        let collection_ids = self.chosen.iter().filter(|id| !self.locked.contains(id)).cloned().collect();
        cx.emit(AssignEvent::Save { org_id: self.org_id.clone(), collection_ids });
    }
}

impl Render for AssignPanel {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let muted = cx.theme().muted_foreground;
        let moving = self.org.is_some();
        let options: Vec<Collection> = self.collections.iter().filter(|c| c.org_id == self.org_id).cloned().collect();
        let note = match (moving, self.item_ids.len()) {
            (true, 1) => {
                "The organization will own the item. Its members with access to the collections you choose can see it. You can't move it back to your vault."
            }
            (true, _) => {
                "The organization will own the items. Its members with access to the collections you choose can see them. You can't move them back to your vault."
            }
            _ => {
                "Members with access to a collection can see the items in it. Collections you can only view stay as they are."
            }
        };

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .px_6()
                    .h(px(72.))
                    .gap_2()
                    .flex_none()
                    .child(div().flex_1().min_w_0().truncate().text_xl().font_semibold().child(self.title.clone()))
                    .child(
                        btn("assign-cancel")
                            .ghost()
                            .label("Cancel")
                            .disabled(self.saving)
                            .on_click(cx.listener(|_, _: &ClickEvent, _, cx| cx.emit(AssignEvent::Cancel))),
                    )
                    .child(
                        btn("assign-save")
                            .primary()
                            .label(if moving { "Move" } else { "Save" })
                            .loading(self.saving)
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save(cx))),
                    ),
            )
            .child(
                div().id("assign-scroll").flex_1().overflow_y_scroll().child(
                    v_flex()
                        .px_6()
                        .pt_2()
                        .pb_6()
                        .gap_5()
                        .max_w(px(720.))
                        .child(div().text_sm().text_color(muted).child(note))
                        .children(self.error.clone().map(|e| error_text(e, cx).px_1()))
                        .children(self.org.as_ref().map(|org| {
                            h_flex()
                                .gap_2()
                                .child(field_icon(Ico::Building2, cx))
                                .child(div().w(px(260.)).child(Select::new(org).appearance(false).cursor_pointer()))
                        }))
                        .child(
                            v_flex().gap_2().child(div().text_xs().text_color(muted).child("Collections")).children(
                                options.into_iter().map(|c| {
                                    let locked = self.locked.contains(&c.id);
                                    let id = c.id.clone();
                                    Checkbox::new(SharedString::from(format!("assign-{}", c.id)))
                                        .cursor_pointer()
                                        .label(if locked { format!("{} (view only)", c.name) } else { c.name })
                                        .checked(self.chosen.contains(&id))
                                        .disabled(locked)
                                        .on_click(cx.listener(move |this, on: &bool, _, cx| {
                                            this.chosen.retain(|c| c != &id);
                                            if *on {
                                                this.chosen.push(id.clone());
                                            }
                                            cx.notify();
                                        }))
                                }),
                            ),
                        ),
                ),
            )
    }
}
