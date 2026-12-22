use gpui_kit::component::button::{ButtonVariant, ButtonVariants};
use gpui_kit::component::notification::Notification;
use gpui_kit::component::select::{SearchableVec, Select, SelectState};
use gpui_kit::component::{ActiveTheme, Disableable, IndexPath, Sizable, StyledExt, WindowExt, h_flex, v_flex};
use gpui_kit::prelude::*;
use gpui_kit::*;
use serde_json::{Value, json};
use vault_desk_core::vault::{Organization, VaultItem};

use super::{Filter, VaultView};
use crate::assign::{AssignEvent, AssignPanel};
use crate::item_form::{FolderChoice, FormContext};
use crate::state;
use crate::ui::{Ico, btn, count, field_icon, icon};

#[derive(Clone, Copy)]
enum Bulk {
    Trash,
    Restore,
    DeleteForever,
    Archive(bool),
}

impl VaultView {
    pub(super) fn form_context(&self) -> FormContext {
        let vault = &self.session.vault;
        let owners: Vec<Organization> = vault.item_owners().into_iter().cloned().collect();
        let collections = owners.iter().flat_map(|o| vault.writable_collections(&o.id)).cloned().collect();
        FormContext {
            owners,
            collections,
            personal_allowed: !vault.policies.personal_ownership,
            restrict_cards: vault.policies.restrict_cards,
        }
    }

    pub(super) fn export_sources(&self) -> Vec<(Option<String>, SharedString)> {
        let vault = &self.session.vault;
        let mut sources = Vec::new();
        if !vault.policies.disable_personal_export {
            sources.push((None, "My vault".into()));
        }
        sources.extend(
            vault
                .organizations
                .iter()
                .filter(|o| o.can_export && vault.has_org_key(&o.id))
                .map(|o| (Some(o.id.clone()), o.name.clone().into())),
        );
        sources
    }

    pub(super) fn apply_policies(&mut self, cx: &mut Context<Self>) {
        let policies = self.session.vault.policies.clone();
        if policies.disable_pin_unlock && self.session.account.pin.is_some() {
            self.session.account.pin = None;
            crate::quick_unlock::set_pin_key(&self.store, None, cx);
            let store = self.store.clone();
            if let Err(e) = store.save_account(&self.session.account).and_then(|_| store.save_pin_key(None)) {
                log::error!("removing PIN unlock for a policy failed: {e}");
            }
            let hello = store.hello_unlock().is_some();
            if let Some(page) = &self.settings {
                page.update(cx, |p, cx| p.set_quick_unlock(None, hello, cx));
            }
        }
        let sources = self.export_sources();
        if let Some(page) = &self.settings {
            page.update(cx, |p, cx| p.set_export_sources(sources, cx));
        }
        if state::account_id(cx) == self.account_id {
            state::set_policies(cx, policies);
        }
    }

    pub(super) fn click_row(&mut self, id: String, modifiers: Modifiers, window: &mut Window, cx: &mut Context<Self>) {
        self.editor = None;
        self.assign = None;
        if modifiers.shift
            && let Some(anchor) = self.selected.clone()
        {
            let ids: Vec<&str> = self.visible.iter().map(|&i| self.session.vault.items[i].id.as_str()).collect();
            if let (Some(a), Some(b)) = (ids.iter().position(|x| *x == anchor), ids.iter().position(|x| *x == id)) {
                self.marked = ids[a.min(b)..=a.max(b)].iter().map(|s| s.to_string()).collect();
                self.after_mark(window, cx);
                return;
            }
        }
        if modifiers.secondary(cx) {
            if self.marked.is_empty()
                && let Some(current) = self.selected.clone()
            {
                self.marked.push(current);
            }
            match self.marked.iter().position(|m| *m == id) {
                Some(pos) => {
                    self.marked.remove(pos);
                }
                None => self.marked.push(id.clone()),
            }
            if self.marked.len() > 1 {
                self.selected = Some(id);
                self.after_mark(window, cx);
                return;
            }
            let only = self.marked.pop();
            self.clear_marks(cx);
            self.select(only.or(Some(id)), cx);
            return;
        }
        self.clear_marks(cx);
        self.select(Some(id), cx);
    }

    fn after_mark(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.bulk_folder.is_none() {
            let mut choices = vec![FolderChoice::new("", "No folder")];
            choices.extend(self.session.vault.folders.iter().map(|f| FolderChoice::new(f.id.clone(), f.name.clone())));
            self.bulk_folder =
                Some(cx.new(|cx| SelectState::new(SearchableVec::new(choices), Some(IndexPath::new(0)), window, cx)));
        }
        cx.notify();
    }

    pub(super) fn clear_marks(&mut self, cx: &mut Context<Self>) {
        self.marked.clear();
        self.bulk_folder = None;
        cx.notify();
    }

    fn marked_items(&self) -> Vec<&VaultItem> {
        self.marked.iter().filter_map(|id| self.session.vault.item(id)).collect()
    }

    pub(super) fn open_assign(&mut self, ids: Vec<String>, window: &mut Window, cx: &mut Context<Self>) {
        let vault = &self.session.vault;
        let single_org_item = match ids.as_slice() {
            [id] => vault.item(id).filter(|i| i.org_id.is_some()).cloned(),
            _ => None,
        };
        let panel = match single_org_item {
            Some(item) => {
                let org_id = item.org_id.clone().unwrap_or_default();
                let writable = vault.writable_collections(&org_id).into_iter().cloned().collect();
                let all = vault.collections.clone();
                cx.new(|_| {
                    AssignPanel::collections(item.id.clone(), &item.name, org_id, writable, &all, &item.collection_ids)
                })
            }
            None => {
                let owners: Vec<Organization> = vault.item_owners().into_iter().cloned().collect();
                if owners.is_empty() {
                    return;
                }
                let collections = owners.iter().flat_map(|o| vault.writable_collections(&o.id)).cloned().collect();
                cx.new(|cx| AssignPanel::moving(ids, &owners, collections, window, cx))
            }
        };
        self.assign_sub =
            Some(cx.subscribe_in(&panel, window, |this: &mut Self, panel, ev: &AssignEvent, window, cx| match ev {
                AssignEvent::Cancel => {
                    this.assign = None;
                    cx.notify();
                }
                AssignEvent::Save { org_id, collection_ids } => {
                    this.save_assign(panel.clone(), org_id.clone(), collection_ids.clone(), window, cx)
                }
            }));
        self.editor = None;
        self.assign = Some(panel);
        cx.notify();
    }

    fn save_assign(
        &mut self,
        panel: Entity<AssignPanel>,
        org_id: String,
        collection_ids: Vec<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let ids = panel.read(cx).item_ids.clone();
        let vault = &self.session.vault;
        let api = self.session.api.clone();
        let editing = matches!(ids.as_slice(), [id] if vault.item(id).is_some_and(|i| i.org_id.is_some()));
        let org_name = vault.org_name(&org_id).unwrap_or("the organization").to_string();
        let task: Task<vault_desk_core::Result<Option<Value>>> = if editing {
            let id = ids[0].clone();
            cx.background_spawn(async move { api.update_cipher_collections(&id, &collection_ids).map(Some) })
        } else {
            let bodies =
                match ids.iter().map(|id| vault.build_share_request(id, &org_id)).collect::<Result<Vec<_>, _>>() {
                    Ok(bodies) => bodies,
                    Err(e) => {
                        panel.update(cx, |p, cx| p.set_error(e.to_string(), cx));
                        return;
                    }
                };
            match (ids.as_slice(), bodies.as_slice()) {
                ([id], [body]) => {
                    let (id, body) = (id.clone(), body.clone());
                    cx.background_spawn(async move { api.share_cipher(&id, &body, &collection_ids).map(Some) })
                }
                _ => cx.background_spawn(async move { api.share_ciphers(&bodies, &collection_ids).map(|_| None) }),
            }
        };
        panel.update(cx, |p, cx| p.set_saving(true, cx));
        let message = match ids.len() {
            _ if editing => "Collections saved.".to_string(),
            1 => format!("Moved to {org_name}."),
            n => format!("Moved {n} items to {org_name}."),
        };
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(response) => {
                    if this.assign.as_ref() == Some(&panel) {
                        this.assign = None;
                    }
                    this.clear_marks(cx);
                    match response {
                        Some(raw) if raw.get("cipher").is_some() || raw.get("unavailable").is_some() => {
                            if raw.get("unavailable").and_then(Value::as_bool) == Some(true) {
                                this.session.vault.remove_item(&ids[0]);
                                this.select(None, cx);
                            } else if let Some(cipher) = raw.get("cipher").filter(|c| c.is_object()) {
                                this.session.vault.upsert_raw_cipher(cipher.clone());
                            }
                        }
                        Some(raw) => {
                            this.session.vault.upsert_raw_cipher(raw);
                        }
                        None => this.sync(cx),
                    }
                    this.refresh_visible(cx);
                    this.persist(false, cx);
                    window.push_notification(Notification::success(message).autohide(true), cx);
                }
                Err(e) => {
                    if !this.handle_api_error(&e, window, cx) {
                        panel.update(cx, |p, cx| p.set_error(e.to_string(), cx));
                    }
                }
            });
        })
        .detach();
    }

    fn bulk_move_to_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(select) = &self.bulk_folder else { return };
        let folder = select.read(cx).selected_value().filter(|id| !id.is_empty()).cloned();
        let ids = self.marked.clone();
        let api = self.session.api.clone();
        let target = folder.clone();
        let task = cx.background_spawn({
            let ids = ids.clone();
            async move { api.move_ciphers(&ids, target.as_deref()) }
        });
        let name = folder.as_deref().and_then(|f| self.session.vault.folder_name(f)).map(String::from);
        let message = match name {
            Some(name) => format!("Moved {} to {name}.", count(ids.len(), "item", "items")),
            None => format!("Took {} out of their folders.", count(ids.len(), "item", "items")),
        };
        self.run_bulk(
            task,
            message,
            move |this| {
                for id in &ids {
                    this.session.vault.set_folder(id, folder.as_deref());
                }
            },
            window,
            cx,
        );
    }

    fn bulk(&mut self, action: Bulk, window: &mut Window, cx: &mut Context<Self>) {
        let ids: Vec<String> = self.marked_items().iter().filter(|i| i.editable).map(|i| i.id.clone()).collect();
        if ids.is_empty() {
            return;
        }
        let api = self.session.api.clone();
        let task = cx.background_spawn({
            let ids = ids.clone();
            async move {
                match action {
                    Bulk::Trash => api.trash_ciphers(&ids),
                    Bulk::Restore => api.restore_ciphers(&ids),
                    Bulk::DeleteForever => api.delete_ciphers(&ids),
                    Bulk::Archive(archived) => api.archive_ciphers(&ids, archived),
                }
            }
        });
        let items = count(ids.len(), "item", "items");
        let message = match action {
            Bulk::Trash => format!("Moved {items} to trash."),
            Bulk::Restore => format!("Restored {items}."),
            Bulk::DeleteForever => format!("Deleted {items}."),
            Bulk::Archive(true) => format!("Archived {items}."),
            Bulk::Archive(false) => format!("Moved {items} out of the archive."),
        };
        self.run_bulk(
            task,
            message,
            move |this| {
                for id in &ids {
                    match action {
                        Bulk::Trash => this.session.vault.set_deleted(id, true),
                        Bulk::Restore => this.session.vault.set_deleted(id, false),
                        Bulk::DeleteForever => this.session.vault.remove_item(id),
                        Bulk::Archive(archived) => {
                            this.session.vault.apply_archive(id, archived, &json!({}));
                        }
                    }
                }
            },
            window,
            cx,
        );
    }

    fn confirm_bulk_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let n = self.marked_items().iter().filter(|i| i.editable).count();
        let view = cx.entity().downgrade();
        window.open_alert_dialog(cx, move |alert, _, _| {
            let view = view.clone();
            alert
                .title(format!("Delete {} forever?", count(n, "item", "items")))
                .description("You cannot undo this.")
                .confirm()
                .ok_text("Delete forever")
                .ok_variant(ButtonVariant::Danger)
                .on_ok(move |_, window, cx| {
                    let _ = view.update(cx, |this, cx| this.bulk(Bulk::DeleteForever, window, cx));
                    true
                })
                .on_cancel(|_, _, _| true)
        });
    }

    fn run_bulk(
        &mut self,
        task: Task<vault_desk_core::Result<()>>,
        message: String,
        apply: impl FnOnce(&mut Self) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |this, window, cx| match result {
                Ok(()) => {
                    apply(this);
                    this.clear_marks(cx);
                    this.select(None, cx);
                    this.refresh_visible(cx);
                    this.persist(false, cx);
                    window.push_notification(Notification::success(message).autohide(true), cx);
                }
                Err(e) => {
                    if !this.handle_api_error(&e, window, cx) {
                        window.push_notification(Notification::error(e.to_string()), cx);
                    }
                    this.sync(cx);
                }
            });
        })
        .detach();
    }

    pub(super) fn render_bulk(&mut self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme().clone();
        let items = self.marked_items();
        let total = items.len();
        let editable = items.iter().filter(|i| i.editable).count();
        let movable = items.iter().any(|i| i.org_id.is_none() && i.editable && !i.decrypt_failed);
        let movable_ids: Vec<String> = items
            .iter()
            .filter(|i| i.org_id.is_none() && i.editable && !i.decrypt_failed)
            .map(|i| i.id.clone())
            .collect();
        let can_move_to_org = movable && !self.session.vault.item_owners().is_empty();
        let in_trash = self.filter == Filter::Trash;
        let in_archive = self.filter == Filter::Archive;
        let can_archive = self.session.vault.supports_archive;
        let muted = theme.muted_foreground;
        let section = |title: &'static str| div().text_xs().text_color(muted).child(title);

        let mut body = v_flex().px_6().pt_2().pb_6().gap_5().max_w(px(720.));
        if editable < total {
            body = body.child(div().text_sm().text_color(muted).child(format!(
                "You can only view {} of these. Actions other than moving to a folder skip them.",
                count(total - editable, "item", "items")
            )));
        }
        if in_trash {
            body = body.child(
                h_flex()
                    .gap_2()
                    .child(
                        btn("bulk-restore")
                            .small()
                            .icon(icon(Ico::ArchiveRestore))
                            .label("Restore")
                            .disabled(editable == 0)
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, window, cx| this.bulk(Bulk::Restore, window, cx)),
                            ),
                    )
                    .child(
                        btn("bulk-delete").danger().small().label("Delete forever").disabled(editable == 0).on_click(
                            cx.listener(|this, _: &ClickEvent, window, cx| this.confirm_bulk_delete(window, cx)),
                        ),
                    ),
            );
        } else {
            if let Some(select) = &self.bulk_folder {
                body = body.child(
                    v_flex().gap_2().child(section("Folder")).child(
                        h_flex()
                            .gap_2()
                            .child(field_icon(Ico::Folder, cx))
                            .child(div().w(px(260.)).child(Select::new(select).appearance(false).cursor_pointer()))
                            .child(btn("bulk-move").small().icon(icon(Ico::FolderInput)).label("Move").on_click(
                                cx.listener(|this, _: &ClickEvent, window, cx| this.bulk_move_to_folder(window, cx)),
                            )),
                    ),
                );
            }
            let mut actions = h_flex().gap_2().flex_wrap();
            if can_move_to_org {
                actions = actions.child(
                    btn("bulk-org").small().icon(icon(Ico::Building2)).label("Move to an organization…").on_click(
                        cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.open_assign(movable_ids.clone(), window, cx)
                        }),
                    ),
                );
            }
            if can_archive {
                let label = if in_archive { "Move out of the archive" } else { "Archive" };
                actions = actions.child(
                    btn("bulk-archive")
                        .small()
                        .icon(icon(if in_archive { Ico::ArchiveRestore } else { Ico::Archive }))
                        .label(label)
                        .disabled(editable == 0)
                        .on_click(cx.listener(move |this, _: &ClickEvent, window, cx| {
                            this.bulk(Bulk::Archive(!in_archive), window, cx)
                        })),
                );
            }
            actions = actions.child(
                btn("bulk-trash")
                    .small()
                    .icon(icon(Ico::Trash))
                    .label("Move to trash")
                    .disabled(editable == 0)
                    .on_click(cx.listener(|this, _: &ClickEvent, window, cx| this.bulk(Bulk::Trash, window, cx))),
            );
            body = body.child(v_flex().gap_2().child(section("Actions")).child(actions));
        }
        body = body.child(div().text_xs().text_color(muted).child(format!(
            "{} adds or removes an item. Shift+click selects a range.",
            crate::platform::shortcut("click")
        )));

        v_flex()
            .size_full()
            .child(
                h_flex()
                    .px_6()
                    .h(px(72.))
                    .gap_2()
                    .flex_none()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xl()
                            .font_semibold()
                            .child(format!("{} selected", count(total, "item", "items"))),
                    )
                    .child(
                        btn("bulk-clear")
                            .ghost()
                            .label("Clear selection")
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.clear_marks(cx))),
                    ),
            )
            .child(div().id("bulk-scroll").flex_1().overflow_y_scroll().child(body))
            .into_any_element()
    }
}
