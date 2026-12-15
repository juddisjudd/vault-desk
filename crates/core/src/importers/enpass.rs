use std::collections::HashMap;

use serde_json::Value;

use super::{
    Builder, add_note, add_uri, item, kv, list, note_if_empty, set_card_number, set_expiry, set_if_empty, str_of,
};
use crate::transfer::ImportBundle;
use crate::vault::ItemKind;

fn number(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.parse().unwrap_or(0),
        Some(Value::Bool(b)) => i64::from(*b),
        _ => 0,
    }
}

fn folder_paths(root: &Value) -> HashMap<String, String> {
    let folders: HashMap<String, (String, String)> = list(root.get("folders"))
        .filter_map(|f| {
            let id = str_of(f.get("uuid"));
            (!id.is_empty()).then(|| (id, (str_of(f.get("title")), str_of(f.get("parent_uuid")))))
        })
        .collect();
    folders
        .keys()
        .map(|id| {
            let mut parts = Vec::new();
            let mut visited = std::collections::HashSet::new();
            let mut current = id.as_str();
            while visited.insert(current)
                && let Some((title, parent)) = folders.get(current)
            {
                if !title.trim().is_empty() {
                    parts.push(title.trim().replace(['/', '\\'], "-"));
                }
                current = parent;
            }
            parts.reverse();
            (id.clone(), parts.join("/"))
        })
        .collect()
}

fn android_uri(value: &str) -> String {
    match value.strip_prefix("android://") {
        Some(rest) => format!("androidapp://{}", rest.rsplit('@').next().unwrap_or(rest)),
        None => value.to_string(),
    }
}

pub(crate) fn parse(root: &Value) -> ImportBundle {
    let paths = folder_paths(root);
    let mut out = Builder::new("Enpass");
    for raw in list(root.get("items")) {
        if number(raw.get("trashed")) > 0 {
            out.skip();
            continue;
        }
        let template = str_of(raw.get("template_type"));
        let fields: Vec<&Value> = list(raw.get("fields"))
            .filter(|f| number(f.get("deleted")) == 0)
            .filter(|f| str_of(f.get("type")) != "section" && !str_of(f.get("value")).trim().is_empty())
            .collect();
        let has_password = fields.iter().any(|f| str_of(f.get("type")) == "password");
        let kind = if template.starts_with("login.") || template.starts_with("password.") {
            ItemKind::Login
        } else if template.starts_with("creditcard.") {
            ItemKind::Card
        } else if !template.starts_with("identity.") && has_password {
            ItemKind::Login
        } else {
            ItemKind::SecureNote
        };
        let mut d = item(kind, &str_of(raw.get("title")));
        add_note(&mut d, str_of(raw.get("note")));
        d.favorite = number(raw.get("favorite")) > 0;
        for f in fields {
            let (kind_name, label, value) = (str_of(f.get("type")), str_of(f.get("label")), str_of(f.get("value")));
            let hidden = number(f.get("sensitive")) == 1;
            let used = match (kind, kind_name.as_str()) {
                (ItemKind::Login, "username" | "email") => set_if_empty(&mut d, "username", &value),
                (ItemKind::Login, "password") => set_if_empty(&mut d, "password", &value),
                (ItemKind::Login, "totp") => set_if_empty(&mut d, "totp", &value),
                (ItemKind::Login, "url") => {
                    add_uri(&mut d, android_uri(&value));
                    true
                }
                (ItemKind::Card, "ccName") => set_if_empty(&mut d, "cardholderName", &value),
                (ItemKind::Card, "ccNumber") => {
                    set_card_number(&mut d, &value);
                    true
                }
                (ItemKind::Card, "ccCvc") => set_if_empty(&mut d, "code", &value),
                (ItemKind::Card, "ccExpiry") => set_expiry(&mut d, &value),
                (ItemKind::Card, "ccType") => true,
                _ => false,
            };
            if !used {
                kv(&mut d, &label, &value, hidden);
            }
        }
        note_if_empty(&mut d);
        let folder = list(raw.get("folders")).next().and_then(|id| paths.get(&str_of(Some(id))));
        out.push(d, folder.map_or("", String::as_str));
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::vault::ItemKind;

    #[test]
    fn reads_enpass_items_and_nested_folders() {
        let root = json!({"folders":[{"uuid":"f1","parent_uuid":"","title":"Work"},{"uuid":"f2","parent_uuid":"f1","title":"Email"}],
        "items":[
            {"uuid":"i1","title":"Mail","template_type":"login.default","category":"login","favorite":1,"trashed":0,"archived":0,"note":"hi","folders":["f2"],"fields":[
                {"label":"Username","type":"username","value":"ann","sensitive":0},{"label":"Password","type":"password","value":"pw1","sensitive":1},
                {"label":"Website","type":"url","value":"https://mail.example","sensitive":0},{"label":"TOTP","type":"totp","value":"JBSWY3DPEHPK3PXP","sensitive":1},
                {"label":"Old","type":"text","value":"gone","sensitive":0,"deleted":1},{"label":"Security question","type":"text","value":"Blue","sensitive":0}]},
            {"uuid":"i2","title":"Visa","template_type":"creditcard.default","category":"creditcard","favorite":0,"trashed":0,"archived":0,"note":"","fields":[
                {"label":"Cardholder","type":"ccName","value":"Ann Lee","sensitive":0},{"label":"Number","type":"ccNumber","value":"4111111111111111","sensitive":0},
                {"label":"CVC","type":"ccCvc","value":"123","sensitive":1},{"label":"Expiry date","type":"ccExpiry","value":"08/27","sensitive":0},
                {"label":"PIN","type":"ccPin","value":"1234","sensitive":1}]},
            {"uuid":"i3","title":"Trash","template_type":"note.default","category":"note","trashed":1,"note":"x","fields":[]}
        ]});
        let bundle = super::parse(&root);
        assert_eq!(bundle.items.len(), 2);
        assert_eq!(bundle.skipped, 1);
        assert_eq!(bundle.folders, vec!["Work", "Work/Email"]);
        let mail = &bundle.items[0];
        assert_eq!(mail.folder, Some(1));
        assert!(mail.draft.favorite);
        assert_eq!(mail.draft.values["totp"], "JBSWY3DPEHPK3PXP");
        assert_eq!(mail.draft.fields.len(), 1);
        let card = &bundle.items[1].draft;
        assert_eq!(card.kind, ItemKind::Card);
        assert_eq!(card.values["expMonth"], "8");
        assert_eq!(card.fields[0].name, "PIN");
    }

    #[test]
    fn empty_folder_cycle_terminates_and_passwords_keep_spaces() {
        let root = json!({
            "folders": [{}],
            "items": [{
                "uuid": "i1", "title": "Spaced", "template_type": "login.default", "category": "login",
                "fields": [{"label": "Password", "type": "password", "value": " lead and trail ", "sensitive": 1}]
            }]
        });
        let bundle = super::parse(&root);
        assert_eq!(bundle.items.len(), 1);
        assert_eq!(bundle.items[0].draft.values["password"], " lead and trail ");
    }
}
