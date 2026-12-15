use serde_json::Value;

use super::{
    Builder, add_field, add_note, add_uri, date_of, item, kv, list, note_if_empty, set, set_card_number, set_if_empty,
    split_name, ssh_key, str_of,
};
use crate::error::{Error, Result};
use crate::transfer::ImportBundle;
use crate::vault::{CustomField, CustomFieldKind, ItemDraft, ItemKind, PasswordHistoryEntry};

const MAX_HISTORY: usize = 5;

pub(crate) fn parse(data: &Value) -> Result<ImportBundle> {
    let accounts: Vec<&Value> = list(data.get("accounts")).collect();
    if accounts.is_empty() {
        return Err(Error::Protocol("This 1Password export has no accounts.".into()));
    }
    let mut out = Builder::new("1Password");
    for account in accounts {
        for vault in list(account.get("vaults")) {
            for raw in list(vault.get("items")) {
                if raw.get("state").and_then(Value::as_str) == Some("trashed") {
                    continue;
                }
                match draft(raw) {
                    Some((d, folder)) => out.push(d, &folder),
                    None => out.skip(),
                }
            }
        }
    }
    Ok(out.finish())
}

struct Field<'a> {
    id: String,
    title: String,
    name: String,
    kind: &'a str,
    value: String,
    concealed: bool,
    guarded: bool,
    raw: &'a Value,
}

fn field<'a>(section_title: &str, f: &'a Value) -> Option<Field<'a>> {
    let (kind, raw) = f.get("value")?.as_object()?.iter().next()?;
    let value = match kind.as_str() {
        "email" => str_of(raw.get("email_address")),
        "date" => raw.as_i64().map(date_of).unwrap_or_default(),
        "monthYear" => str_of(Some(raw)),
        "address" => ["street", "city", "state", "zip", "country"]
            .iter()
            .map(|k| str_of(raw.get(*k)))
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(", "),
        "sshKey" => str_of(raw.get("metadata").and_then(|m| m.get("privateKey")).or(raw.get("privateKey"))),
        _ => str_of(Some(raw)),
    };
    if value.trim().is_empty() {
        return None;
    }
    let title = str_of(f.get("title"));
    let name = if title.trim().is_empty() { section_title.to_string() } else { title.clone() };
    let guarded = f.get("guarded").and_then(Value::as_bool).unwrap_or(false);
    Some(Field {
        id: str_of(f.get("id")),
        title: title.to_lowercase(),
        name,
        kind,
        value,
        concealed: kind == "concealed",
        guarded,
        raw,
    })
}

fn draft(raw: &Value) -> Option<(ItemDraft, String)> {
    let category = raw.get("categoryUuid").and_then(Value::as_str).unwrap_or("");
    let kind = match category {
        "002" | "101" => ItemKind::Card,
        "003" | "100" | "111" | "113" => ItemKind::SecureNote,
        "004" | "103" | "104" | "105" | "106" | "107" | "108" => ItemKind::Identity,
        "114" => ItemKind::SshKey,
        _ => ItemKind::Login,
    };
    let overview = raw.get("overview");
    let details = raw.get("details");
    let name = str_of(overview.and_then(|o| o.get("title")));
    let mut d = item(if kind == ItemKind::SshKey { ItemKind::SecureNote } else { kind }, &name);
    d.favorite = raw.get("favIndex").and_then(Value::as_i64) == Some(1);
    add_note(&mut d, str_of(details.and_then(|v| v.get("notesPlain"))).trim_end());
    for u in list(overview.and_then(|o| o.get("urls"))) {
        add_uri(&mut d, str_of(u.get("url")));
    }
    if category == "005" {
        set(&mut d, "password", str_of(details.and_then(|v| v.get("password"))));
    }
    for f in list(details.and_then(|v| v.get("loginFields"))) {
        let value = str_of(f.get("value"));
        let designation = f.get("designation").and_then(Value::as_str).unwrap_or("");
        if matches!(designation, "username" | "password") && !value.is_empty() {
            if d.kind == ItemKind::SecureNote {
                d.kind = ItemKind::Login;
            }
            set(&mut d, designation, &value);
            continue;
        }
        match f.get("fieldType").and_then(Value::as_str) {
            Some("C") => d.fields.push(CustomField {
                name: str_of(f.get("name")),
                value: (!value.is_empty()).to_string(),
                kind: CustomFieldKind::Boolean,
                linked_id: None,
            }),
            Some("P") => kv(&mut d, str_of(f.get("name")), &value, true),
            _ => kv(&mut d, str_of(f.get("name")), &value, false),
        }
    }
    let mut private_key = String::new();
    for section in list(details.and_then(|v| v.get("sections"))) {
        let section_title = str_of(section.get("title"));
        for f in list(section.get("fields")).filter_map(|f| field(&section_title, f)) {
            if f.raw.is_object() && f.kind == "email" {
                add_field(&mut d, "provider", str_of(f.raw.get("provider")), false);
            }
            d.reprompt |= f.guarded;
            if f.kind == "sshKey" {
                private_key = f.value;
                continue;
            }
            if !place(&mut d, category, &f) {
                kv(&mut d, &f.name, &f.value, f.concealed);
            }
        }
    }
    history(&mut d, details);
    if kind == ItemKind::SshKey && !private_key.is_empty() {
        let mut key = ssh_key(&name, &private_key);
        key.notes = std::mem::take(&mut d.notes);
        key.fields.append(&mut d.fields);
        key.favorite = d.favorite;
        d = key;
    }
    note_if_empty(&mut d);
    let folder = list(overview.and_then(|o| o.get("tags"))).next().map(|t| str_of(Some(t))).unwrap_or_default();
    Some((d, folder))
}

fn place(d: &mut ItemDraft, category: &str, f: &Field) -> bool {
    let (id, title, value) = (f.id.as_str(), f.title.as_str(), f.value.as_str());
    match d.kind {
        ItemKind::Login => match () {
            _ if title == "username" || title == "password" => set_if_empty(d, title, value),
            _ if id.starts_with("TOTP_") || f.kind == "totp" => set_if_empty(d, "totp", value),
            _ if category == "110" && id == "url" => {
                add_uri(d, value);
                true
            }
            _ if category == "112" && title == "credential" => set_if_empty(d, "password", value),
            _ if category == "112" && title == "hostname" => {
                add_uri(d, value);
                true
            }
            _ => false,
        },
        ItemKind::Card => match id {
            "ccnum" => {
                set_card_number(d, value);
                true
            }
            "cvv" => set_if_empty(d, "code", value),
            "cardholder" | "owner" => set_if_empty(d, "cardholderName", value),
            "type" => true,
            "expiry" if value.len() == 6 && value.bytes().all(|b| b.is_ascii_digit()) => {
                set(d, "expYear", &value[..4]);
                set(d, "expMonth", value[4..].trim_start_matches('0'));
                true
            }
            _ => false,
        },
        ItemKind::Identity => identity(d, category, f),
        _ => false,
    }
}

fn identity(d: &mut ItemDraft, category: &str, f: &Field) -> bool {
    let value = f.value.as_str();
    if f.kind == "address" {
        let g = |k: &str| str_of(f.raw.get(k));
        set(d, "address1", g("street"));
        set(d, "city", g("city"));
        set(d, "state", g("state"));
        set(d, "postalCode", g("zip"));
        set(d, "country", g("country").to_uppercase());
        return true;
    }
    if f.kind == "email" {
        return set_if_empty(d, "email", value);
    }
    let key = match (category, f.id.as_str()) {
        (_, "firstname") => "firstName",
        (_, "lastname") => "lastName",
        (_, "initial") => "middleName",
        (_, "defphone") | ("105", "phone") => "phone",
        (_, "company") | ("105", "org_name") | ("107", "company_name") => "company",
        (_, "email") => "email",
        (_, "username") => "username",
        ("103", "country") | ("104", "country") | ("106", "issuing_country") => "country",
        ("103", "state") | ("104", "state") => "state",
        ("103", "number") => "licenseNumber",
        ("106", "number") => "passportNumber",
        ("108", "number") => "ssn",
        ("103" | "104" | "105" | "106" | "107" | "108", "fullname" | "name" | "member_name") => {
            if d.values.contains_key("firstName") {
                return false;
            }
            split_name(d, value);
            return true;
        }
        _ => return false,
    };
    set_if_empty(d, key, value)
}

fn history(d: &mut ItemDraft, details: Option<&Value>) {
    let mut entries: Vec<(i64, String)> = list(details.and_then(|v| v.get("passwordHistory")))
        .filter_map(|h| {
            let value = str_of(h.get("value"));
            let time = h.get("time").and_then(Value::as_i64)?;
            (!value.is_empty()).then_some((if time >= 1_000_000_000_000 { time / 1000 } else { time }, value))
        })
        .collect();
    entries.sort_by_key(|(time, _)| std::cmp::Reverse(*time));
    for (time, password) in entries.into_iter().take(MAX_HISTORY) {
        let last_used = jiff::Timestamp::from_second(time).map(|t| t.to_string()).unwrap_or_default();
        d.password_history.push(PasswordHistoryEntry { password, last_used });
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use serde_json::json;

    use crate::importers::from_zip;
    use crate::vault::{CustomFieldKind, ItemKind};

    fn export() -> serde_json::Value {
        json!({"accounts":[{"attrs":{"name":"A"},"vaults":[{"attrs":{"name":"Personal"},"items":[
            {"uuid":"u1","favIndex":1,"state":"active","categoryUuid":"001",
             "overview":{"title":"Mail","urls":[{"label":"website","url":"https://mail.example"}],"tags":["Work/Mail"]},
             "details":{"notesPlain":"hi\n","loginFields":[
                {"designation":"username","value":"ann","name":"u","fieldType":"T"},
                {"designation":"password","value":"pw1","name":"p","fieldType":"P"},
                {"value":"✓","name":"remember","fieldType":"C"}],
              "sections":[{"title":"","fields":[{"title":"one-time password","id":"TOTP_x1","value":{"totp":"otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP"}},
                                               {"title":"recovery code","id":"r1","value":{"concealed":"abc-def"}}]}],
              "passwordHistory":[{"value":"old1","time":1600000000},{"value":"old2","time":1700000000000i64}]}},
            {"uuid":"u2","favIndex":0,"state":"active","categoryUuid":"002","overview":{"title":"Visa"},"details":{"sections":[{"title":"","fields":[
                {"id":"cardholder","title":"cardholder name","value":{"string":"Ann Lee"}},
                {"id":"ccnum","title":"number","value":{"creditCardNumber":"4111111111111111"}},
                {"id":"cvv","title":"verification number","value":{"concealed":"123"}},
                {"id":"expiry","title":"expiry date","value":{"monthYear":202708}}]}]}},
            {"uuid":"u3","favIndex":0,"state":"active","categoryUuid":"106","overview":{"title":"Passport"},"details":{"sections":[{"title":"","fields":[
                {"id":"fullname","title":"full name","value":{"string":"Ann Marie Lee"}},
                {"id":"number","title":"number","value":{"string":"X123"}},
                {"id":"issuing_country","title":"issuing country","value":{"string":"nz"}}]}]}},
            {"uuid":"u4","favIndex":0,"state":"active","categoryUuid":"003","overview":{"title":"Plan"},"details":{"notesPlain":"Step one"}}
        ]}]}]})
    }

    #[test]
    fn reads_1password_1pux_items() {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file("export.attributes", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(b"{}").unwrap();
        zip.start_file("export.data", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(export().to_string().as_bytes()).unwrap();
        let bundle = from_zip(&zip.finish().unwrap().into_inner()).unwrap();
        assert_eq!(bundle.source, "1Password");
        assert_eq!(bundle.items.len(), 4);
        assert_eq!(bundle.folders, vec!["Work", "Work/Mail"]);
        let mail = &bundle.items[0];
        assert_eq!(mail.folder, Some(1));
        assert!(mail.draft.favorite);
        assert_eq!(mail.draft.notes, "hi");
        assert_eq!(mail.draft.values["username"], "ann");
        assert!(mail.draft.values["totp"].starts_with("otpauth://"));
        assert!(mail.draft.fields.iter().any(|f| f.kind == CustomFieldKind::Boolean && f.value == "true"));
        assert!(mail.draft.fields.iter().any(|f| f.name == "recovery code" && f.kind == CustomFieldKind::Hidden));
        assert_eq!(mail.draft.password_history[0].password, "old2");
        let card = &bundle.items[1].draft;
        assert_eq!(card.kind, ItemKind::Card);
        assert_eq!((card.values["expMonth"].as_str(), card.values["expYear"].as_str()), ("8", "2027"));
        assert_eq!(card.values["brand"], "Visa");
        assert!(card.fields.is_empty());
        let passport = &bundle.items[2].draft;
        assert_eq!(passport.kind, ItemKind::Identity);
        assert_eq!(passport.values["passportNumber"], "X123");
        assert_eq!(passport.values["middleName"], "Marie");
        assert_eq!(bundle.items[3].draft.kind, ItemKind::SecureNote);
    }
}
