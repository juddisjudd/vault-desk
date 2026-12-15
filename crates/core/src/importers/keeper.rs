use serde_json::Value;

use super::{
    Builder, Table, add_field, add_note, add_uri, date_of, item, kv, list, note_if_empty, set, set_card_number,
    set_expiry, set_if_empty, ssh_key, str_of,
};
use crate::transfer::ImportBundle;
use crate::vault::{ItemDraft, ItemKind};

const HEADER_WORDS: &[&str] = &[
    "password",
    "pwd",
    "notes",
    "note",
    "extra",
    "username",
    "user name",
    "login",
    "url",
    "uri",
    "website",
    "title",
    "name",
    "email",
    "folder",
    "grouping",
    "comments",
    "favorite",
    "type",
    "reprompt",
    "fields",
    "collections",
    "totp",
    "otp",
    "otpauth",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
];

pub(crate) fn matches_csv(table: &Table) -> bool {
    !HEADER_WORDS.iter().any(|w| table.has(&[w])) && table.raw_rows().next().is_some_and(|r| r.len() >= 6)
}

pub(crate) fn parse_csv(table: &Table) -> ImportBundle {
    let mut out = table.builder("Keeper");
    for cells in table.raw_rows() {
        if cells.len() < 6 {
            out.skip();
            continue;
        }
        let mut d = super::login(&cells[1]);
        set(&mut d, "username", &cells[2]);
        set(&mut d, "password", &cells[3]);
        add_uri(&mut d, &cells[4]);
        add_note(&mut d, &cells[5]);
        for pair in cells.get(7..).unwrap_or(&[]).chunks(2) {
            let [name, value] = pair else { continue };
            if name == "TFC:Keeper" {
                set(&mut d, "totp", value);
            } else {
                kv(&mut d, name, value, false);
            }
        }
        out.push(d, &cells[0]);
    }
    out.finish()
}

fn field_key(key: &str) -> (&str, &str) {
    let Some(rest) = key.strip_prefix('$') else { return ("", key) };
    let (kind, name) = rest.split_once(':').unwrap_or((rest, ""));
    let name = match name.rsplit_once(':') {
        Some((head, tail)) if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) => head,
        _ if name.chars().all(|c| c.is_ascii_digit()) => "",
        _ => name,
    };
    (kind, name)
}

fn text_of(kind: &str, value: &Value) -> String {
    let g = |k: &str| str_of(value.get(k));
    let join = |keys: &[&str], sep: &str| {
        keys.iter().map(|k| g(k)).filter(|s| !s.trim().is_empty()).collect::<Vec<_>>().join(sep)
    };
    match kind {
        "name" => join(&["first", "middle", "last"], " "),
        "address" => join(&["street1", "street2", "city", "state", "zip", "country"], ", "),
        "phone" => {
            let mut s = String::new();
            if !g("region").is_empty() {
                s.push_str(&format!("({}) ", g("region")));
            }
            s.push_str(&g("number"));
            if !g("ext").is_empty() {
                s.push_str(&format!(" ext. {}", g("ext")));
            }
            if !g("type").is_empty() {
                s.push_str(&format!(" ({})", g("type")));
            }
            s
        }
        "bankAccount" => format!(
            "Type: {}, Account Number: {}, Routing Number: {}",
            g("accountType"),
            g("accountNumber"),
            g("routingNumber")
        ),
        "date" | "birthDate" | "expirationDate" => value.as_i64().map(date_of).unwrap_or_else(|| str_of(Some(value))),
        _ if value.is_object() || value.is_array() => value.to_string(),
        _ => str_of(Some(value)),
    }
}

fn custom_field(d: &mut ItemDraft, private_key: &mut String, kind: &str, name: &str, value: &Value) {
    let label = if name.is_empty() { kind } else { name };
    let g = |k: &str| str_of(value.get(k));
    match (d.kind, kind, name) {
        (_, "appFiller", _) => {}
        (ItemKind::Login, "oneTimeCode", _) => {
            if !set_if_empty(d, "totp", str_of(Some(value))) {
                add_field(d, "TOTP", str_of(Some(value)), true);
            }
        }
        (_, "oneTimeCode", _) => add_field(d, "TOTP", str_of(Some(value)), true),
        (ItemKind::Login, "url", _) => add_uri(d, str_of(Some(value))),
        (_, "url", _) => add_field(d, "URL", str_of(Some(value)), false),
        (_, "host", _) => {
            add_field(d, "Hostname", g("hostName"), false);
            add_field(d, "Port", g("port"), false);
        }
        (ItemKind::SshKey, "keyPair", _) => *private_key = g("privateKey"),
        (_, "keyPair", _) => {
            add_field(d, "Public key", g("publicKey"), false);
            add_field(d, "Private key", g("privateKey"), true);
        }
        (_, "securityQuestion", _) => {
            add_field(d, "Security question", g("question"), false);
            add_field(d, "Security question answer", g("answer"), true);
        }
        (ItemKind::Identity, "name", _) => {
            set(d, "firstName", g("first"));
            set(d, "middleName", g("middle"));
            set(d, "lastName", g("last"));
        }
        (ItemKind::Card, "paymentCard", _) => {
            set_card_number(d, &g("cardNumber"));
            set(d, "code", g("cardSecurityCode"));
            let expiry = g("cardExpirationDate");
            if !set_expiry(d, &expiry) {
                add_field(d, "Expiration date", expiry, false);
            }
        }
        (ItemKind::Card, "text", "cardholderName") => set(d, "cardholderName", str_of(Some(value))),
        (ItemKind::Card, "pinCode", _) => add_field(d, "PIN", str_of(Some(value)), true),
        (ItemKind::Identity, "accountNumber", "dlNumber") => set(d, "licenseNumber", str_of(Some(value))),
        (ItemKind::Identity, "accountNumber", "identityNumber") => set(d, "ssn", str_of(Some(value))),
        (ItemKind::Identity, "accountNumber", "passportNumber") => set(d, "passportNumber", str_of(Some(value))),
        (_, "pinCode" | "secret", _) => add_field(d, label, str_of(Some(value)), true),
        _ => add_field(d, label, text_of(kind, value), false),
    }
}

fn folder_part(name: &str) -> String {
    name.replace("\\\\", "-").replace('/', "-")
}

pub(crate) fn parse_json(root: &Value) -> ImportBundle {
    let mut out = Builder::new("Keeper");
    for r in list(root.get("records")) {
        let title = str_of(r.get("title"));
        let kind = match r.get("$type").and_then(Value::as_str).unwrap_or("") {
            "bankCard" => ItemKind::Card,
            "driverLicense" | "ssnCard" | "passport" => ItemKind::Identity,
            "sshKeys" => ItemKind::SshKey,
            _ => ItemKind::Login,
        };
        let mut d = item(kind, &title);
        let (user, password, url) = (str_of(r.get("login")), str_of(r.get("password")), str_of(r.get("login_url")));
        if kind == ItemKind::Login {
            set(&mut d, "username", &user);
            set(&mut d, "password", &password);
            add_uri(&mut d, &url);
        } else {
            add_field(&mut d, "Username", &user, false);
            add_field(&mut d, if kind == ItemKind::SshKey { "Passphrase" } else { "Password" }, &password, true);
            add_field(&mut d, "URL", &url, false);
        }
        add_note(&mut d, str_of(r.get("notes")));
        let mut private_key = String::new();
        for (key, value) in r.get("custom_fields").and_then(Value::as_object).into_iter().flatten() {
            let (kind, name) = field_key(key);
            match value.as_array() {
                Some(values) => values.iter().for_each(|v| custom_field(&mut d, &mut private_key, kind, name, v)),
                None => custom_field(&mut d, &mut private_key, kind, name, value),
            }
        }
        if d.kind == ItemKind::SshKey {
            let mut key = ssh_key(&title, &private_key);
            key.notes = std::mem::take(&mut d.notes);
            key.fields.append(&mut d.fields);
            d = key;
        }
        note_if_empty(&mut d);
        let folder = list(r.get("folders")).next().map(|f| {
            let shared = folder_part(&str_of(f.get("shared_folder")));
            let own = folder_part(&str_of(f.get("folder")));
            [shared, own].into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join("\\")
        });
        out.push(d, folder.as_deref().unwrap_or(""));
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::importers::Table;
    use crate::vault::{CustomFieldKind, ItemKind};

    #[test]
    fn reads_keeper_csv_without_header() {
        let csv = "\"Work\\Email\",\"Mail\",\"ann\",\"pw1\",\"https://mail.example\",\"hi\",\"\",\"TFC:Keeper\",\"otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP\",\"PIN\",\"1234\"\n\
\"\",\"Bank\",\"ann\",\"pw2\",\"https://bank.example\",\"\"\n";
        let table = Table::read(csv).unwrap();
        assert!(super::matches_csv(&table));
        let bundle = super::parse_csv(&table);
        assert_eq!(bundle.items.len(), 2);
        assert_eq!(bundle.folders, vec!["Work", "Work/Email"]);
        assert!(bundle.items[0].draft.values["totp"].starts_with("otpauth://"));
        assert_eq!(bundle.items[0].draft.fields[0].name, "PIN");
        assert_eq!(bundle.items[1].folder, None);
    }

    #[test]
    fn reads_keeper_json_records() {
        let root = json!({"shared_folders":[{"uid":"sf1","path":"Team"}],"records":[
            {"uid":"r1","$type":"login","title":"Mail","login":"ann","password":"pw1","login_url":"https://mail.example","notes":"hi",
             "custom_fields":{"$oneTimeCode::1":"otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP","$pinCode::1":"1234","Favorite color":"blue"},
             "folders":[{"folder":"Work\\Email"}]},
            {"uid":"r2","$type":"bankCard","title":"Visa","custom_fields":{"$paymentCard::1":{"cardNumber":"4111111111111111","cardExpirationDate":"08/2027","cardSecurityCode":"123"},
             "$text:cardholderName:1":"Ann Lee"},"folders":[{"shared_folder":"Team"}]},
            {"uid":"r3","$type":"passport","title":"Passport","custom_fields":{"$name::1":{"first":"Ann","last":"Lee"},"$accountNumber:passportNumber:1":"X123"}}
        ]});
        let bundle = super::parse_json(&root);
        assert_eq!(bundle.items.len(), 3);
        assert_eq!(bundle.folders, vec!["Work", "Work/Email", "Team"]);
        let mail = &bundle.items[0].draft;
        assert!(mail.values["totp"].starts_with("otpauth://"));
        assert!(mail.fields.iter().any(|f| f.name == "pinCode" && f.kind == CustomFieldKind::Hidden));
        assert!(mail.fields.iter().any(|f| f.name == "Favorite color" && f.value == "blue"));
        let card = &bundle.items[1].draft;
        assert_eq!(card.kind, ItemKind::Card);
        assert_eq!(card.values["cardholderName"], "Ann Lee");
        assert_eq!(card.values["expMonth"], "8");
        let passport = &bundle.items[2].draft;
        assert_eq!(passport.values["passportNumber"], "X123");
        assert_eq!(passport.values["lastName"], "Lee");
    }
}
