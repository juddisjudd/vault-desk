use serde_json::Value;

use super::{
    Builder, add_field, add_note, add_uri, date_of, item, kv, list, login, note, set, set_card_number, ssh_key, str_of,
};
use crate::error::{Error, Result};
use crate::transfer::ImportBundle;
use crate::vault::{ItemDraft, ItemKind};

const IDENTITY_KEYS: &[&str] = &[
    "fullName",
    "firstName",
    "middleName",
    "lastName",
    "email",
    "phoneNumber",
    "company",
    "socialSecurityNumber",
    "passportNumber",
    "licenseNumber",
    "organization",
    "streetAddress",
    "floor",
    "county",
    "city",
    "stateOrProvince",
    "zipOrPostalCode",
    "countryOrRegion",
];

const IDENTITY_LISTS: &[&str] =
    &["extraPersonalDetails", "extraAddressDetails", "extraContactDetails", "extraWorkDetails"];

pub(crate) fn parse(root: &Value) -> Result<ImportBundle> {
    if root.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(Error::Unsupported(
            "This Proton Pass export is encrypted. Export it again without PGP encryption.".into(),
        ));
    }
    let mut out = Builder::new("Proton Pass");
    for vault in root.get("vaults").and_then(Value::as_object).into_iter().flat_map(|v| v.values()) {
        let folder = str_of(vault.get("name"));
        for raw in list(vault.get("items")) {
            if raw.get("state").and_then(Value::as_u64) == Some(2) {
                out.skip();
                continue;
            }
            match draft(raw) {
                Some(d) => out.push(d, &folder),
                None => out.skip(),
            }
        }
    }
    Ok(out.finish())
}

fn draft(raw: &Value) -> Option<ItemDraft> {
    let data = raw.get("data")?;
    let meta = data.get("metadata");
    let name = str_of(meta.and_then(|m| m.get("name")));
    let content = data.get("content").unwrap_or(&Value::Null);
    let c = |key: &str| str_of(content.get(key));
    let mut d = match data.get("type")?.as_str()? {
        "login" => {
            let mut d = login(&name);
            let (user, email) = (c("itemUsername"), c("itemEmail"));
            if user.trim().is_empty() {
                set(&mut d, "username", &email);
            } else {
                set(&mut d, "username", &user);
                kv(&mut d, "email", &email, false);
            }
            set(&mut d, "password", c("password"));
            set(&mut d, "totp", c("totpUri"));
            for uri in list(content.get("urls")) {
                add_uri(&mut d, str_of(Some(uri)));
            }
            d
        }
        "alias" => {
            let mut d = login(&name);
            set(&mut d, "username", str_of(raw.get("aliasEmail")));
            d
        }
        "creditCard" => {
            let mut d = item(ItemKind::Card, &name);
            set(&mut d, "cardholderName", c("cardholderName"));
            set_card_number(&mut d, &c("number"));
            set(&mut d, "code", c("verificationNumber"));
            if let Some((year, month)) = c("expirationDate").split_once('-') {
                set(&mut d, "expYear", year);
                set(&mut d, "expMonth", month.trim_start_matches('0'));
            }
            add_field(&mut d, "PIN", c("pin"), true);
            d
        }
        "identity" => identity(&name, content),
        "sshKey" => ssh_key(&name, &c("privateKey")),
        "wifi" => {
            let mut d = note(&name);
            kv(&mut d, "SSID", c("ssid"), false);
            kv(&mut d, "Password", c("password"), true);
            let security = match content.get("security").and_then(Value::as_u64) {
                Some(1) => "WPA",
                Some(2) => "WPA2",
                Some(3) => "WPA3",
                Some(4) => "WEP",
                _ => "Unknown",
            };
            kv(&mut d, "Security", security, false);
            d
        }
        "note" | "custom" => note(&name),
        _ => {
            let mut d = note(&name);
            for (key, value) in content.as_object().into_iter().flatten() {
                if value.is_string() || value.is_number() {
                    kv(&mut d, key, str_of(Some(value)), false);
                }
            }
            d
        }
    };
    add_note(&mut d, str_of(meta.and_then(|m| m.get("note"))));
    d.favorite = raw.get("pinned").and_then(Value::as_bool).unwrap_or(false);
    for f in list(data.get("extraFields")) {
        extra_field(&mut d, f);
    }
    for section in list(content.get("sections")).chain(list(content.get("extraSections"))) {
        for f in list(section.get("sectionFields")) {
            extra_field(&mut d, f);
        }
    }
    Some(d)
}

fn identity(name: &str, content: &Value) -> ItemDraft {
    let c = |key: &str| str_of(content.get(key));
    let mut d = item(ItemKind::Identity, name);
    let full = c("fullName");
    let parts: Vec<&str> = full.split_whitespace().collect();
    if let [first, middle @ .., last] = parts.as_slice() {
        set(&mut d, "firstName", first);
        set(&mut d, "middleName", middle.join(" "));
        set(&mut d, "lastName", last);
    } else {
        set(&mut d, "firstName", if full.trim().is_empty() { c("firstName") } else { full.clone() });
        set(&mut d, "middleName", c("middleName"));
        set(&mut d, "lastName", c("lastName"));
    }
    set(&mut d, "email", c("email"));
    set(&mut d, "phone", c("phoneNumber"));
    set(&mut d, "company", c("company"));
    set(&mut d, "ssn", c("socialSecurityNumber"));
    set(&mut d, "passportNumber", c("passportNumber"));
    set(&mut d, "licenseNumber", c("licenseNumber"));
    set(&mut d, "address1", c("organization"));
    set(&mut d, "address2", c("streetAddress"));
    set(&mut d, "address3", format!("{} {}", c("floor"), c("county")));
    set(&mut d, "city", c("city"));
    set(&mut d, "state", c("stateOrProvince"));
    set(&mut d, "postalCode", c("zipOrPostalCode"));
    set(&mut d, "country", c("countryOrRegion"));
    for (key, value) in content.as_object().into_iter().flatten() {
        if let Some(text) = value.as_str()
            && !IDENTITY_KEYS.contains(&key.as_str())
        {
            kv(&mut d, key, text, false);
        }
    }
    for key in IDENTITY_LISTS {
        for f in list(content.get(*key)) {
            extra_field(&mut d, f);
        }
    }
    d
}

fn extra_field(d: &mut ItemDraft, f: &Value) {
    let name = str_of(f.get("fieldName"));
    let data = f.get("data");
    let get = |key: &str| str_of(data.and_then(|v| v.get(key)));
    match f.get("type").and_then(Value::as_str).unwrap_or("") {
        "hidden" => kv(d, &name, get("content"), true),
        "totp" => kv(d, &name, get("totpUri"), true),
        "timestamp" => {
            let stamp = data.and_then(|v| v.get("timestamp"));
            let text = stamp.and_then(Value::as_i64).map(date_of).unwrap_or_else(|| str_of(stamp));
            kv(d, &name, text, false)
        }
        _ => kv(d, &name, get("content"), false),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::vault::{CustomFieldKind, ItemKind};

    #[test]
    fn reads_proton_pass_vaults_and_skips_trash() {
        let root = json!({"version":"1.20.0","userId":"u","encrypted":false,"vaults":{"v1":{"name":"Work","items":[
            {"itemId":"i1","state":1,"pinned":true,"aliasEmail":null,"data":{"type":"login",
             "metadata":{"name":"Mail","note":"hi"},"extraFields":[{"fieldName":"PIN","type":"hidden","data":{"content":"1234"}}],
             "content":{"itemUsername":"ann","itemEmail":"ann@example.com","password":"pw1","urls":["https://mail.example"],
                        "totpUri":"otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP","passkeys":[]}}},
            {"itemId":"i2","state":1,"pinned":false,"data":{"type":"creditCard","metadata":{"name":"Visa","note":""},"extraFields":[],
             "content":{"cardholderName":"Ann Lee","number":"4111111111111111","verificationNumber":"123","expirationDate":"2027-08","pin":""}}},
            {"itemId":"i3","state":2,"pinned":false,"data":{"type":"note","metadata":{"name":"Old","note":"x"},"extraFields":[],"content":{}}},
            {"itemId":"i4","state":1,"pinned":false,"data":{"type":"identity","metadata":{"name":"Me","note":""},"extraFields":[],
             "content":{"fullName":"Ann Marie Lee","email":"ann@example.com","city":"Springfield","birthdate":"1990-01-01",
                        "extraPersonalDetails":[{"fieldName":"Nickname","type":"text","data":{"content":"Annie"}}]}}}
        ]}}});
        let bundle = super::parse(&root).unwrap();
        assert_eq!(bundle.items.len(), 3);
        assert_eq!(bundle.skipped, 1);
        assert_eq!(bundle.folders, vec!["Work"]);
        let mail = &bundle.items[0].draft;
        assert!(mail.favorite);
        assert_eq!(mail.values["username"], "ann");
        assert!(mail.fields.iter().any(|f| f.name == "email"));
        assert!(mail.fields.iter().any(|f| f.name == "PIN" && f.kind == CustomFieldKind::Hidden));
        let card = &bundle.items[1].draft;
        assert_eq!(card.values["expMonth"], "8");
        assert!(card.fields.is_empty());
        let me = &bundle.items[2].draft;
        assert_eq!(me.kind, ItemKind::Identity);
        assert_eq!(me.values["middleName"], "Marie");
        assert!(me.fields.iter().any(|f| f.name == "birthdate"));
        assert!(me.fields.iter().any(|f| f.name == "Nickname"));
        assert!(super::parse(&json!({"encrypted":true,"vaults":{}})).is_err());
    }
}
