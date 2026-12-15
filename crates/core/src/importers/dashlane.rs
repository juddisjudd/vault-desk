use super::{
    Builder, Row, Table, Zip, add_note, add_uri, item, kv, login, note, note_if_empty, set, set_card_number,
    set_expiry, set_if_empty, split_name,
};
use crate::error::Result;
use crate::transfer::ImportBundle;
use crate::vault::{ItemDraft, ItemKind};

const FILES: [&str; 5] = ["credentials.csv", "securenotes.csv", "payments.csv", "ids.csv", "personalInfo.csv"];

#[derive(Clone, Copy)]
enum Kind {
    Credentials,
    Notes,
    Payments,
    Ids,
    Personal,
}

fn kind(table: &Table) -> Option<Kind> {
    Some(if table.has(&["username", "username2", "username3", "title", "password", "note", "url", "category"]) {
        Kind::Credentials
    } else if table.starts_with(&["title", "note"])
        && table.headers.len() <= 3
        && table.headers.get(2).is_none_or(|h| h == "category")
    {
        Kind::Notes
    } else if table.starts_with(&["type", "account_name"]) {
        Kind::Payments
    } else if table.starts_with(&["type", "number"]) {
        Kind::Ids
    } else if table.starts_with(&["type", "title", "first_name"]) {
        Kind::Personal
    } else {
        return None;
    })
}

pub(crate) fn matches(table: &Table) -> bool {
    kind(table).is_some()
}

pub(crate) fn parse(table: &Table) -> ImportBundle {
    let mut out = table.builder("Dashlane");
    read(table, &mut out);
    out.finish()
}

pub(crate) fn from_zip(zip: &Zip) -> Result<Option<ImportBundle>> {
    let mut out = Builder::new("Dashlane");
    let mut found = false;
    for file in FILES {
        let Some(text) = zip.text(file) else { continue };
        let table = Table::read(&text)?;
        out.skipped += table.broken;
        found |= read(&table, &mut out);
    }
    Ok(found.then(|| out.finish()))
}

fn read(table: &Table, out: &mut Builder) -> bool {
    match kind(table) {
        Some(Kind::Credentials) => table.rows().for_each(|row| credential(&row, out)),
        Some(Kind::Notes) => table.rows().for_each(|row| secure_note(&row, out)),
        Some(Kind::Payments) => table.rows().for_each(|row| payment(&row, out)),
        Some(Kind::Ids) => table.rows().for_each(|row| id(&row, out)),
        Some(Kind::Personal) => personal(table, out),
        None => return false,
    }
    true
}

fn extras(d: &mut ItemDraft, row: &Row, known: &[&str]) {
    for (name, value) in row.extra(known) {
        kv(d, name, value, false);
    }
}

fn credential(row: &Row, out: &mut Builder) {
    const KNOWN: &[&str] = &["username", "title", "password", "note", "url", "category", "otpsecret", "otpurl"];
    let mut d = login(row.get("title"));
    set(&mut d, "username", row.get("username"));
    set(&mut d, "password", row.get("password"));
    add_uri(&mut d, row.get("url"));
    add_note(&mut d, row.get("note"));
    let otp = row.get("otpurl");
    set(&mut d, "totp", if otp.trim().is_empty() { row.get("otpsecret") } else { otp });
    extras(&mut d, row, KNOWN);
    note_if_empty(&mut d);
    out.push(d, row.get("category"));
}

fn secure_note(row: &Row, out: &mut Builder) {
    let mut d = note(row.get("title"));
    add_note(&mut d, row.get("note"));
    extras(&mut d, row, &["title", "note", "category"]);
    out.push(d, row.get("category"));
}

fn payment(row: &Row, out: &mut Builder) {
    let name = if row.get("name").trim().is_empty() { row.get("account_name") } else { row.get("name") };
    let mut d = match row.get("type") {
        "payment_card" | "credit_card" => {
            const KNOWN: &[&str] =
                &["type", "name", "account_name", "cc_number", "code", "expiration_month", "expiration_year", "note"];
            let mut d = item(ItemKind::Card, name);
            set(&mut d, "cardholderName", row.get("account_name"));
            set_card_number(&mut d, row.get("cc_number"));
            set(&mut d, "code", row.get("code"));
            set_expiry(&mut d, &format!("{}/{}", row.get("expiration_month"), row.get("expiration_year")));
            extras(&mut d, row, KNOWN);
            d
        }
        _ => {
            let mut d = note(name);
            extras(&mut d, row, &["name", "note"]);
            d
        }
    };
    add_note(&mut d, row.get("note"));
    out.push(d, "");
}

fn id(row: &Row, out: &mut Builder) {
    let kind = row.get("type");
    let mut d = item(ItemKind::Identity, &format!("{} {}", row.get("name"), kind));
    let number = row.get("number");
    match kind {
        "passport" => set(&mut d, "passportNumber", number),
        "social_security" => set(&mut d, "ssn", number),
        "license" => {
            set(&mut d, "licenseNumber", number);
            set(&mut d, "state", row.get("state"));
        }
        _ => set(&mut d, "licenseNumber", number),
    }
    if kind != "tax_number" {
        split_name(&mut d, row.get("name"));
    }
    extras(&mut d, row, &["type", "number", "name", if kind == "license" { "state" } else { "" }]);
    out.push(d, "");
}

fn personal(table: &Table, out: &mut Builder) {
    let names = table.rows().filter(|r| r.get("type") == "name").count();
    if names != 1 {
        for row in table.rows() {
            let title = match row.get("type") {
                "name" => full_name(&row),
                _ => row.get("item_name").to_string(),
            };
            let mut d = note(&title);
            extras(&mut d, &row, &[]);
            out.push(d, "");
        }
        return;
    }
    let mut d = item(ItemKind::Identity, "");
    for row in table.rows() {
        let known: &[&str] = match row.get("type") {
            "name" => {
                d.name = full_name(&row);
                set(&mut d, "title", row.get("title"));
                set(&mut d, "firstName", row.get("first_name"));
                set(&mut d, "middleName", row.get("middle_name"));
                set(&mut d, "lastName", row.get("last_name"));
                set(&mut d, "username", row.get("login"));
                &["type", "title", "first_name", "middle_name", "last_name", "login"]
            }
            "email" => {
                if !set_if_empty(&mut d, "email", row.get("email")) {
                    kv(&mut d, "Email", row.get("email"), false);
                }
                &["type", "email"]
            }
            "number" => {
                if !set_if_empty(&mut d, "phone", row.get("phone_number")) {
                    kv(&mut d, "Phone", row.get("phone_number"), false);
                }
                &["type", "phone_number"]
            }
            "address" => {
                if d.values.contains_key("address1") {
                    let parts = ["address", "city", "state", "zip", "country"]
                        .iter()
                        .map(|k| row.get(k).trim())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(", ");
                    kv(&mut d, "Address", &parts, false);
                } else {
                    set(&mut d, "address1", row.get("address"));
                    set(&mut d, "city", row.get("city"));
                    set(&mut d, "state", row.get("state"));
                    set(&mut d, "postalCode", row.get("zip"));
                    set(&mut d, "country", row.get("country"));
                }
                &["type", "address", "city", "state", "zip", "country"]
            }
            _ => &["type"],
        };
        extras(&mut d, &row, known);
    }
    out.push(d, "");
}

fn full_name(row: &Row) -> String {
    ["title", "first_name", "middle_name", "last_name"]
        .iter()
        .map(|k| row.get(k).trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use crate::importers::{Table, from_zip};
    use crate::vault::ItemKind;

    const CREDENTIALS: &str = "username,username2,username3,title,password,note,url,category,otpUrl\n\
ann,ann.alt,,Mail,pw1,hi,https://mail.example,Work/Email,otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP\n";
    const NOTES: &str = "title,note\nWifi,code 1234\n";
    const PAYMENTS: &str = "type,account_name,account_holder,cc_number,code,expiration_month,expiration_year,routing_number,account_number,country,issuing_bank,note,name\n\
payment_card,Ann Lee,,4111111111111111,123,8,2027,,,US,,,Visa\n";
    const PERSONAL: &str = "type,title,first_name,middle_name,last_name,login,date_of_birth,place_of_birth,email,email_type,item_name,phone_number,address,country,state,city,zip,address_recipient,address_building,address_apartment,address_floor,address_door_code,job_title,url\n\
name,Ms,Ann,,Lee,annlee,1990-1-1,,,,,,,,,,,,,,,,,\n\
email,,,,,,,,ann@example.com,personal,Personal,,,,,,,,,,,,,\n";

    #[test]
    fn reads_a_dashlane_zip_of_csv_files() {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, body) in [
            ("credentials.csv", CREDENTIALS),
            ("securenotes.csv", NOTES),
            ("payments.csv", PAYMENTS),
            ("personalInfo.csv", PERSONAL),
        ] {
            zip.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        let bytes = zip.finish().unwrap().into_inner();
        let bundle = from_zip(&bytes).unwrap();
        assert_eq!(bundle.source, "Dashlane");
        assert_eq!(bundle.items.len(), 4);
        let mail = &bundle.items[0].draft;
        assert!(mail.values["totp"].starts_with("otpauth://"));
        assert!(mail.fields.iter().any(|f| f.name == "username2" && f.value == "ann.alt"));
        assert_eq!(bundle.items[1].draft.kind, ItemKind::SecureNote);
        let card = &bundle.items[2].draft;
        assert_eq!((card.values["brand"].as_str(), card.values["expMonth"].as_str()), ("Visa", "8"));
        let me = &bundle.items[3].draft;
        assert_eq!(me.kind, ItemKind::Identity);
        assert_eq!(me.name, "Ms Ann Lee");
        assert_eq!(me.values["email"], "ann@example.com");
        assert!(me.fields.iter().any(|f| f.name == "date_of_birth"));
    }

    #[test]
    fn reads_a_single_dashlane_csv() {
        let table = Table::read(CREDENTIALS).unwrap();
        assert!(super::matches(&table));
        assert_eq!(super::parse(&table).folders, vec!["Work", "Work/Email"]);
    }
}
