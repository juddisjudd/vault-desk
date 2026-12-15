use super::{Table, add_note, add_uri, kv, login, note, set, set_card_number};
use crate::transfer::ImportBundle;
use crate::vault::{ItemDraft, ItemKind};

pub(crate) fn matches(table: &Table) -> bool {
    table.has(&["url", "username", "password", "extra", "name", "grouping"])
}

pub(crate) fn parse(table: &Table) -> ImportBundle {
    let mut out = table.builder("LastPass");
    for row in table.rows() {
        let url = row.get("url");
        let extra = row.get("extra");
        let mut d = if url == "http://sn" {
            structured_note(row.get("name"), extra)
        } else {
            let mut d = login(row.get("name"));
            set(&mut d, "username", row.get("username"));
            set(&mut d, "password", row.get("password"));
            set(&mut d, "totp", row.get("totp"));
            add_uri(&mut d, url);
            add_note(&mut d, extra);
            d
        };
        d.favorite = row.get("fav") == "1";
        let folder: String = row.get("grouping").chars().filter(|c| !c.is_control()).collect();
        out.push(d, if folder == "(none)" { "" } else { &folder });
    }
    out.finish()
}

fn structured_note(name: &str, extra: &str) -> ItemDraft {
    let Some(rest) = extra.strip_prefix("NoteType:") else {
        let mut d = note(name);
        add_note(&mut d, extra);
        return d;
    };
    let (kind_name, body) = rest.split_once('\n').unwrap_or((rest, ""));
    let mut pairs: Vec<(&str, String)> = Vec::new();
    let mut notes = String::new();
    let mut lines = body.lines();
    while let Some(line) = lines.next() {
        if let Some(text) = line.strip_prefix("Notes:") {
            notes = std::iter::once(text).chain(lines.by_ref()).collect::<Vec<_>>().join("\n");
            break;
        }
        if let Some((key, value)) = line.split_once(':')
            && !key.trim().is_empty()
            && !key.starts_with('-')
        {
            pairs.push((key.trim(), value.trim().to_string()));
        } else if let Some((_, prev)) = pairs.last_mut() {
            if !prev.is_empty() {
                prev.push('\n');
            }
            prev.push_str(line);
        }
    }
    pairs.retain(|(_, value)| !value.trim().trim_matches(',').is_empty());
    let kind = match kind_name.trim() {
        "Credit Card" => ItemKind::Card,
        "Address" => ItemKind::Identity,
        _ => ItemKind::SecureNote,
    };
    let mut d = ItemDraft::new(kind);
    d.name = name.trim().to_string();
    add_note(&mut d, &notes);
    for (key, value) in pairs {
        let target = match (kind, key) {
            (_, "Language") => continue,
            (ItemKind::Card, "Name on Card") => "cardholderName",
            (ItemKind::Card, "Type") => "brand",
            (ItemKind::Card, "Number") => {
                set_card_number(&mut d, &value);
                continue;
            }
            (ItemKind::Card, "Security Code") => "code",
            (ItemKind::Card, "Expiration Date") => {
                set_expiry(&mut d, &value);
                continue;
            }
            (ItemKind::Identity, "Title") => "title",
            (ItemKind::Identity, "First Name") => "firstName",
            (ItemKind::Identity, "Middle Name") => "middleName",
            (ItemKind::Identity, "Last Name") => "lastName",
            (ItemKind::Identity, "Username") => "username",
            (ItemKind::Identity, "Company") => "company",
            (ItemKind::Identity, "Address 1") => "address1",
            (ItemKind::Identity, "Address 2") => "address2",
            (ItemKind::Identity, "Address 3") => "address3",
            (ItemKind::Identity, "City / Town") => "city",
            (ItemKind::Identity, "State") => "state",
            (ItemKind::Identity, "Zip / Postal Code") => "postalCode",
            (ItemKind::Identity, "Country") => "country",
            (ItemKind::Identity, "Email Address") => "email",
            (ItemKind::Identity, "Phone") => {
                set(&mut d, "phone", phone(&value));
                continue;
            }
            _ => {
                kv(&mut d, key, &value, false);
                continue;
            }
        };
        set(&mut d, target, &value);
    }
    d
}

fn set_expiry(d: &mut ItemDraft, value: &str) {
    let Some((month, year)) = value.split_once(',') else { return };
    const MONTHS: [&str; 12] = [
        "january",
        "february",
        "march",
        "april",
        "may",
        "june",
        "july",
        "august",
        "september",
        "october",
        "november",
        "december",
    ];
    if let Some(i) = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(month.trim())) {
        set(d, "expMonth", (i + 1).to_string());
    }
    set(d, "expYear", year);
}

fn phone(value: &str) -> String {
    serde_json::from_str::<serde_json::Value>(value)
        .ok()
        .and_then(|v| v.get("num")?.as_str().map(str::to_string))
        .unwrap_or_else(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use crate::importers::Table;
    use crate::vault::ItemKind;

    const SAMPLE: &str = "url,username,password,totp,extra,name,grouping,fav\n\
https://mail.example.com/login,me@example.com,mail pass,JBSWY3DPEHPK3PXP,Recovery codes in the safe,Mail,Personal\\Email,1\n\
http://sn,,,,\"NoteType:Credit Card\nLanguage:en-US\nName on Card:Ann Smith\nType:Visa\nNumber:4111111111111111\nSecurity Code:123\nStart Date:,\nExpiration Date:March,2031\nNotes:Main card\nkeep safe\",Visa card,(none),0\n\
http://sn,,,,Door code is 4321,House,,0\n";

    #[test]
    fn reads_lastpass_logins_cards_and_notes() {
        let table = Table::read(SAMPLE).unwrap();
        assert!(super::matches(&table));
        let bundle = super::parse(&table);
        assert_eq!(bundle.items.len(), 3);
        assert_eq!(bundle.folders, vec!["Personal", "Personal/Email"]);
        let mail = &bundle.items[0].draft;
        assert!(mail.favorite);
        assert_eq!(mail.values["totp"], "JBSWY3DPEHPK3PXP");
        assert_eq!(mail.notes, "Recovery codes in the safe");
        let card = &bundle.items[1];
        assert_eq!(card.folder, None);
        assert_eq!(card.draft.kind, ItemKind::Card);
        assert_eq!(card.draft.values["cardholderName"], "Ann Smith");
        assert_eq!(card.draft.values["expMonth"], "3");
        assert_eq!(card.draft.values["expYear"], "2031");
        assert_eq!(card.draft.notes, "Main card\nkeep safe");
        assert!(card.draft.fields.iter().all(|f| f.name != "Start Date"));
        assert_eq!(bundle.items[2].draft.kind, ItemKind::SecureNote);
        assert_eq!(bundle.items[2].draft.notes, "Door code is 4321");
    }
}
