use serde_json::Value;

use super::{Table, add_note, add_uri, item, kv, list, set, set_card_number, set_expiry, split_name, str_of};
use crate::transfer::ImportBundle;
use crate::vault::ItemKind;

pub(crate) fn matches(table: &Table) -> bool {
    table.has(&["name", "url", "additional_urls", "username", "password", "note", "cardnumber", "folder", "type"])
}

pub(crate) fn parse(table: &Table) -> ImportBundle {
    let mut out = table.builder("NordPass");
    for row in table.rows() {
        let kind = match row.get("type") {
            "password" => ItemKind::Login,
            "credit_card" => ItemKind::Card,
            "note" => ItemKind::SecureNote,
            "identity" => ItemKind::Identity,
            "" => continue,
            _ => {
                out.skip();
                continue;
            }
        };
        let mut d = item(kind, row.get("name"));
        add_note(&mut d, row.get("note"));
        match kind {
            ItemKind::Login => {
                set(&mut d, "username", row.get("username"));
                set(&mut d, "password", row.get("password"));
                add_uri(&mut d, row.get("url"));
                let extra: Value = serde_json::from_str(row.get("additional_urls")).unwrap_or_default();
                for uri in list(Some(&extra)) {
                    add_uri(&mut d, str_of(Some(uri)));
                }
            }
            ItemKind::Card => {
                set(&mut d, "cardholderName", row.get("cardholdername"));
                set_card_number(&mut d, row.get("cardnumber"));
                set(&mut d, "code", row.get("cvc"));
                if !set_expiry(&mut d, row.get("expirydate")) {
                    kv(&mut d, "Expiry date", row.get("expirydate"), false);
                }
            }
            ItemKind::Identity => {
                split_name(&mut d, row.get("full_name"));
                set(&mut d, "address1", row.get("address1"));
                set(&mut d, "address2", row.get("address2"));
                set(&mut d, "city", row.get("city"));
                set(&mut d, "state", row.get("state"));
                set(&mut d, "postalCode", row.get("zipcode"));
                set(&mut d, "country", row.get("country").to_uppercase());
                set(&mut d, "email", row.get("email"));
                set(&mut d, "phone", row.get("phone_number"));
            }
            _ => {}
        }
        let custom: Value = serde_json::from_str(row.get("custom_fields")).unwrap_or_default();
        for f in list(Some(&custom)) {
            let hidden = f.get("type").and_then(Value::as_str) == Some("hidden");
            kv(&mut d, str_of(f.get("label")), str_of(f.get("value")), hidden);
        }
        out.push(d, row.get("folder"));
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use crate::importers::Table;
    use crate::vault::{CustomFieldKind, ItemKind};

    #[test]
    fn reads_nordpass_logins_cards_and_custom_fields() {
        let csv = "name,url,additional_urls,username,password,note,cardholdername,cardnumber,cvc,expirydate,zipcode,folder,full_name,phone_number,email,address1,address2,city,country,state,type,custom_fields\n\
Work,,,,,,,,,,,,,,,,,,,,,\n\
Mail,https://mail.example,\"[\"\"https://m.mail.example\"\"]\",ann,pw1,hi,,,,,,Work,,,,,,,,,password,\"[{\"\"label\"\":\"\"PIN\"\",\"\"type\"\":\"\"hidden\"\",\"\"value\"\":\"\"1234\"\"}]\"\n\
Visa,,,,,,Ann Lee,4111111111111111,123,08 / 27,,Work,,,,,,,,,credit_card,\n\
Me,,,,,,,,,,90210,,Ann Lee,555-0100,ann@example.com,1 Main St,,Springfield,us,CA,identity,\n";
        let table = Table::read(csv).unwrap();
        assert!(super::matches(&table));
        let bundle = super::parse(&table);
        assert_eq!(bundle.items.len(), 3);
        assert_eq!(bundle.skipped, 0);
        let mail = &bundle.items[0].draft;
        assert_eq!(mail.uris.len(), 2);
        assert_eq!(mail.fields[0].kind, CustomFieldKind::Hidden);
        let card = &bundle.items[1].draft;
        assert_eq!(card.kind, ItemKind::Card);
        assert_eq!(card.values["brand"], "Visa");
        assert_eq!(card.values["expYear"], "2027");
        let me = &bundle.items[2].draft;
        assert_eq!(me.values["lastName"], "Lee");
        assert_eq!(me.values["country"], "US");
    }
}
