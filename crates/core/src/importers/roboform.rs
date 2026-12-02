use super::{Table, add_note, add_uri, kv, login, note_if_empty, set};
use crate::transfer::ImportBundle;

pub(crate) fn matches(table: &Table) -> bool {
    table.has(&["name", "url", "login", "note", "folder"]) && (table.has(&["pwd"]) || table.has(&["password"]))
}

pub(crate) fn parse(table: &Table) -> ImportBundle {
    let mut out = table.builder("RoboForm");
    for row in table.rows() {
        let user = row.get("login");
        let password = if table.has(&["pwd"]) { row.get("pwd") } else { row.get("password") };
        if row.get("name").trim().is_empty() && password.is_empty() && row.get("note").trim().is_empty() {
            out.skip();
            continue;
        }
        let mut d = login(row.get("name"));
        set(&mut d, "username", user);
        set(&mut d, "password", password);
        add_uri(&mut d, row.get("url"));
        add_note(&mut d, row.get("note"));
        let (mut users, mut passwords) = (0, 0);
        for cell in row.from("rffieldsv2") {
            let parts: Vec<&str> = cell.split(',').collect();
            if parts.len() < 5 {
                continue;
            }
            let (name, hidden, value) = (parts[0], parts[3] == "pwd", parts[4..].join(","));
            match name {
                "TOTP KEY$" => set(&mut d, "totp", &value),
                "User ID$" if value == user => {}
                "Password$" if value == password => {}
                "User ID$" => {
                    users += 1;
                    kv(&mut d, format!("Alternate User ID {users}"), &value, hidden);
                }
                "Password$" => {
                    passwords += 1;
                    kv(&mut d, format!("Alternate Password {passwords}"), &value, hidden);
                }
                "-no-name-" => kv(&mut d, "", &value, hidden),
                _ => kv(&mut d, name, &value, hidden),
            }
        }
        for cell in row.from("rf_fields") {
            let parts: Vec<&str> = cell.split(':').collect();
            if parts.len() >= 3 {
                let value = if parts.len() == 4 && parts[2] == "rck" { parts[1] } else { parts[2] };
                kv(&mut d, parts[0], value, false);
            }
        }
        note_if_empty(&mut d);
        let folder = row.get("folder");
        out.push(d, folder.strip_prefix('/').unwrap_or(folder));
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use crate::importers::Table;
    use crate::vault::{CustomFieldKind, ItemKind};

    #[test]
    fn reads_roboform_logins_fields_and_safenotes() {
        let csv = "Name,Url,MatchUrl,Login,Pwd,Note,Folder,RfFieldsV2\n\
Mail,https://mail.example,https://mail.example,ann,pw1,hi,/Work/Email,\"User ID$,,,txt,ann\",\"Password$,,,pwd,pw1\",\"TOTP KEY$,,,txt,JBSWY3DPEHPK3PXP\",\"PIN,,,pwd,12,34\"\n\
Gate code,,,,,code 1234,/Work,\n";
        let table = Table::read(csv).unwrap();
        assert!(super::matches(&table));
        let bundle = super::parse(&table);
        assert_eq!(bundle.items.len(), 2);
        assert_eq!(bundle.folders, vec!["Work", "Work/Email"]);
        let mail = &bundle.items[0].draft;
        assert_eq!(mail.values["totp"], "JBSWY3DPEHPK3PXP");
        assert_eq!(mail.fields.len(), 1);
        assert_eq!(mail.fields[0].value, "12,34");
        assert_eq!(mail.fields[0].kind, CustomFieldKind::Hidden);
        assert_eq!(bundle.items[1].draft.kind, ItemKind::SecureNote);
        assert_eq!(bundle.items[1].folder, Some(0));
    }
}
