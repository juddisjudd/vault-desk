use super::{Table, add_note, add_uri, login, set};
use crate::transfer::ImportBundle;

pub(crate) fn matches(table: &Table) -> bool {
    table.has(&["group", "title", "username", "password", "url", "notes"])
}

pub(crate) fn parse(table: &Table) -> ImportBundle {
    let mut out = table.builder("KeePassXC");
    for row in table.rows() {
        let blank = ["title", "username", "password", "url", "notes"].iter().all(|k| row.get(k).trim().is_empty());
        if blank {
            out.skip();
            continue;
        }
        let mut d = login(row.get("title"));
        set(&mut d, "username", row.get("username"));
        set(&mut d, "password", row.get("password"));
        set(&mut d, "totp", row.get("totp"));
        add_uri(&mut d, row.get("url"));
        add_note(&mut d, row.get("notes"));
        let group = row.get("group").trim();
        let folder = if group == "Root" { "" } else { group.strip_prefix("Root/").unwrap_or(group) };
        out.push(d, folder);
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use crate::importers::Table;

    #[test]
    fn reads_keepassxc_csv() {
        let csv = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
\"Root/Work/Email\",\"Mail\",\"ann\",\"pw1\",\"https://mail.example\",\"hi\",\"otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP\",\"0\",\"\",\"\"\n\
\"Root\",\"Bank\",\"ann\",\"pw2\",\"\",\"\",\"\",\"0\",\"\",\"\"\n\
\"Root\",\"\",\"\",\"\",\"\",\"\",\"\",\"0\",\"\",\"\"\n";
        let table = Table::read(csv).unwrap();
        assert!(super::matches(&table));
        let bundle = super::parse(&table);
        assert_eq!(bundle.items.len(), 2);
        assert_eq!(bundle.skipped, 1);
        assert_eq!(bundle.folders, vec!["Work", "Work/Email"]);
        assert_eq!(bundle.items[0].folder, Some(1));
        assert_eq!(bundle.items[1].folder, None);
        assert!(bundle.items[0].draft.values["totp"].starts_with("otpauth://"));
    }
}
