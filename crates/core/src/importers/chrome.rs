use super::{Table, add_note, add_uri, login, set};
use crate::transfer::ImportBundle;

pub(crate) fn matches(table: &Table) -> bool {
    table.starts_with(&["name", "url", "username", "password"])
        && table.headers.len() <= 5
        && table.headers.get(4).is_none_or(|h| h == "note")
}

pub(crate) fn parse(table: &Table) -> ImportBundle {
    let mut out = table.builder("browser");
    for row in table.rows() {
        let url = row.get("url");
        let app = android_package(url);
        let name = row.get("name");
        let name = match app {
            Some(package) if name.trim().is_empty() || name.starts_with("android://") => package,
            _ => name,
        };
        let mut d = login(name);
        set(&mut d, "username", row.get("username"));
        set(&mut d, "password", row.get("password"));
        match app {
            Some(package) => add_uri(&mut d, format!("androidapp://{package}")),
            None => add_uri(&mut d, url),
        }
        add_note(&mut d, row.get("note"));
        out.push(d, "");
    }
    out.finish()
}

fn android_package(url: &str) -> Option<&str> {
    let rest = url.trim().strip_prefix("android://")?;
    let package = rest.rsplit_once('@').map_or(rest, |(_, p)| p).trim_end_matches('/');
    (!package.is_empty()).then_some(package)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_chrome_and_edge_exports() {
        let csv = "name,url,username,password,note\n\
                   example.com,https://example.com/login,me,secret,first line\n\
                   ,android://Jzj5T2E45Hb33D-lk-EHZVCrb7a064dEicTwrTYQYGXO99JqE2YERhbMP1qLogwJiy87OsBzC09Gk094Z4U_hg==@com.example.app/,app-user,app-pass,\n";
        let bundle = parse(&Table::read(csv).unwrap());
        assert_eq!(bundle.source, "browser");
        assert!(bundle.plain_text);
        let web = &bundle.items[0].draft;
        assert_eq!((web.name.as_str(), web.uris[0].uri.as_str()), ("example.com", "https://example.com/login"));
        assert_eq!(web.values["password"], "secret");
        assert_eq!(web.notes, "first line");
        let app = &bundle.items[1].draft;
        assert_eq!((app.name.as_str(), app.uris[0].uri.as_str()), ("com.example.app", "androidapp://com.example.app"));
        assert_eq!(app.values["username"], "app-user");

        let edge = Table::read("name,url,username,password\nsite,https://a.example,u,p\n").unwrap();
        assert!(matches(&edge));
        let nordpass = Table::read("name,url,username,password,note,cardholdername\nA,,,,,\n").unwrap();
        assert!(!matches(&nordpass));
    }
}
