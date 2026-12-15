use crate::vault::{ItemKind, VaultItem};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    Text(String),
    Tab,
    Enter,
}

const MIN_NAME: usize = 3;
const MIN_LABEL: usize = 4;

fn host(uri: &str) -> Option<String> {
    let rest = uri.split_once("://").map_or(uri, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?.trim_start_matches("www.").to_lowercase();
    host.contains('.').then_some(host)
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.match_indices(needle).any(|(start, _)| {
        let before = haystack[..start].chars().next_back();
        let after = haystack[start + needle.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

pub fn can_type(item: &VaultItem) -> bool {
    let has_password = item.view_password && !item.value("password").is_empty();
    item.kind == ItemKind::Login
        && !item.deleted
        && !item.is_archived()
        && !item.decrypt_failed
        && !item.reprompt
        && !(item.value("username").is_empty() && !has_password)
}

fn score(title: &str, item: &VaultItem) -> u8 {
    let mut best = 0;
    for uri in &item.uris {
        if uri.match_type == Some(5) {
            continue;
        }
        let Some(host) = host(&uri.uri) else { continue };
        if contains_word(title, &host) {
            return 3;
        }
        let label = host.rsplit('.').nth(1).unwrap_or_default();
        if label.chars().count() >= MIN_LABEL && contains_word(title, label) {
            best = 1;
        }
    }
    let name = item.name.trim().to_lowercase();
    if name.chars().count() >= MIN_NAME && contains_word(title, &name) {
        best = 2;
    }
    best
}

pub fn find<'a>(window_title: &str, items: &'a [VaultItem]) -> Vec<&'a VaultItem> {
    let title = window_title.to_lowercase();
    let mut found: Vec<(u8, &VaultItem)> =
        items.iter().filter(|i| can_type(i)).map(|i| (score(&title, i), i)).filter(|(s, _)| *s > 0).collect();
    found.sort_by(|(a, x), (b, y)| b.cmp(a).then_with(|| x.name.to_lowercase().cmp(&y.name.to_lowercase())));
    let best = found.first().map_or(0, |(s, _)| *s);
    found.into_iter().filter(|(s, _)| *s == best).map(|(_, i)| i).collect()
}

pub fn sequence(item: &VaultItem, press_enter: bool) -> Vec<Key> {
    let username = item.value("username");
    let password = if item.view_password { item.value("password") } else { "" };
    let mut keys = Vec::new();
    if !username.is_empty() {
        keys.push(Key::Text(username.to_string()));
        if !password.is_empty() {
            keys.push(Key::Tab);
        }
    }
    if !password.is_empty() {
        keys.push(Key::Text(password.to_string()));
    }
    if press_enter {
        keys.push(Key::Enter);
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SymmetricKey;
    use crate::vault::{ItemDraft, UriEntry, Vault};

    fn vault(logins: &[(&str, &str, &str, bool)]) -> Vault {
        let key = SymmetricKey::generate();
        let mut vault = Vault::from_sync(key, &serde_json::json!({ "profile": {}, "ciphers": [] })).unwrap();
        for (i, (name, uri, password, reprompt)) in logins.iter().enumerate() {
            let mut draft = ItemDraft::new(ItemKind::Login);
            draft.name = name.to_string();
            draft.reprompt = *reprompt;
            if !password.is_empty() {
                draft.values.insert("username".into(), format!("user{i}"));
            }
            draft.values.insert("password".into(), password.to_string());
            if !uri.is_empty() {
                draft.uris.push(UriEntry { uri: uri.to_string(), match_type: None });
            }
            let mut raw = vault.build_cipher_request(&draft).unwrap();
            raw["id"] = format!("id{i}").into();
            raw["revisionDate"] = "2026-01-01T00:00:00Z".into();
            vault.upsert_raw_cipher(raw).unwrap();
        }
        vault
    }

    fn names(title: &str, vault: &Vault) -> Vec<String> {
        find(title, &vault.items).into_iter().map(|i| i.name.clone()).collect()
    }

    #[test]
    fn matches_window_titles_to_logins() {
        let v = vault(&[
            ("GitHub", "https://github.com/login", "pw", false),
            ("Work GitHub", "https://github.com", "pw", false),
            ("Mail", "https://mail.example.com", "pw", false),
            ("Bank", "https://www.mybank.com:8443/", "pw", true),
            ("Notepad", "", "pw", false),
            ("No secrets", "", "", false),
        ]);
        assert_eq!(names("Sign in to GitHub · GitHub — Mozilla Firefox", &v), ["GitHub"]);
        assert_eq!(names("github.com/settings - Chrome", &v), ["GitHub", "Work GitHub"]);
        assert_eq!(names("Gmail - Inbox", &v), Vec::<String>::new());
        assert_eq!(names("mybank.com - Edge", &v), Vec::<String>::new(), "reprompt items are never typed");
        assert_eq!(names("Untitled - Notepad", &v), ["Notepad"]);
        assert_eq!(names("No secrets", &v), Vec::<String>::new());
        assert_eq!(host("ftp://me@files.example.org:21/x"), Some("files.example.org".into()));
        assert_eq!(host("localhost"), None);
    }

    #[test]
    fn types_username_tab_password() {
        let v = vault(&[("Site", "", "secret", false)]);
        let item = &v.items[0];
        assert_eq!(sequence(item, true), [Key::Text("user0".into()), Key::Tab, Key::Text("secret".into()), Key::Enter]);
        let mut only_user = item.clone();
        only_user.values.remove("password");
        assert_eq!(sequence(&only_user, false), [Key::Text("user0".into())]);

        let mut hidden = item.clone();
        hidden.view_password = false;
        assert_eq!(sequence(&hidden, false), [Key::Text("user0".into())]);
        hidden.values.remove("username");
        assert!(!can_type(&hidden));
    }

    #[test]
    fn never_match_uri_is_skipped() {
        let mut v = vault(&[("HiddenHost", "https://secret.example.com", "pw", false)]);
        v.items[0].uris[0].match_type = Some(5);
        assert!(find("secret.example.com - Chrome", &v.items).is_empty());
    }
}
