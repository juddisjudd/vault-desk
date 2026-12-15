use roxmltree::{Document, Node};

use super::{Builder, add_field, add_note, add_uri, kv, login, set};
use crate::error::{Error, Result};
use crate::transfer::ImportBundle;

fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children().find(|c| c.has_tag_name(name))
}

fn text<'a>(node: Option<Node<'a, '_>>) -> &'a str {
    node.and_then(|n| n.text()).unwrap_or("")
}

pub(crate) fn is_keepass(text: &str) -> bool {
    text.contains("<KeePassFile")
}

pub(crate) fn parse(xml: &str) -> Result<ImportBundle> {
    let doc = Document::parse(xml).map_err(|e| Error::Protocol(format!("not a valid KeePass XML file: {e}")))?;
    let root = doc.root_element();
    let top = child(root, "Root")
        .and_then(|r| child(r, "Group"))
        .ok_or_else(|| Error::Protocol("This KeePass file has no groups.".into()))?;
    let meta = child(root, "Meta");
    let bin_enabled = text(meta.and_then(|m| child(m, "RecycleBinEnabled"))).eq_ignore_ascii_case("true");
    let bin = if bin_enabled { text(meta.and_then(|m| child(m, "RecycleBinUUID"))) } else { "" };
    let mut out = Builder::new("KeePass");
    walk(top, bin, &mut out);
    Ok(out.finish())
}

fn walk(root_group: Node, bin: &str, out: &mut Builder) {
    let mut stack = vec![(root_group, String::new())];
    while let Some((group, path)) = stack.pop() {
        for entry in group.children().filter(|c| c.has_tag_name("Entry")) {
            entry_to_item(entry, &path, out);
        }
        let mut subs = Vec::new();
        for sub in group.children().filter(|c| c.has_tag_name("Group")) {
            if !bin.is_empty() && text(child(sub, "UUID")) == bin {
                continue;
            }
            let name = text(child(sub, "Name")).trim().replace(['/', '\\'], "-");
            let name = if name.is_empty() { "-".to_string() } else { name };
            let sub_path = if path.is_empty() { name } else { format!("{path}/{name}") };
            subs.push((sub, sub_path));
        }
        for sub in subs.into_iter().rev() {
            stack.push(sub);
        }
    }
}

fn parse_keeotp(value: &str) -> String {
    let trimmed = value.trim();
    if !trimmed.starts_with("key=") && !trimmed.contains("&key=") {
        return trimmed.to_string();
    }
    let mut secret = None;
    let mut step = None;
    let mut size = None;
    let mut algo = None;
    for pair in trimmed.split('&') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        match k.to_ascii_lowercase().as_str() {
            "key" => secret = Some(v),
            "step" => step = Some(v),
            "size" => size = Some(v),
            "otphashmode" => algo = Some(v.to_ascii_uppercase()),
            _ => {}
        }
    }
    let Some(secret) = secret.filter(|s| !s.is_empty()) else { return trimmed.to_string() };
    if step.is_none() && size.is_none() && algo.is_none() {
        return secret.to_string();
    }
    let mut uri = format!("otpauth://totp/?secret={secret}");
    if let Some(step) = step {
        uri.push_str(&format!("&period={step}"));
    }
    if let Some(size) = size {
        uri.push_str(&format!("&digits={size}"));
    }
    if let Some(algo) = algo {
        uri.push_str(&format!("&algorithm={algo}"));
    }
    uri
}

fn entry_to_item(entry: Node, folder: &str, out: &mut Builder) {
    let mut d = login("");
    for s in entry.children().filter(|c| c.has_tag_name("String")) {
        let key = text(child(s, "Key"));
        let value_node = child(s, "Value");
        let value = text(value_node);
        let protected =
            value_node.and_then(|v| v.attribute("ProtectInMemory")).is_some_and(|p| p.eq_ignore_ascii_case("true"));
        match key {
            "Title" => d.name = value.trim().to_string(),
            "UserName" => set(&mut d, "username", value),
            "Password" => set(&mut d, "password", value),
            "URL" => add_uri(&mut d, value),
            "Notes" => add_note(&mut d, value),
            "otp" => set(&mut d, "totp", parse_keeotp(value)),
            "TimeOtp-Secret-Base32" | "TOTP Seed" => set(&mut d, "totp", value),
            "KP2A_URL" => add_uri(&mut d, value),
            _ if key.starts_with("KP2A_URL_") => add_uri(&mut d, value),
            _ if protected => add_field(&mut d, key, value, true),
            _ => kv(&mut d, key, value, false),
        }
    }
    out.push(d, folder);
}

#[cfg(test)]
mod tests {
    use crate::vault::{CustomFieldKind, ItemKind};

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta><RecycleBinEnabled>True</RecycleBinEnabled><RecycleBinUUID>YmluYmluYmluYmluYmluYg==</RecycleBinUUID></Meta>
  <Root>
    <Group>
      <UUID>cm9vdHJvb3Ryb290cm9vdA==</UUID><Name>Database</Name>
      <Entry>
        <String><Key>Title</Key><Value>Mail</Value></String>
        <String><Key>UserName</Key><Value>me@example.com</Value></String>
        <String><Key>Password</Key><Value ProtectInMemory="True">mail pass</Value></String>
        <String><Key>URL</Key><Value>https://mail.example.com</Value></String>
        <String><Key>otp</Key><Value>otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP</Value></String>
        <String><Key>PIN</Key><Value ProtectInMemory="True">1234</Value></String>
        <History><Entry><String><Key>Title</Key><Value>Old mail</Value></String></Entry></History>
      </Entry>
      <Group>
        <UUID>d29ya3dvcmt3b3Jrd29yaw==</UUID><Name>Work</Name>
        <Group>
          <UUID>dnBudnBudnBudnBudnBudg==</UUID><Name>VPN</Name>
          <Entry>
            <String><Key>Title</Key><Value>Office VPN</Value></String>
            <String><Key>UserName</Key><Value>worker</Value></String>
            <String><Key>Notes</Key><Value>Line one
Line two</Value></String>
          </Entry>
        </Group>
      </Group>
      <Group>
        <UUID>YmluYmluYmluYmluYmluYg==</UUID><Name>Recycle Bin</Name>
        <Entry><String><Key>Title</Key><Value>Deleted</Value></String></Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#;

    #[test]
    fn reads_keepass_groups_entries_and_protected_fields() {
        let bundle = super::parse(SAMPLE).unwrap();
        assert_eq!(bundle.items.len(), 2);
        assert_eq!(bundle.folders, vec!["Work", "Work/VPN"]);
        let mail = &bundle.items[0];
        assert_eq!(mail.folder, None);
        assert_eq!(mail.draft.kind, ItemKind::Login);
        assert_eq!(mail.draft.name, "Mail");
        assert_eq!(mail.draft.values["username"], "me@example.com");
        assert_eq!(mail.draft.values["password"], "mail pass");
        assert!(mail.draft.values["totp"].starts_with("otpauth://"));
        assert_eq!(mail.draft.uris[0].uri, "https://mail.example.com");
        assert_eq!(mail.draft.fields.len(), 1);
        assert_eq!(mail.draft.fields[0].kind, CustomFieldKind::Hidden);
        let vpn = &bundle.items[1];
        assert_eq!(vpn.folder, Some(1));
        assert_eq!(vpn.draft.notes, "Line one\nLine two");
    }
}
