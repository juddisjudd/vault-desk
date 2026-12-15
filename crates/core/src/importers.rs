use std::io::Read;

use serde_json::Value;

use crate::error::{Error, Result};
use crate::transfer::{ImportBundle, ImportItem};
use crate::vault::{CustomField, CustomFieldKind, ItemDraft, ItemKind, UriEntry};

mod chrome;
mod dashlane;
mod enpass;
mod keepass;
mod keepassx;
mod keeper;
mod lastpass;
mod nordpass;
mod onepassword;
mod protonpass;
mod roboform;

const MAX_ZIP_ENTRY: u64 = 64 * 1024 * 1024;
const MAX_ZIP_TOTAL: u64 = 128 * 1024 * 1024;
const ZIP_ENTRIES: &[&str] =
    &["export.data", "data.json", "credentials.csv", "securenotes.csv", "payments.csv", "ids.csv", "personalInfo.csv"];
const LONG_VALUE: usize = 200;

pub(crate) struct Builder {
    source: &'static str,
    folders: Vec<String>,
    items: Vec<ImportItem>,
    skipped: usize,
}

impl Builder {
    pub fn new(source: &'static str) -> Self {
        Self { source, folders: Vec::new(), items: Vec::new(), skipped: 0 }
    }

    pub fn push(&mut self, mut draft: ItemDraft, folder: &str) {
        if draft.name.trim().is_empty() {
            draft.name = draft
                .uris
                .first()
                .map(|u| host_of(&u.uri))
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| "(no name)".into());
        }
        let folder = self.folder(folder);
        self.items.push(ImportItem { draft, folder });
    }

    fn folder(&mut self, path: &str) -> Option<usize> {
        let parts: Vec<&str> = path.split(['/', '\\']).map(str::trim).filter(|p| !p.is_empty()).collect();
        let mut found = None;
        for depth in 1..=parts.len() {
            let name = parts[..depth].join("/");
            found = Some(match self.folders.iter().position(|f| *f == name) {
                Some(i) => i,
                None => {
                    self.folders.push(name);
                    self.folders.len() - 1
                }
            });
        }
        found
    }

    pub fn skip(&mut self) {
        self.skipped += 1;
    }

    pub fn finish(self) -> ImportBundle {
        ImportBundle {
            source: self.source,
            folders: self.folders,
            items: self.items,
            skipped: self.skipped,
            plain_text: true,
        }
    }
}

pub(crate) fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#']).next().unwrap_or("").trim_start_matches("www.").to_string()
}

pub(crate) fn item(kind: ItemKind, name: &str) -> ItemDraft {
    let mut d = ItemDraft::new(kind);
    d.name = name.trim().to_string();
    d
}

pub(crate) fn login(name: &str) -> ItemDraft {
    item(ItemKind::Login, name)
}

pub(crate) fn note(name: &str) -> ItemDraft {
    item(ItemKind::SecureNote, name)
}

pub(crate) fn set(d: &mut ItemDraft, key: &str, value: impl AsRef<str>) {
    let raw = value.as_ref();
    let value = if key == "password" { raw } else { raw.trim() };
    if !value.is_empty() {
        d.values.insert(key.into(), value.to_string());
    }
}

pub(crate) fn set_if_empty(d: &mut ItemDraft, key: &str, value: impl AsRef<str>) -> bool {
    let raw = value.as_ref();
    let empty = if key == "password" { raw.is_empty() } else { raw.trim().is_empty() };
    if d.values.contains_key(key) || empty {
        return false;
    }
    set(d, key, value);
    true
}

pub(crate) fn add_uri(d: &mut ItemDraft, uri: impl AsRef<str>) {
    let uri = uri.as_ref().trim();
    if uri.is_empty() {
        return;
    }
    let uri = if !uri.contains("://") && uri.contains('.') { format!("http://{uri}") } else { uri.to_string() };
    if !d.uris.iter().any(|u| u.uri == uri) {
        d.uris.push(UriEntry { uri, match_type: None });
    }
}

pub(crate) fn add_field(d: &mut ItemDraft, name: impl AsRef<str>, value: impl AsRef<str>, hidden: bool) {
    let value = value.as_ref();
    if value.trim().is_empty() {
        return;
    }
    let kind = if hidden { CustomFieldKind::Hidden } else { CustomFieldKind::Text };
    d.fields.push(CustomField {
        name: name.as_ref().trim().to_string(),
        value: value.to_string(),
        kind,
        linked_id: None,
    });
}

pub(crate) fn kv(d: &mut ItemDraft, name: impl AsRef<str>, value: impl AsRef<str>, hidden: bool) {
    let (name, value) = (name.as_ref(), value.as_ref());
    if value.trim().is_empty() {
        return;
    }
    if !hidden && (value.chars().count() > LONG_VALUE || value.contains('\n')) {
        add_note(d, format!("{}: {}", name.trim(), value.trim()));
    } else {
        add_field(d, name, value, hidden);
    }
}

pub(crate) fn add_note(d: &mut ItemDraft, text: impl AsRef<str>) {
    let text = text.as_ref().trim();
    if text.is_empty() {
        return;
    }
    if !d.notes.is_empty() {
        d.notes.push('\n');
    }
    d.notes.push_str(text);
}

pub(crate) fn note_if_empty(d: &mut ItemDraft) {
    let empty = |k: &str| d.values.get(k).is_none_or(|v| v.trim().is_empty());
    if d.kind != ItemKind::Login || !empty("username") || !empty("password") || !d.uris.is_empty() {
        return;
    }
    d.kind = ItemKind::SecureNote;
    if let Some(totp) = d.values.remove("totp") {
        add_field(d, "TOTP", totp, true);
    }
    d.values.clear();
}

pub(crate) fn set_card_number(d: &mut ItemDraft, number: &str) {
    let number: String = number.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if let Some(brand) = card_brand(&number) {
        set_if_empty(d, "brand", brand);
    }
    set(d, "number", number);
}

fn card_brand(number: &str) -> Option<&'static str> {
    let prefix = |len: usize| number.get(..len).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    Some(match () {
        _ if number.starts_with('4') => "Visa",
        _ if (2200..=2204).contains(&prefix(4)) => "Mir",
        _ if (51..=55).contains(&prefix(2)) || (2221..=2720).contains(&prefix(4)) => "Mastercard",
        _ if matches!(prefix(2), 34 | 37) => "Amex",
        _ if prefix(4) == 6011 || prefix(2) == 65 || (644..=649).contains(&prefix(3)) => "Discover",
        _ if prefix(2) == 36 || prefix(2) == 38 || (300..=305).contains(&prefix(3)) => "Diners Club",
        _ if prefix(2) == 35 => "JCB",
        _ if prefix(2) == 62 => "UnionPay",
        _ if matches!(prefix(4), 5018 | 5020 | 5038 | 6304 | 6759 | 6761..=6763) => "Maestro",
        _ => return None,
    })
}

pub(crate) fn set_expiry(d: &mut ItemDraft, text: &str) -> bool {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let Some((month, year)) = text.split_once('/') else { return false };
    let Ok(month) = month.parse::<u32>() else { return false };
    let year = match year.len() {
        2 if year.chars().all(|c| c.is_ascii_digit()) => format!("20{year}"),
        4 if year.chars().all(|c| c.is_ascii_digit()) => year.to_string(),
        _ => return false,
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    set(d, "expMonth", month.to_string());
    set(d, "expYear", year);
    true
}

pub(crate) fn split_name(d: &mut ItemDraft, full: &str) {
    let parts: Vec<&str> = full.split_whitespace().collect();
    match parts.as_slice() {
        [] => {}
        [first] => set(d, "firstName", first),
        [first, last] => {
            set(d, "firstName", first);
            set(d, "lastName", last);
        }
        [first, middle, rest @ ..] => {
            set(d, "firstName", first);
            set(d, "middleName", middle);
            set(d, "lastName", rest.join(" "));
        }
    }
}

pub(crate) fn ssh_key(name: &str, private_key: &str) -> ItemDraft {
    match crate::ssh_agent::import_private_key(private_key) {
        Some(key) => {
            let mut d = item(ItemKind::SshKey, name);
            set(&mut d, "privateKey", key.private_key);
            set(&mut d, "publicKey", key.public_key);
            set(&mut d, "keyFingerprint", key.fingerprint);
            d
        }
        None => {
            let mut d = note(name);
            add_field(&mut d, "Private key", private_key, true);
            d
        }
    }
}

pub(crate) fn date_of(seconds: i64) -> String {
    let seconds = if seconds.unsigned_abs() >= 1_000_000_000_000 { seconds / 1000 } else { seconds };
    jiff::Timestamp::from_second(seconds).map(|t| t.strftime("%Y-%m-%d").to_string()).unwrap_or_default()
}

pub(crate) fn str_of(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

pub(crate) fn list(v: Option<&Value>) -> impl Iterator<Item = &Value> {
    v.and_then(Value::as_array).into_iter().flatten()
}

pub(crate) fn decode_text(bytes: &[u8]) -> String {
    let utf16 = |be: bool| {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| if be { u16::from_be_bytes(pair) } else { u16::from_le_bytes(pair) })
            .collect();
        String::from_utf16_lossy(&units)
    };
    match bytes {
        [0xff, 0xfe, ..] => utf16(false),
        [0xfe, 0xff, ..] => utf16(true),
        _ => String::from_utf8_lossy(bytes).trim_start_matches('\u{feff}').to_string(),
    }
}

pub(crate) struct Zip {
    entries: Vec<(String, Vec<u8>)>,
}

impl Zip {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        let bad = |e: zip::result::ZipError| Error::Protocol(format!("not a valid zip file: {e}"));
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(bad)?;
        let mut entries = Vec::new();
        let mut total = 0u64;
        for i in 0..archive.len() {
            let file = archive.by_index(i).map_err(bad)?;
            if file.is_dir() {
                continue;
            }
            let name = file.name().map_err(bad)?.replace('\\', "/");
            let wanted = name
                .rsplit('/')
                .next()
                .is_some_and(|base| ZIP_ENTRIES.iter().any(|allowed| base.eq_ignore_ascii_case(allowed)));
            if !wanted {
                continue;
            }
            let mut data = Vec::new();
            file.take(MAX_ZIP_ENTRY + 1).read_to_end(&mut data)?;
            if data.len() as u64 > MAX_ZIP_ENTRY {
                return Err(Error::Protocol(format!("the file {name} in this zip is too large to import")));
            }
            total = total.saturating_add(data.len() as u64);
            if total > MAX_ZIP_TOTAL {
                return Err(Error::Protocol("this zip export is too large to import".into()));
            }
            entries.push((name, data));
        }
        Ok(Self { entries })
    }

    pub fn text(&self, file_name: &str) -> Option<String> {
        self.entries
            .iter()
            .find(|(name, _)| name.rsplit('/').next().is_some_and(|n| n.eq_ignore_ascii_case(file_name)))
            .map(|(_, data)| decode_text(data))
    }
}

fn json_of(text: &str) -> Result<Value> {
    serde_json::from_str(text.trim_start()).map_err(|e| Error::Protocol(format!("not a valid JSON export: {e}")))
}

pub(crate) fn from_zip(bytes: &[u8]) -> Result<ImportBundle> {
    let zip = Zip::open(bytes)?;
    if let Some(data) = zip.text("export.data") {
        return onepassword::parse(&json_of(&data)?);
    }
    if let Some(data) = zip.text("data.json") {
        return protonpass::parse(&json_of(&data)?);
    }
    if let Some(bundle) = dashlane::from_zip(&zip)? {
        return Ok(bundle);
    }
    Err(Error::Protocol(
        "VaultDesk does not recognize the files in this zip. It reads 1Password (.1pux), Proton Pass and Dashlane \
         exports."
            .into(),
    ))
}

pub(crate) fn from_json(root: &Value) -> Option<Result<ImportBundle>> {
    if root.get("accounts").is_some_and(Value::is_array) {
        return Some(onepassword::parse(root));
    }
    if root.get("vaults").is_some_and(Value::is_object) {
        return Some(protonpass::parse(root));
    }
    if root.get("records").is_some_and(Value::is_array) {
        return Some(Ok(keeper::parse_json(root)));
    }
    if list(root.get("items"))
        .any(|i| i.get("template_type").is_some() || i.get("category").is_some_and(Value::is_string))
    {
        return Some(Ok(enpass::parse(root)));
    }
    None
}

pub(crate) fn from_xml(text: &str) -> Result<ImportBundle> {
    if keepass::is_keepass(text) {
        return keepass::parse(text);
    }
    Err(Error::Protocol("VaultDesk does not recognize this XML file. It reads KeePass 2 XML exports.".into()))
}

pub(crate) struct Table {
    headers: Vec<String>,
    labels: Vec<String>,
    rows: Vec<Vec<String>>,
    broken: usize,
}

pub(crate) struct Row<'a> {
    table: &'a Table,
    cells: &'a [String],
}

impl Table {
    pub fn read(text: &str) -> Result<Self> {
        let mut reader = csv::ReaderBuilder::new().flexible(true).has_headers(false).from_reader(text.as_bytes());
        let mut records = reader.records();
        let labels: Vec<String> = match records.next() {
            Some(Ok(r)) => r.iter().map(|h| h.trim().to_string()).collect(),
            Some(Err(e)) => return Err(Error::Protocol(format!("not a valid CSV file: {e}"))),
            None => Vec::new(),
        };
        let mut rows = Vec::new();
        let mut broken = 0;
        for record in records {
            match record {
                Ok(r) if r.iter().any(|c| !c.trim().is_empty()) => rows.push(r.iter().map(str::to_string).collect()),
                Ok(_) => {}
                Err(_) => broken += 1,
            }
        }
        let headers = labels.iter().map(|l| l.to_lowercase()).collect();
        Ok(Self { headers, labels, rows, broken })
    }

    pub fn has(&self, names: &[&str]) -> bool {
        names.iter().all(|n| self.headers.iter().any(|h| h == n))
    }

    pub fn starts_with(&self, names: &[&str]) -> bool {
        self.headers.len() >= names.len() && names.iter().zip(&self.headers).all(|(n, h)| n == h)
    }

    pub fn rows(&self) -> impl Iterator<Item = Row<'_>> {
        self.rows.iter().map(|cells| Row { table: self, cells })
    }

    pub fn raw_rows(&self) -> impl Iterator<Item = &[String]> {
        std::iter::once(self.labels.as_slice()).chain(self.rows.iter().map(Vec::as_slice))
    }

    pub fn builder(&self, source: &'static str) -> Builder {
        Builder { skipped: self.broken, ..Builder::new(source) }
    }
}

impl Row<'_> {
    pub fn get(&self, name: &str) -> &str {
        self.index(name).and_then(|i| self.cells.get(i)).map_or("", |s| s.as_str())
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.table.headers.iter().position(|h| h == name)
    }

    pub fn from(&self, name: &str) -> &[String] {
        self.index(name).and_then(|i| self.cells.get(i..)).unwrap_or(&[])
    }

    pub fn extra(&self, known: &[&str]) -> Vec<(&str, &str)> {
        self.table
            .headers
            .iter()
            .zip(&self.table.labels)
            .zip(self.cells)
            .filter(|((h, _), v)| !known.contains(&h.as_str()) && !v.trim().is_empty())
            .map(|((_, label), v)| (label.as_str(), v.as_str()))
            .collect()
    }
}

type CsvFormat = (fn(&Table) -> bool, fn(&Table) -> ImportBundle);

const CSV_FORMATS: &[CsvFormat] = &[
    (chrome::matches, chrome::parse),
    (lastpass::matches, lastpass::parse),
    (keepassx::matches, keepassx::parse),
    (nordpass::matches, nordpass::parse),
    (dashlane::matches, dashlane::parse),
    (roboform::matches, roboform::parse),
    (keeper::matches_csv, keeper::parse_csv),
];

pub(crate) fn from_csv(text: &str) -> Option<Result<ImportBundle>> {
    let table = match Table::read(text) {
        Ok(t) => t,
        Err(e) => return Some(Err(e)),
    };
    CSV_FORMATS.iter().find(|(matches, _)| matches(&table)).map(|(_, parse)| Ok(parse(&table)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_shared_import_rules() {
        let mut out = Builder::new("Test");
        out.push(login("A"), "Work\\Email/Inbox");
        out.push(login("B"), "/Work/");
        assert_eq!(out.folders, vec!["Work", "Work/Email", "Work/Email/Inbox"]);
        assert_eq!(out.items[0].folder, Some(2));
        assert_eq!(out.items[1].folder, Some(0));

        let mut d = item(ItemKind::Card, "Card");
        set_card_number(&mut d, "5555 5555 5555 4444");
        assert_eq!(d.values["brand"], "Mastercard");
        assert!(set_expiry(&mut d, "08 / 27"));
        assert_eq!((d.values["expMonth"].as_str(), d.values["expYear"].as_str()), ("8", "2027"));
        assert!(!set_expiry(&mut d, "13/2027"));

        let mut d = item(ItemKind::Identity, "Me");
        split_name(&mut d, "Ann Marie van Dyke");
        assert_eq!(d.values["middleName"], "Marie");
        assert_eq!(d.values["lastName"], "van Dyke");

        let mut d = login("Only notes");
        add_uri(&mut d, "");
        set(&mut d, "totp", "JBSWY3DPEHPK3PXP");
        kv(&mut d, "Long", "x".repeat(250), false);
        note_if_empty(&mut d);
        assert_eq!(d.kind, ItemKind::SecureNote);
        assert!(d.values.is_empty());
        assert_eq!(d.fields[0].kind, CustomFieldKind::Hidden);
        assert!(d.notes.starts_with("Long: xxx"));

        let mut d = login("Site");
        add_uri(&mut d, "example.com");
        assert_eq!(d.uris[0].uri, "http://example.com");
    }

    #[test]
    fn decodes_utf16_and_bom_files() {
        let utf16: Vec<u8> = [0xff, 0xfe].into_iter().chain("a,b".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(decode_text(&utf16), "a,b");
        assert_eq!(decode_text("\u{feff}x".as_bytes()), "x");
    }

    #[test]
    fn sends_each_file_to_the_right_reader() {
        let csv_source = |text: &str| from_csv(text).map(|b| b.unwrap().source);
        assert_eq!(
            csv_source("url,username,password,totp,extra,name,grouping,fav\nhttps://a.example,a,b,,,A,,0\n"),
            Some("LastPass")
        );
        assert_eq!(csv_source("Title,URL,Username,Password,Notes,OTPAuth\nA,https://a.example,a,b,,\n"), None);
        assert_eq!(csv_source("name,url,username,password,note\nA,https://a.example,a,b,\n"), Some("browser"));
        assert_eq!(
            csv_source(
                "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,A,,,0,https://a.example,a,b,\n"
            ),
            None
        );
        assert_eq!(
            csv_source(
                "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://a.example,a,b,,,,,,\n"
            ),
            None
        );
        assert_eq!(csv_source("\"\",\"A\",\"a\",\"b\",\"https://a.example\",\"\"\n"), Some("Keeper"));

        let bitwarden = serde_json::json!({"encrypted":false,"folders":[],"items":[{"type":1,"name":"A","login":{}}]});
        assert!(from_json(&bitwarden).is_none());
        let keeper = serde_json::json!({"records":[{"title":"A","login":"a","password":"b"}]});
        assert_eq!(from_json(&keeper).unwrap().unwrap().source, "Keeper");
        assert!(from_xml("<html></html>").is_err());
    }
}
