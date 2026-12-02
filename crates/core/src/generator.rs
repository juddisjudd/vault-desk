use std::sync::OnceLock;

use rand::RngExt;
use rand::seq::SliceRandom;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    #[serde(skip)]
    pub min_digits: usize,
    #[serde(skip)]
    pub min_symbols: usize,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
            min_digits: 0,
            min_symbols: 0,
        }
    }
}

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*-_=+?";
const AMBIGUOUS: &str = "IlO0o1|";

pub const MIN_LENGTH: usize = 5;
pub const MAX_LENGTH: usize = 128;

pub fn generate_password(options: &PasswordOptions) -> String {
    let mut sets: Vec<(Vec<char>, usize)> = [
        (options.uppercase, UPPER, 1),
        (options.lowercase, LOWER, 1),
        (options.digits, DIGITS, options.min_digits.max(1)),
        (options.symbols, SYMBOLS, options.min_symbols.max(1)),
    ]
    .into_iter()
    .filter(|(on, _, _)| *on)
    .map(|(_, chars, min)| {
        (chars.chars().filter(|c| !(options.avoid_ambiguous && AMBIGUOUS.contains(*c))).collect(), min)
    })
    .collect();
    if sets.is_empty() {
        sets.push((LOWER.chars().collect(), 1));
    }
    let required: usize = sets.iter().map(|(_, min)| min).sum();
    let length = options.length.clamp(MIN_LENGTH.max(required), MAX_LENGTH.max(required));
    let all: Vec<char> = sets.iter().flat_map(|(set, _)| set).copied().collect();
    let mut rng = rand::rng();
    let mut out: Vec<char> = Vec::with_capacity(length);
    for (set, min) in &sets {
        out.extend((0..*min).map(|_| set[rng.random_range(0..set.len())]));
    }
    while out.len() < length {
        out.push(all[rng.random_range(0..all.len())]);
    }
    out.shuffle(&mut rng);
    out.into_iter().collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PasswordKind {
    #[default]
    Password,
    Passphrase,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self { words: 6, separator: "-".into(), capitalize: false, include_number: false }
    }
}

pub const MIN_WORDS: usize = 3;
pub const MAX_WORDS: usize = 20;

const WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");

pub(crate) fn words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| WORDLIST.lines().filter_map(|line| line.split('\t').nth(1)).map(str::trim).collect())
}

fn random_word(rng: &mut impl RngExt, capitalize: bool) -> String {
    let list = words();
    let word = list[rng.random_range(0..list.len())];
    let mut chars = word.chars();
    match chars.next() {
        Some(first) if capitalize => first.to_uppercase().chain(chars).collect(),
        _ => word.to_string(),
    }
}

pub fn generate_passphrase(options: &PassphraseOptions) -> String {
    let mut rng = rand::rng();
    let count = options.words.clamp(MIN_WORDS, MAX_WORDS);
    let mut picked: Vec<String> = (0..count).map(|_| random_word(&mut rng, options.capitalize)).collect();
    if options.include_number {
        let i = rng.random_range(0..picked.len());
        picked[i].push(char::from(b'0' + rng.random_range(0..10u8)));
    }
    let separator: String = options.separator.chars().take(1).collect();
    picked.join(&separator)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UsernameKind {
    #[default]
    Word,
    PlusAddress,
    CatchAll,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct UsernameOptions {
    pub kind: UsernameKind,
    pub capitalize: bool,
    pub include_number: bool,
    pub email: String,
    pub domain: String,
}

fn random_tag(rng: &mut impl RngExt) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    (0..8).map(|_| char::from(CHARS[rng.random_range(0..CHARS.len())])).collect()
}

fn valid_domain(domain: &str) -> bool {
    domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') && !domain.contains(['@', ' '])
}

pub fn generate_username(options: &UsernameOptions, account_email: &str) -> Option<String> {
    let mut rng = rand::rng();
    match options.kind {
        UsernameKind::Word => {
            let mut name = random_word(&mut rng, options.capitalize);
            if options.include_number {
                name.push_str(&format!("{:04}", rng.random_range(0..10_000u32)));
            }
            Some(name)
        }
        UsernameKind::PlusAddress => {
            let email = Some(options.email.trim()).filter(|e| !e.is_empty()).unwrap_or(account_email.trim());
            let (local, domain) = email.rsplit_once('@')?;
            (!local.is_empty() && valid_domain(domain)).then(|| format!("{local}+{}@{domain}", random_tag(&mut rng)))
        }
        UsernameKind::CatchAll => {
            let domain = options.domain.trim().trim_start_matches('@');
            valid_domain(domain).then(|| format!("{}@{domain}", random_tag(&mut rng)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn honours_length_and_sets() {
        let opts = PasswordOptions { length: 32, symbols: false, ..Default::default() };
        for _ in 0..50 {
            let p = generate_password(&opts);
            assert_eq!(p.chars().count(), 32);
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn meets_minimum_counts() {
        let opts = PasswordOptions { length: 8, min_digits: 4, min_symbols: 3, ..Default::default() };
        for _ in 0..50 {
            let p = generate_password(&opts);
            assert!(p.chars().filter(char::is_ascii_digit).count() >= 4);
            assert!(p.chars().filter(|c| SYMBOLS.contains(*c)).count() >= 3);
        }
    }

    #[test]
    fn avoids_ambiguous() {
        let opts = PasswordOptions { length: 128, avoid_ambiguous: true, ..Default::default() };
        let p = generate_password(&opts);
        assert!(!p.chars().any(|c| AMBIGUOUS.contains(c)));
    }

    #[test]
    fn clamps_length() {
        assert_eq!(generate_password(&PasswordOptions { length: 1, ..Default::default() }).len(), MIN_LENGTH);
        assert_eq!(generate_password(&PasswordOptions { length: 1000, ..Default::default() }).len(), MAX_LENGTH);
    }

    #[test]
    fn word_list_is_the_full_eff_list() {
        let list = words();
        assert_eq!(list.len(), 7776);
        assert_eq!((list[0], list[7775]), ("abacus", "zoom"));
        assert_eq!(list.iter().collect::<std::collections::HashSet<_>>().len(), 7776);
    }

    #[test]
    fn passphrase_follows_options() {
        let opts = PassphraseOptions { words: 5, separator: "_".into(), capitalize: true, include_number: true };
        for _ in 0..50 {
            let p = generate_passphrase(&opts);
            let parts: Vec<&str> = p.split('_').collect();
            assert_eq!(parts.len(), 5);
            assert!(parts.iter().all(|w| w.starts_with(|c: char| c.is_ascii_uppercase())));
            assert_eq!(p.chars().filter(char::is_ascii_digit).count(), 1);
        }
        let plain =
            generate_passphrase(&PassphraseOptions { words: 1, separator: String::new(), ..Default::default() });
        assert!(plain.chars().all(|c| c.is_ascii_lowercase() || c == '-'));
        assert!(plain.len() >= MIN_WORDS * 3);
    }

    #[test]
    fn username_word_and_number() {
        let opts = UsernameOptions { include_number: true, ..Default::default() };
        let name = generate_username(&opts, "").unwrap();
        let digits = name.chars().rev().take_while(char::is_ascii_digit).count();
        assert_eq!(digits, 4);
    }

    #[test]
    fn plus_address_uses_account_email_unless_overridden() {
        let mut opts = UsernameOptions { kind: UsernameKind::PlusAddress, ..Default::default() };
        let made = generate_username(&opts, "jordan@example.com").unwrap();
        let (local, domain) = made.split_once('@').unwrap();
        assert_eq!(domain, "example.com");
        let tag = local.strip_prefix("jordan+").unwrap();
        assert!(tag.len() == 8 && tag.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));

        opts.email = "pine@mail.example".into();
        assert!(generate_username(&opts, "jordan@example.com").unwrap().starts_with("pine+"));
        opts.email = "not-an-email".into();
        assert_eq!(generate_username(&opts, "jordan@example.com"), None);
    }

    #[test]
    fn catch_all_needs_a_domain() {
        let mut opts = UsernameOptions { kind: UsernameKind::CatchAll, ..Default::default() };
        assert_eq!(generate_username(&opts, "jordan@example.com"), None);
        opts.domain = "@alias.example".into();
        assert!(generate_username(&opts, "").unwrap().ends_with("@alias.example"));
        opts.domain = "localhost".into();
        assert_eq!(generate_username(&opts, ""), None);
    }
}
