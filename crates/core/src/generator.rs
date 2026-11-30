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
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self { length: 20, uppercase: true, lowercase: true, digits: true, symbols: true, avoid_ambiguous: false }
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
    let mut sets: Vec<Vec<char>> =
        [(options.uppercase, UPPER), (options.lowercase, LOWER), (options.digits, DIGITS), (options.symbols, SYMBOLS)]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, chars)| chars.chars().filter(|c| !(options.avoid_ambiguous && AMBIGUOUS.contains(*c))).collect())
            .collect();
    if sets.is_empty() {
        sets.push(LOWER.chars().collect());
    }
    let length = options.length.clamp(MIN_LENGTH.max(sets.len()), MAX_LENGTH);
    let all: Vec<char> = sets.iter().flatten().copied().collect();
    let mut rng = rand::rng();
    let mut out: Vec<char> = sets.iter().map(|set| set[rng.random_range(0..set.len())]).collect();
    while out.len() < length {
        out.push(all[rng.random_range(0..all.len())]);
    }
    out.shuffle(&mut rng);
    out.into_iter().collect()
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
}
