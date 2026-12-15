use serde_json::Value;

use crate::generator::{PassphraseOptions, PasswordKind, PasswordOptions};
use crate::json::str_field;
use crate::vault::{OrgRole, Organization};

const MASTER_PASSWORD: u64 = 1;
const PASSWORD_GENERATOR: u64 = 2;
const PERSONAL_OWNERSHIP: u64 = 5;
const DISABLE_SEND: u64 = 6;
const SEND_OPTIONS: u64 = 7;
const MAXIMUM_VAULT_TIMEOUT: u64 = 9;
const DISABLE_PERSONAL_VAULT_EXPORT: u64 = 10;
const REMOVE_UNLOCK_WITH_PIN: u64 = 14;
const RESTRICTED_ITEM_TYPES: u64 = 15;
const SEND_CONTROLS: u64 = 21;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeneratorPolicy {
    pub kind: Option<PasswordKind>,
    pub min_length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub min_digits: usize,
    pub min_symbols: usize,
    pub min_words: usize,
    pub capitalize: bool,
    pub include_number: bool,
}

impl GeneratorPolicy {
    fn merge(&mut self, data: &Value) {
        let num =
            |key: &str, max: usize| data.get(key).and_then(Value::as_u64).map_or(0, |v| v.min(max as u64) as usize);
        let flag = |key: &str| data.get(key).and_then(Value::as_bool).unwrap_or(false);
        match data.get("overridePasswordType").or_else(|| data.get("defaultType")).and_then(Value::as_str) {
            Some("password") => self.kind = Some(PasswordKind::Password),
            Some("passphrase") if self.kind.is_none() => self.kind = Some(PasswordKind::Passphrase),
            _ => {}
        }
        self.min_length = self.min_length.max(num("minLength", crate::generator::MAX_LENGTH));
        self.uppercase |= flag("useUpper");
        self.lowercase |= flag("useLower");
        self.digits |= flag("useNumbers");
        self.symbols |= flag("useSpecial");
        self.min_digits = self.min_digits.max(num("minNumbers", crate::generator::MAX_LENGTH));
        self.min_symbols = self.min_symbols.max(num("minSpecial", crate::generator::MAX_LENGTH));
        self.min_words = self.min_words.max(num("minNumberWords", crate::generator::MAX_WORDS));
        self.capitalize |= flag("capitalize");
        self.include_number |= flag("includeNumber");
    }

    pub fn kind(&self, chosen: PasswordKind) -> PasswordKind {
        self.kind.unwrap_or(chosen)
    }

    pub fn password(&self, options: &PasswordOptions) -> PasswordOptions {
        let mut o = *options;
        o.uppercase |= self.uppercase;
        o.lowercase |= self.lowercase;
        o.digits |= self.digits || self.min_digits > 0;
        o.symbols |= self.symbols || self.min_symbols > 0;
        o.min_digits = o.min_digits.max(self.min_digits);
        o.min_symbols = o.min_symbols.max(self.min_symbols);
        o.length = o.length.max(self.min_length);
        o
    }

    pub fn passphrase(&self, options: &PassphraseOptions) -> PassphraseOptions {
        let mut o = options.clone();
        o.words = o.words.max(self.min_words);
        o.capitalize |= self.capitalize;
        o.include_number |= self.include_number;
        o
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MasterPasswordPolicy {
    pub min_complexity: u8,
    pub min_length: usize,
    pub require_upper: bool,
    pub require_lower: bool,
    pub require_numbers: bool,
    pub require_special: bool,
}

const SPECIAL: &str = "!@#$%^&*";

impl MasterPasswordPolicy {
    fn merge(&mut self, data: &Value) {
        let number = |key: &str| data.get(key).and_then(Value::as_u64).unwrap_or(0);
        let flag = |key: &str| data.get(key).and_then(Value::as_bool).unwrap_or(false);
        self.min_complexity = self.min_complexity.max(number("minComplexity").min(4) as u8);
        self.min_length = self.min_length.max(number("minLength").min(1024) as usize);
        self.require_upper |= flag("requireUpper");
        self.require_lower |= flag("requireLower");
        self.require_numbers |= flag("requireNumbers");
        self.require_special |= flag("requireSpecial");
    }

    pub fn requirements(&self) -> Vec<String> {
        self.check(None, 0)
    }

    pub fn unmet(&self, password: &str, strength: u8) -> Vec<String> {
        self.check(Some(password), strength)
    }

    fn check(&self, password: Option<&str>, strength: u8) -> Vec<String> {
        let fails = |ok: &dyn Fn(&str) -> bool| password.is_none_or(|p| !ok(p));
        let mut out = Vec::new();
        if self.min_length > 0 && fails(&|p| p.chars().count() >= self.min_length) {
            out.push(format!("at least {} characters", self.min_length));
        }
        if self.require_upper && fails(&|p| p.chars().any(char::is_uppercase)) {
            out.push("an uppercase letter".into());
        }
        if self.require_lower && fails(&|p| p.chars().any(char::is_lowercase)) {
            out.push("a lowercase letter".into());
        }
        if self.require_numbers && fails(&|p| p.chars().any(|c| c.is_ascii_digit())) {
            out.push("a number".into());
        }
        if self.require_special && fails(&|p| p.chars().any(|c| SPECIAL.contains(c))) {
            out.push(format!("one of {SPECIAL}"));
        }
        if self.min_complexity > 0 && (password.is_none() || strength < self.min_complexity) {
            let label = ["very weak", "weak", "fair", "good", "strong"][usize::from(self.min_complexity)];
            out.push(format!("a strength of {label} or better"));
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policies {
    pub personal_ownership: bool,
    pub disable_send: bool,
    pub disable_hide_email: bool,
    pub disable_personal_export: bool,
    pub disable_pin_unlock: bool,
    pub max_vault_timeout: Option<u32>,
    pub restrict_cards: bool,
    pub generator: Option<GeneratorPolicy>,
    pub master_password: Option<MasterPasswordPolicy>,
}

fn data_of(policy: &Value) -> Value {
    match policy.get("data") {
        Some(Value::String(s)) => serde_json::from_str(s).map(crate::json::normalize_keys).unwrap_or(Value::Null),
        Some(v) => v.clone(),
        None => Value::Null,
    }
}

fn is_exempt(kind: u64, org: &Organization) -> bool {
    match kind {
        PASSWORD_GENERATOR | REMOVE_UNLOCK_WITH_PIN | RESTRICTED_ITEM_TYPES => false,
        MAXIMUM_VAULT_TIMEOUT => org.role == OrgRole::Owner,
        PERSONAL_OWNERSHIP => org.is_admin(),
        _ => org.can_manage_policies,
    }
}

impl Policies {
    pub fn from_sync(policies: &[Value], orgs: &[Organization]) -> Self {
        let mut out = Self::default();
        for policy in policies {
            if !policy.get("enabled").and_then(Value::as_bool).unwrap_or(false) {
                continue;
            }
            let Some(org) = str_field(policy, "organizationId").and_then(|id| orgs.iter().find(|o| o.id == id)) else {
                continue;
            };
            let Some(kind) = policy.get("type").and_then(Value::as_u64) else { continue };
            if !org.use_policies || is_exempt(kind, org) {
                continue;
            }
            let data = data_of(policy);
            let flag = |key: &str| data.get(key).and_then(Value::as_bool).unwrap_or(false);
            match kind {
                MASTER_PASSWORD => out.master_password.get_or_insert_with(MasterPasswordPolicy::default).merge(&data),
                PASSWORD_GENERATOR => out.generator.get_or_insert_with(GeneratorPolicy::default).merge(&data),
                PERSONAL_OWNERSHIP => out.personal_ownership = true,
                DISABLE_SEND => out.disable_send = true,
                SEND_OPTIONS => out.disable_hide_email |= flag("disableHideEmail"),
                SEND_CONTROLS => {
                    out.disable_send |= flag("disableSend");
                    out.disable_hide_email |= flag("disableHideEmail");
                }
                MAXIMUM_VAULT_TIMEOUT => {
                    if let Some(minutes) = data.get("minutes").and_then(Value::as_u64).filter(|m| *m > 0) {
                        let minutes = minutes.min(u64::from(u32::MAX)) as u32;
                        out.max_vault_timeout = Some(out.max_vault_timeout.map_or(minutes, |m| m.min(minutes)));
                    }
                }
                DISABLE_PERSONAL_VAULT_EXPORT => out.disable_personal_export = true,
                REMOVE_UNLOCK_WITH_PIN => out.disable_pin_unlock = true,
                RESTRICTED_ITEM_TYPES => out.restrict_cards = true,
                _ => {}
            }
        }
        out
    }

    pub fn lock_minutes(&self, chosen: u32) -> u32 {
        match self.max_vault_timeout {
            Some(max) if chosen == 0 || chosen > max => max,
            _ => chosen,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn org(id: &str, role: OrgRole) -> Organization {
        Organization {
            id: id.into(),
            name: id.into(),
            role,
            can_export: false,
            can_manage_policies: matches!(role, OrgRole::Owner | OrgRole::Admin),
            edit_any_collection: false,
            use_policies: true,
        }
    }

    #[test]
    fn members_get_policies_and_admins_are_exempt() {
        let policies = vec![
            json!({ "organizationId": "o1", "type": 5, "enabled": true, "data": null }),
            json!({ "organizationId": "o1", "type": 6, "enabled": false, "data": null }),
            json!({ "organizationId": "o2", "type": 5, "enabled": true, "data": null }),
            json!({ "organizationId": "o2", "type": 14, "enabled": true, "data": null }),
            json!({ "organizationId": "o9", "type": 10, "enabled": true, "data": null }),
        ];
        let member = Policies::from_sync(&policies, &[org("o1", OrgRole::User)]);
        assert!(member.personal_ownership);
        assert!(!member.disable_send);
        assert!(!member.disable_personal_export);
        let admin = Policies::from_sync(&policies, &[org("o2", OrgRole::Admin)]);
        assert!(!admin.personal_ownership);
        assert!(admin.disable_pin_unlock);
    }

    #[test]
    fn generator_policies_combine_to_the_strictest() {
        let policies = vec![
            json!({ "organizationId": "o1", "type": 2, "enabled": true,
                    "data": { "minLength": 16, "useSpecial": true, "minNumbers": 3, "overridePasswordType": "passphrase" } }),
            json!({ "organizationId": "o2", "type": 2, "enabled": true,
                    "data": { "minLength": 24, "minNumberWords": 5, "overridePasswordType": "password" } }),
        ];
        let p = Policies::from_sync(&policies, &[org("o1", OrgRole::Owner), org("o2", OrgRole::User)]);
        let generator = p.generator.unwrap();
        assert_eq!(generator.kind, Some(PasswordKind::Password));
        let options = generator.password(&PasswordOptions { length: 12, symbols: false, ..Default::default() });
        assert_eq!(options.length, 24);
        assert!(options.symbols && options.digits);
        assert_eq!(options.min_digits, 3);
        assert_eq!(generator.passphrase(&PassphraseOptions::default()).words, 6);
        assert_eq!(generator.passphrase(&PassphraseOptions { words: 3, ..Default::default() }).words, 5);
    }

    #[test]
    fn vault_timeout_is_capped() {
        let policies = vec![json!({ "organizationId": "o1", "type": 9, "enabled": true, "data": { "minutes": 30 } })];
        let p = Policies::from_sync(&policies, &[org("o1", OrgRole::User)]);
        assert_eq!(p.lock_minutes(15), 15);
        assert_eq!(p.lock_minutes(60), 30);
        assert_eq!(p.lock_minutes(0), 30);
    }

    #[test]
    fn master_password_policy_merges_and_checks() {
        let policies = vec![
            json!({ "organizationId": "o1", "type": 1, "enabled": true,
                    "data": { "minLength": 14, "requireUpper": true, "minComplexity": 3 } }),
            json!({ "organizationId": "o2", "type": 1, "enabled": true, "data": { "minLength": 12, "requireNumbers": true } }),
        ];
        let p = Policies::from_sync(&policies, &[org("o1", OrgRole::User), org("o2", OrgRole::User)]);
        let mp = p.master_password.unwrap();
        assert_eq!((mp.min_length, mp.min_complexity, mp.require_upper, mp.require_numbers), (14, 3, true, true));
        assert_eq!(
            mp.requirements(),
            ["at least 14 characters", "an uppercase letter", "a number", "a strength of good or better"]
        );
        assert_eq!(mp.unmet("short", 4), ["at least 14 characters", "an uppercase letter", "a number"]);
        assert!(mp.unmet("Correct horse 42 battery", 3).is_empty());
        assert_eq!(mp.unmet("Correct horse 42 battery", 2), ["a strength of good or better"]);
        assert!(Policies::from_sync(&policies[..1], &[org("o1", OrgRole::Admin)]).master_password.is_none());
    }

    #[test]
    fn stringified_pascal_case_policy_data_is_enforced_and_clamped() {
        let policies = vec![
            json!({ "organizationId": "o1", "type": 9, "enabled": true, "data": "{\"Minutes\":15}" }),
            json!({ "organizationId": "o1", "type": 2, "enabled": true, "data": "{\"MinLength\":9999,\"MinNumbers\":9999,\"MinNumberWords\":999}" }),
        ];
        let p = Policies::from_sync(&policies, &[org("o1", OrgRole::User)]);
        assert_eq!(p.max_vault_timeout, Some(15));
        let gen_policy = p.generator.unwrap();
        assert_eq!(gen_policy.min_length, crate::generator::MAX_LENGTH);
        assert_eq!(gen_policy.min_digits, crate::generator::MAX_LENGTH);
        assert_eq!(gen_policy.min_words, crate::generator::MAX_WORDS);
    }
}
