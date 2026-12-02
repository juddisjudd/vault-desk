use std::time::Duration;

use sha1::{Digest, Sha1};

use crate::error::{Error, Result};

const RANGE_API: &str = "https://api.pwnedpasswords.com/range/";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Good,
    Strong,
}

impl Strength {
    pub fn level(self) -> u8 {
        self as u8
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::VeryWeak => "Very weak",
            Self::Weak => "Weak",
            Self::Fair => "Fair",
            Self::Good => "Good",
            Self::Strong => "Strong",
        }
    }
}

pub fn strength(password: &str, user_inputs: &[&str]) -> Option<Strength> {
    if password.is_empty() {
        return None;
    }
    let inputs: Vec<&str> = user_inputs.iter().copied().filter(|s| !s.trim().is_empty()).collect();
    Some(match u8::from(zxcvbn::zxcvbn(password, &inputs).score()) {
        0 => Strength::VeryWeak,
        1 => Strength::Weak,
        2 => Strength::Fair,
        3 => Strength::Good,
        _ => Strength::Strong,
    })
}

fn sha1_hex(password: &str) -> String {
    data_encoding::HEXUPPER.encode(&Sha1::digest(password.as_bytes()))
}

fn count_in_range(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|line| line.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, n)| n.trim().parse().ok())
        .unwrap_or(0)
}

// Only the first five characters of the password's SHA-1 hash leave this computer.
pub fn breach_count(password: &str) -> Result<u64> {
    let hash = sha1_hex(password);
    let (prefix, suffix) = hash.split_at(5);
    let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(20)))
        .user_agent(format!("VaultDesk/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .into();
    let mut resp = agent
        .get(format!("{RANGE_API}{prefix}"))
        .header("Add-Padding", "true")
        .call()
        .map_err(|e| Error::Network(e.to_string()))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(Error::Network(format!("the breach service answered with HTTP {status}")));
    }
    let body = resp.body_mut().read_to_string().map_err(|e| Error::Network(e.to_string()))?;
    Ok(count_in_range(&body, suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_like_the_range_api_expects() {
        assert_eq!(sha1_hex("password"), "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn finds_suffix_count_and_ignores_padding() {
        let body = "003D68EB55068C33ACE09247EE4C639306B:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n\
                    FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";
        assert_eq!(count_in_range(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 9_659_365);
        assert_eq!(count_in_range(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"), 9_659_365);
        assert_eq!(count_in_range(body, "0000000000000000000000000000000000A"), 0);
    }

    #[test]
    fn rates_obvious_and_random_passwords() {
        assert_eq!(strength("", &[]), None);
        assert_eq!(strength("password", &[]), Some(Strength::VeryWeak));
        assert_eq!(strength("octocat2024", &["octocat"]).map(|s| s <= Strength::Weak), Some(true));
        assert_eq!(strength("q7#Vt9!mWz2$Lp4x", &[]), Some(Strength::Strong));
    }
}
