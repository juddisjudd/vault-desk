use hmac::{Hmac, KeyInit, Mac};

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TotpSpec {
    secret: Vec<u8>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
    steam: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining: u64,
}

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let cleaned: String =
        input.chars().filter(|c| !matches!(c, ' ' | '-' | '=')).map(|c| c.to_ascii_uppercase()).collect();
    let mut spec = data_encoding::Specification::new();
    spec.symbols.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
    spec.check_trailing_bits = false;
    let encoding = spec.encoding().expect("valid base32 specification");
    encoding.decode(cleaned.as_bytes()).map_err(|_| Error::Crypto("the authenticator key is not valid base32".into()))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Some(b) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse(input: &str) -> Result<TotpSpec> {
    let input = input.trim();
    let lower = input.to_ascii_lowercase();
    if lower.starts_with("steam://") {
        return Ok(TotpSpec {
            secret: base32_decode(&input[8..])?,
            algorithm: Algorithm::Sha1,
            digits: 5,
            period: 30,
            steam: true,
        });
    }
    if lower.starts_with("otpauth://") {
        let mut spec = TotpSpec { secret: Vec::new(), algorithm: Algorithm::Sha1, digits: 6, period: 30, steam: false };
        let query = input.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut found_secret = false;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = percent_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "secret" => {
                    spec.secret = base32_decode(&v)?;
                    found_secret = true;
                }
                "algorithm" => {
                    spec.algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => Algorithm::Sha1,
                    }
                }
                "digits" => spec.digits = v.parse().ok().filter(|d| (1..=10).contains(d)).unwrap_or(6),
                "period" => spec.period = v.parse().ok().filter(|p| *p > 0).unwrap_or(30),
                _ => {}
            }
        }
        if !found_secret {
            return Err(Error::Crypto("the otpauth URI has no secret".into()));
        }
        return Ok(spec);
    }
    Ok(TotpSpec { secret: base32_decode(input)?, algorithm: Algorithm::Sha1, digits: 6, period: 30, steam: false })
}

fn hmac(algorithm: Algorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    fn run<M: Mac + KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }
    match algorithm {
        Algorithm::Sha1 => run::<Hmac<sha1::Sha1>>(key, msg),
        Algorithm::Sha256 => run::<Hmac<sha2::Sha256>>(key, msg),
        Algorithm::Sha512 => run::<Hmac<sha2::Sha512>>(key, msg),
    }
}

pub fn generate_at(input: &str, unix_time: u64) -> Result<TotpCode> {
    let spec = parse(input)?;
    if spec.secret.is_empty() {
        return Err(Error::Crypto("the authenticator key is empty".into()));
    }
    let counter = unix_time / spec.period;
    let digest = hmac(spec.algorithm, &spec.secret, &counter.to_be_bytes());
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary =
        u32::from_be_bytes([digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
    let code = if spec.steam {
        let mut v = binary;
        (0..spec.digits)
            .map(|_| {
                let c = STEAM_ALPHABET[(v as usize) % STEAM_ALPHABET.len()] as char;
                v /= STEAM_ALPHABET.len() as u32;
                c
            })
            .collect()
    } else {
        let modulo = 10u64.pow(spec.digits);
        format!("{:0width$}", binary as u64 % modulo, width = spec.digits as usize)
    };
    Ok(TotpCode { code, period: spec.period, remaining: spec.period - (unix_time % spec.period) })
}

pub fn generate_now(input: &str) -> Result<TotpCode> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    generate_at(input, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SHA1: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_sha1() {
        let uri = format!("otpauth://totp/x?secret={RFC_SHA1}&digits=8");
        assert_eq!(generate_at(&uri, 59).unwrap().code, "94287082");
        assert_eq!(generate_at(&uri, 1111111109).unwrap().code, "07081804");
        assert_eq!(generate_at(&uri, 20000000000).unwrap().code, "65353130");
    }

    #[test]
    fn rfc6238_sha256_and_sha512() {
        let s256 = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890123456789012");
        let uri = format!("otpauth://totp/x?secret={s256}&digits=8&algorithm=SHA256");
        assert_eq!(generate_at(&uri, 59).unwrap().code, "46119246");
        let seed512 = b"1234567890123456789012345678901234567890123456789012345678901234";
        let s512 = data_encoding::BASE32_NOPAD.encode(seed512);
        let uri = format!("otpauth://totp/x?secret={s512}&digits=8&algorithm=SHA512");
        assert_eq!(generate_at(&uri, 59).unwrap().code, "90693936");
    }

    #[test]
    fn plain_secret_with_spaces_and_lowercase() {
        let code = generate_at("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59).unwrap();
        assert_eq!(code.code, "287082");
        assert_eq!(code.remaining, 1);
    }

    #[test]
    fn steam_codes_use_steam_alphabet() {
        let code = generate_at(&format!("steam://{RFC_SHA1}"), 59).unwrap();
        assert_eq!(code.code.len(), 5);
        assert!(code.code.bytes().all(|b| STEAM_ALPHABET.contains(&b)));
    }

    #[test]
    fn rejects_garbage() {
        assert!(generate_at("not base32!!", 0).is_err());
        assert!(generate_at("otpauth://totp/x?issuer=y", 0).is_err());
    }
}
