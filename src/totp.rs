//! Two-factor codes (RFC 6238 TOTP) from a base32 secret or an
//! `otpauth://totp/...` link, as authenticator apps and Bitwarden store them.

use hmac::{Hmac, Mac};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Totp {
    pub secret: Vec<u8>,
    pub digits: u32,
    pub period: u64,
    pub algo: Algo,
    pub issuer: String,
    pub account: String,
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut bits, mut acc, mut out) = (0u32, 0u64, Vec::new());
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return None,
        };
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match (b[i], hex) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
                continue;
            }
            (b'+', _) => out.push(b' '),
            (c, _) => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Totp {
    /// A bare base32 secret or an `otpauth://totp/` link.
    pub fn parse(text: &str) -> Option<Self> {
        let t = text.trim();
        let mut me = Self { secret: vec![], digits: 6, period: 30, algo: Algo::Sha1, issuer: String::new(), account: String::new() };
        let Some(rest) = t.strip_prefix("otpauth://totp/").or_else(|| t.strip_prefix("otpauth://TOTP/")) else {
            me.secret = base32_decode(t)?;
            return Some(me);
        };
        let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
        let label = percent_decode(label);
        match label.split_once(':') {
            Some((i, a)) => (me.issuer, me.account) = (i.trim().into(), a.trim().into()),
            None => me.account = label,
        }
        for kv in query.split('&') {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            let v = percent_decode(v);
            match k.to_ascii_lowercase().as_str() {
                "secret" => me.secret = base32_decode(&v)?,
                "digits" => me.digits = v.parse().ok().filter(|d| (6..=10).contains(d))?,
                "period" => me.period = v.parse().ok().filter(|p| *p > 0)?,
                "issuer" => me.issuer = v,
                "algorithm" => {
                    me.algo = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => Algo::Sha1,
                        "SHA256" => Algo::Sha256,
                        "SHA512" => Algo::Sha512,
                        _ => return None,
                    }
                }
                _ => {}
            }
        }
        (!me.secret.is_empty()).then_some(me)
    }

    pub fn code_at(&self, unix: u64) -> String {
        let msg = (unix / self.period).to_be_bytes();
        let h = match self.algo {
            Algo::Sha1 => mac::<Hmac<sha1::Sha1>>(&self.secret, &msg),
            Algo::Sha256 => mac::<Hmac<sha2::Sha256>>(&self.secret, &msg),
            Algo::Sha512 => mac::<Hmac<sha2::Sha512>>(&self.secret, &msg),
        };
        let o = (h[h.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]) as u64;
        format!("{:0width$}", bin % 10u64.pow(self.digits), width = self.digits as usize)
    }

    /// The current code and the seconds it stays valid.
    pub fn now(&self) -> (String, u64) {
        let t = crate::vault::now() as u64;
        (self.code_at(t), self.period - t % self.period)
    }
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = <M as Mac>::new_from_slice(key).expect("hmac takes any key length");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

/// "123 456" for reading aloud / typing.
pub fn grouped(code: &str) -> String {
    let mid = code.len() / 2;
    format!("{} {}", &code[..mid], &code[mid..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors_and_links() {
        // RFC 6238 appendix B, 8 digits.
        let mk = |secret: &[u8], algo| Totp { secret: secret.to_vec(), digits: 8, period: 30, algo, issuer: String::new(), account: String::new() };
        let s1 = mk(b"12345678901234567890", Algo::Sha1);
        let s256 = mk(b"12345678901234567890123456789012", Algo::Sha256);
        let s512 = mk(b"1234567890123456789012345678901234567890123456789012345678901234", Algo::Sha512);
        assert_eq!(s1.code_at(59), "94287082");
        assert_eq!(s256.code_at(59), "46119246");
        assert_eq!(s512.code_at(59), "90693936");
        assert_eq!(s1.code_at(1111111109), "07081804");
        assert_eq!(s1.code_at(20000000000), "65353130");

        assert_eq!(base32_decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(), b"12345678901234567890");
        assert_eq!(base32_decode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq").unwrap(), b"12345678901234567890");
        assert!(base32_decode("not base32!").is_none());

        let t = Totp::parse("otpauth://totp/ACME%20Co:john@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=ACME%20Co&algorithm=SHA1&digits=8&period=30").unwrap();
        assert_eq!((t.issuer.as_str(), t.account.as_str(), t.digits), ("ACME Co", "john@example.com", 8));
        assert_eq!(t.code_at(59), "94287082");
        assert_eq!(Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap().code_at(59), "287082");
        assert!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&digits=99").is_none());
        assert_eq!(grouped("287082"), "287 082");
    }
}
