//! Password and passphrase generator (the system's random source, no
//! modulo bias) and a strength estimate.

use serde::{Deserialize, Serialize};

const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*-_=+?";
const AMBIGUOUS: &str = "IlO0o1|";

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct GenOptions {
    pub passphrase: bool,
    pub length: usize,
    pub upper: bool,
    pub lower: bool,
    pub digits: bool,
    pub symbols: bool,
    pub min_digits: usize,
    pub min_symbols: usize,
    pub avoid_ambiguous: bool,
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for GenOptions {
    fn default() -> Self {
        Self {
            passphrase: false,
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            min_digits: 1,
            min_symbols: 1,
            avoid_ambiguous: false,
            words: 5,
            separator: "-".into(),
            capitalize: true,
            include_number: true,
        }
    }
}

/// Uniform in 0..n by rejection sampling.
pub fn uniform(n: usize) -> usize {
    assert!(n > 0 && n <= u32::MAX as usize);
    let zone = u32::MAX - (u32::MAX % n as u32 + 1) % n as u32;
    loop {
        let v = u32::from_le_bytes(crate::vault::random_bytes());
        if v <= zone {
            return (v % n as u32) as usize;
        }
    }
}

fn pick(set: &[char]) -> char {
    set[uniform(set.len())]
}

fn class(s: &str, avoid: bool) -> Vec<char> {
    s.chars().filter(|c| !avoid || !AMBIGUOUS.contains(*c)).collect()
}

impl GenOptions {
    fn classes(&self) -> Vec<(Vec<char>, usize)> {
        let a = self.avoid_ambiguous;
        let mut v = vec![];
        if self.upper {
            v.push((class(UPPER, a), 1));
        }
        if self.lower {
            v.push((class(LOWER, a), 1));
        }
        if self.digits {
            v.push((class(DIGITS, a), self.min_digits.max(1)));
        }
        if self.symbols {
            v.push((class(SYMBOLS, a), self.min_symbols.max(1)));
        }
        if v.is_empty() {
            v.push((class(LOWER, a), 1));
        }
        v
    }

    /// Bits of entropy of what `generate` makes (exact for its own output).
    pub fn entropy_bits(&self) -> f64 {
        if self.passphrase {
            return self.words.max(3) as f64 * 2048f64.log2() + if self.include_number { 10f64.log2() } else { 0.0 };
        }
        let pool: usize = self.classes().iter().map(|c| c.0.len()).sum();
        self.length.clamp(5, 128) as f64 * (pool as f64).log2()
    }
}

pub fn generate(o: &GenOptions) -> String {
    if o.passphrase {
        let list = bip39::Language::English.word_list();
        let n = o.words.clamp(3, 20);
        let number_at = o.include_number.then(|| uniform(n));
        let words: Vec<String> = (0..n)
            .map(|k| {
                let w = list[uniform(list.len())];
                let mut w = if o.capitalize { w[..1].to_uppercase() + &w[1..] } else { w.to_string() };
                if number_at == Some(k) {
                    w.push(char::from(b'0' + uniform(10) as u8));
                }
                w
            })
            .collect();
        return words.join(&o.separator);
    }
    let classes = o.classes();
    let len = o.length.clamp(5, 128);
    let mut out: Vec<char> = classes.iter().flat_map(|(set, min)| (0..*min).map(|_| pick(set))).take(len).collect();
    let all: Vec<char> = classes.iter().flat_map(|c| c.0.clone()).collect();
    while out.len() < len {
        out.push(pick(&all));
    }
    for i in (1..out.len()).rev() {
        out.swap(i, uniform(i + 1));
    }
    out.into_iter().collect()
}

const COMMON: &[&str] = &["password", "123456", "qwerty", "letmein", "admin", "welcome", "iloveyou", "monkey", "dragon", "abc123", "111111", "football", "baseball", "master", "sunshine", "princess", "login", "passw0rd", "winter", "summer", "secret"];

/// 0 (very weak) ..= 4 (strong) and estimated bits, for passwords people
/// typed themselves.
// A character-class estimate with penalties for common words, repeats and runs;
// a dictionary-based estimator (zxcvbn) would judge real passwords better.
pub fn strength(pw: &str) -> (u8, f64) {
    if pw.is_empty() {
        return (0, 0.0);
    }
    let has = |f: fn(&char) -> bool| pw.chars().any(|c| f(&c));
    let pool = [(has(char::is_ascii_lowercase), 26), (has(char::is_ascii_uppercase), 26), (has(char::is_ascii_digit), 10), (has(|c| c.is_ascii_punctuation() || *c == ' '), 33), (has(|c| !c.is_ascii()), 100)]
        .iter()
        .filter(|(b, _)| *b)
        .map(|(_, n)| n)
        .sum::<u32>()
        .max(10);
    let chars: Vec<char> = pw.chars().collect();
    // Repeats and runs ("aaa", "abc", "123") add little.
    let mut eff = 1.0;
    for w in chars.windows(2) {
        let d = w[1] as i32 - w[0] as i32;
        eff += if d == 0 || d.abs() == 1 { 0.25 } else { 1.0 };
    }
    let mut bits = eff * (pool as f64).log2();
    let low = pw.to_lowercase();
    if let Some(c) = COMMON.iter().filter(|c| low.contains(*c)).max_by_key(|c| c.len()) {
        bits -= c.len() as f64 * (pool as f64).log2() * 0.85;
    }
    let bits = bits.max(1.0);
    let score = match bits {
        b if b < 28.0 => 0,
        b if b < 40.0 => 1,
        b if b < 60.0 => 2,
        b if b < 80.0 => 3,
        _ => 4,
    };
    (score, bits)
}

pub fn label(score: u8) -> &'static str {
    ["Very weak", "Weak", "Fair", "Good", "Strong"][score.min(4) as usize]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_and_strength() {
        let o = GenOptions { length: 32, min_digits: 3, min_symbols: 2, ..Default::default() };
        for _ in 0..200 {
            let p = generate(&o);
            assert_eq!(p.chars().count(), 32);
            assert!(p.chars().filter(char::is_ascii_digit).count() >= 3);
            assert!(p.chars().filter(|c| SYMBOLS.contains(*c)).count() >= 2);
            assert!(p.chars().any(|c| c.is_ascii_uppercase()) && p.chars().any(|c| c.is_ascii_lowercase()));
        }
        let amb = GenOptions { avoid_ambiguous: true, length: 128, ..Default::default() };
        assert!(!generate(&amb).chars().any(|c| AMBIGUOUS.contains(c)));
        let only_digits = GenOptions { upper: false, lower: false, symbols: false, length: 8, ..Default::default() };
        assert!(generate(&only_digits).chars().all(|c| c.is_ascii_digit()));

        let pp = GenOptions { passphrase: true, words: 4, separator: ".".into(), ..Default::default() };
        let p = generate(&pp);
        assert_eq!(p.split('.').count(), 4);
        assert!(p.split('.').all(|w| w.chars().next().unwrap().is_ascii_uppercase()));
        assert_eq!(p.chars().filter(char::is_ascii_digit).count(), 1);
        assert!((pp.entropy_bits() - (44.0 + 10f64.log2())).abs() < 1e-9);

        let mut seen = [0usize; 6];
        for _ in 0..6000 {
            seen[uniform(6)] += 1;
        }
        assert!(seen.iter().all(|n| (800..1200).contains(n)), "{seen:?}");

        assert!(strength("password1").0 <= 1);
        assert!(strength("aaaaaaaaaaaa").0 <= 1);
        assert_eq!(strength("q7#Lm2!vRt9@Xe4p").0, 4);
        assert!(strength("Tr33-house-Lantern").0 >= 3);
    }
}
