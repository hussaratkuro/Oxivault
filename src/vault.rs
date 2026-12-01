//! The vault file and what's in it.
//!
//! `vault.json` keeps the key-derivation settings and one encrypted blob:
//! the master password goes through Argon2id (64 MiB, 3 passes) into a
//! 256-bit key, and the items, folders and settings are sealed with
//! XChaCha20-Poly1305 under a fresh random nonce on every save. Nothing but
//! the optional password hint is stored readable. Saves are atomic (a
//! temporary file renamed over the old one, which is kept as `vault.json.bak`),
//! and both files are readable by you only.

use crate::passgen::GenOptions;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

const AAD: &[u8] = b"oxivault v1";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Login,
    Card,
    Identity,
    Note,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Login, Kind::Card, Kind::Identity, Kind::Note];
    pub fn label(self) -> &'static str {
        match self {
            Kind::Login => "Login",
            Kind::Card => "Card",
            Kind::Identity => "Identity",
            Kind::Note => "Secure note",
        }
    }
    pub fn plural(self) -> &'static str {
        match self {
            Kind::Login => "Logins",
            Kind::Card => "Cards",
            Kind::Identity => "Identities",
            Kind::Note => "Secure notes",
        }
    }
    pub fn icon(self) -> &'static str {
        match self {
            Kind::Login => "\u{f0ac}",
            Kind::Card => "\u{f09d}",
            Kind::Identity => "\u{f2c2}",
            Kind::Note => "\u{f249}",
        }
    }
    /// The fields a card or identity has: (key, label, hidden). Keys are
    /// Bitwarden's, so its exports read straight in.
    pub fn info_fields(self) -> &'static [(&'static str, &'static str, bool)] {
        match self {
            Kind::Card => &[
                ("cardholderName", "Cardholder name", false),
                ("brand", "Brand", false),
                ("number", "Number", true),
                ("expMonth", "Expiry month", false),
                ("expYear", "Expiry year", false),
                ("code", "Security code", true),
            ],
            Kind::Identity => &[
                ("title", "Title", false),
                ("firstName", "First name", false),
                ("middleName", "Middle name", false),
                ("lastName", "Last name", false),
                ("username", "Username", false),
                ("company", "Company", false),
                ("email", "Email", false),
                ("phone", "Phone", false),
                ("ssn", "National ID", true),
                ("passportNumber", "Passport number", true),
                ("licenseNumber", "License number", false),
                ("address1", "Address", false),
                ("address2", "Address 2", false),
                ("city", "City / Town", false),
                ("state", "State / Province", false),
                ("postalCode", "Postal code", false),
                ("country", "Country", false),
            ],
            _ => &[],
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug, Zeroize)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub hidden: bool,
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug, Zeroize)]
pub struct Past {
    pub at: i64,
    pub value: String,
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug, Zeroize)]
#[serde(default)]
pub struct Item {
    pub id: String,
    #[zeroize(skip)]
    pub kind: Kind,
    pub name: String,
    pub folder: String,
    pub favorite: bool,
    pub username: String,
    pub password: String,
    pub uris: Vec<String>,
    /// Base32 secret or otpauth:// link.
    pub totp: String,
    pub notes: String,
    /// Card / identity fields by key (see `Kind::info_fields`).
    pub info: Vec<Field>,
    pub custom: Vec<Field>,
    pub history: Vec<Past>,
    pub created: i64,
    pub updated: i64,
    /// In the trash since.
    pub deleted: Option<i64>,
}

impl Item {
    pub fn new(kind: Kind) -> Self {
        let t = now();
        Self { id: new_id(), kind, created: t, updated: t, ..Default::default() }
    }

    pub fn info(&self, key: &str) -> &str {
        self.info.iter().find(|f| f.name == key).map(|f| f.value.as_str()).unwrap_or("")
    }

    pub fn set_info(&mut self, key: &str, value: String) {
        match self.info.iter_mut().find(|f| f.name == key) {
            Some(f) => f.value = value,
            None if !value.is_empty() => self.info.push(Field { name: key.into(), value, hidden: false }),
            None => {}
        }
    }

    /// The second line in lists: username, card ending, a name or the note's start.
    pub fn subtitle(&self) -> String {
        match self.kind {
            Kind::Login => self.username.clone(),
            Kind::Card => {
                let n = self.info("number");
                let tail: String = n.chars().filter(char::is_ascii_digit).rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                let brand = self.info("brand");
                match (brand.is_empty(), tail.is_empty()) {
                    (_, true) => brand.into(),
                    (true, false) => format!("•••• {tail}"),
                    (false, false) => format!("{brand}, •••• {tail}"),
                }
            }
            Kind::Identity => [self.info("firstName"), self.info("lastName")].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" "),
            Kind::Note => self.notes.lines().next().unwrap_or("").chars().take(60).collect(),
        }
    }

    pub fn matches(&self, q: &str) -> bool {
        q.is_empty()
            || [&self.name, &self.username, &self.folder, &self.notes].iter().any(|s| s.to_lowercase().contains(q))
            || self.uris.iter().any(|u| u.to_lowercase().contains(q))
            || self.info.iter().chain(&self.custom).any(|f| !f.hidden && f.value.to_lowercase().contains(q))
    }

    pub fn totp(&self) -> Option<crate::totp::Totp> {
        (!self.totp.trim().is_empty()).then(|| crate::totp::Totp::parse(&self.totp)).flatten()
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Settings {
    /// Minutes without input before the vault locks; 0 never.
    pub auto_lock_min: u32,
    /// Seconds before a copied secret is cleared from the clipboard; 0 never.
    pub clipboard_secs: u32,
    pub generator: GenOptions,
    /// Send each save to the phone paired with Oxidroid.
    pub phone_copy: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { auto_lock_min: 15, clipboard_secs: 30, generator: GenOptions::default(), phone_copy: false }
    }
}

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug, Zeroize)]
#[serde(default)]
pub struct Data {
    pub items: Vec<Item>,
    pub folders: Vec<String>,
    /// Generator history, newest first.
    pub generated: Vec<Past>,
    #[zeroize(skip)]
    pub settings: Settings,
    /// Each item's `updated` when this vault and the phone's copy last agreed.
    #[zeroize(skip)]
    pub phone_base: std::collections::BTreeMap<String, i64>,
    /// The phone's last edit taken in.
    #[zeroize(skip)]
    pub phone_merged: u64,
}

impl Data {
    pub fn item(&self, id: &str) -> Option<&Item> {
        self.items.iter().find(|i| i.id == id)
    }

    /// Every folder name in use or created, sorted.
    pub fn folder_names(&self) -> Vec<String> {
        let mut f: Vec<String> = self.folders.iter().cloned().chain(self.items.iter().filter(|i| i.deleted.is_none()).map(|i| i.folder.clone())).filter(|f| !f.is_empty()).collect();
        f.sort_by_key(|s| s.to_lowercase());
        f.dedup();
        f
    }

    /// How many live logins share each password.
    pub fn password_uses(&self) -> std::collections::HashMap<&str, usize> {
        let mut m = std::collections::HashMap::new();
        for i in self.items.iter().filter(|i| i.deleted.is_none() && !i.password.is_empty()) {
            *m.entry(i.password.as_str()).or_insert(0) += 1;
        }
        m
    }

    /// Lookup for other apps: id, name, or "folder/name"; case-insensitive.
    pub fn find(&self, reference: &str) -> Result<&Item, String> {
        let r = reference.trim().to_lowercase();
        let live = || self.items.iter().filter(|i| i.deleted.is_none());
        if let Some(i) = live().find(|i| i.id == r) {
            return Ok(i);
        }
        let hits: Vec<&Item> = live().filter(|i| i.name.to_lowercase() == r || format!("{}/{}", i.folder, i.name).to_lowercase() == r).collect();
        match hits.as_slice() {
            [one] => Ok(one),
            [] => Err(format!("no item named {reference:?} in the vault")),
            _ => Err(format!("{} items are named {reference:?}; use \"folder/name\" or the item id", hits.len())),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
pub struct Kdf {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for Kdf {
    fn default() -> Self {
        Self { m_kib: 64 * 1024, t: 3, p: 4 }
    }
}

#[derive(Serialize, Deserialize)]
struct File {
    format: String,
    version: u32,
    kdf: String,
    kdf_params: Kdf,
    salt: String,
    nonce: String,
    data: String,
    #[serde(default)]
    hint: String,
    #[serde(default)]
    fingerprint: bool,
}

pub struct Vault {
    /// None: a demo vault that is never saved.
    pub path: Option<PathBuf>,
    key: Zeroizing<[u8; 32]>,
    salt: [u8; 16],
    kdf: Kdf,
    pub hint: String,
    /// The desktop keyring holds this vault's key for fingerprint unlocking.
    pub fingerprint: bool,
    pub data: Data,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

fn derive(master: &str, salt: &[u8], kdf: Kdf) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(master.as_bytes(), salt, key.as_mut()).map_err(|e| e.to_string())?;
    Ok(key)
}

impl Vault {
    pub fn create(path: Option<PathBuf>, master: &str, hint: &str, kdf: Kdf) -> Result<Self, String> {
        let salt: [u8; 16] = random_bytes();
        let v = Self { path, key: derive(master, &salt, kdf)?, salt, kdf, hint: hint.trim().into(), fingerprint: false, data: Data::default() };
        v.save()?;
        Ok(v)
    }

    pub fn open(path: &Path, master: &str) -> Result<Self, String> {
        Self::open_with(path, "Wrong master password", |salt, kdf| derive(master, salt, kdf))
    }

    /// Opens with the key itself, as fingerprint unlocking does.
    pub fn open_key(path: &Path, key: &[u8; 32]) -> Result<Self, String> {
        Self::open_with(path, "The saved fingerprint key doesn't fit this vault any more. Use your master password, then turn fingerprint off and on in Settings", |_, _| Ok(Zeroizing::new(*key)))
    }

    /// Another copy of this vault (the phone's), opened with its key.
    pub fn read_with(text: &str, key: &[u8; 32]) -> Result<Self, String> {
        let mut v = Self::open_text(Path::new("the phone's copy"), text, "The phone's copy was sealed with another master password", |_, _| Ok(Zeroizing::new(*key)))?;
        v.path = None;
        Ok(v)
    }

    fn open_with(path: &Path, refused: &str, key: impl FnOnce(&[u8; 16], Kdf) -> Result<Zeroizing<[u8; 32]>, String>) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::open_text(path, &text, refused, key)
    }

    fn open_text(path: &Path, text: &str, refused: &str, key: impl FnOnce(&[u8; 16], Kdf) -> Result<Zeroizing<[u8; 32]>, String>) -> Result<Self, String> {
        let f: File = serde_json::from_str(text).map_err(|e| format!("{} is not an Oxivault file: {e}", path.display()))?;
        if f.format != "oxivault" || f.kdf != "argon2id" {
            return Err(format!("{} is not an Oxivault file", path.display()));
        }
        if f.version > 1 {
            return Err("This vault was written by a newer Oxivault".into());
        }
        let salt: [u8; 16] = b64_decode(&f.salt).and_then(|s| s.try_into().ok()).ok_or("The vault file is damaged (salt)")?;
        let nonce = b64_decode(&f.nonce).filter(|n| n.len() == 24).ok_or("The vault file is damaged (nonce)")?;
        let blob = b64_decode(&f.data).ok_or("The vault file is damaged (data)")?;
        let key = key(&salt, f.kdf_params)?;
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new(key.as_ref().into())
                .decrypt(XNonce::from_slice(&nonce), Payload { msg: &blob, aad: AAD })
                .map_err(|_| refused.to_string())?,
        );
        let data = serde_json::from_slice(&plain).map_err(|e| format!("The vault opened but its contents can't be read: {e}"))?;
        Ok(Self { path: Some(path.into()), key, salt, kdf: f.kdf_params, hint: f.hint, fingerprint: f.fingerprint, data })
    }

    /// Re-encrypts everything with a fresh nonce and replaces the file atomically.
    /// Includes the logins the browser add-on saved meanwhile.
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else { return Ok(()) };
        let pending = crate::browser::inbox();
        if crate::browser::waiting(&pending, path).next().is_none() {
            return self.write(&self.data);
        }
        let mut data = self.data.clone();
        crate::browser::take_in(&mut data.items, crate::browser::waiting(&pending, path));
        let r = self.write(&data);
        data.zeroize();
        r
    }

    /// For the browser add-on, which holds the save lock already.
    pub fn write_file(&self) -> Result<(), String> {
        self.write(&self.data)
    }

    fn write(&self, data: &Data) -> Result<(), String> {
        let Some(path) = &self.path else { return Ok(()) };
        let plain = Zeroizing::new(serde_json::to_vec(data).map_err(|e| e.to_string())?);
        let nonce: [u8; 24] = random_bytes();
        let blob = XChaCha20Poly1305::new(self.key.as_ref().into())
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad: AAD })
            .map_err(|_| "encryption failed".to_string())?;
        let f = File {
            format: "oxivault".into(),
            version: 1,
            kdf: "argon2id".into(),
            kdf_params: self.kdf,
            salt: b64_encode(&self.salt),
            nonce: b64_encode(&nonce),
            data: b64_encode(&blob),
            hint: self.hint.clone(),
            fingerprint: self.fingerprint,
        };
        write_private(path, serde_json::to_string_pretty(&f).map_err(|e| e.to_string())?.as_bytes())
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn check_master(&self, master: &str) -> bool {
        derive(master, &self.salt, self.kdf).is_ok_and(|k| k.iter().zip(self.key.iter()).fold(0, |a, (x, y)| a | (x ^ y)) == 0)
    }

    pub fn change_master(&mut self, master: &str, hint: &str) -> Result<(), String> {
        let salt: [u8; 16] = random_bytes();
        let key = derive(master, &salt, Kdf::default())?;
        let old = (std::mem::replace(&mut self.key, key), self.salt, self.kdf, std::mem::replace(&mut self.hint, hint.trim().into()));
        (self.salt, self.kdf) = (salt, Kdf::default());
        self.save().inspect_err(|_| (self.key, self.salt, self.kdf, self.hint) = old)
    }

    /// Sample data for `--screenshot`; never written anywhere.
    pub fn demo() -> Self {
        let mut d = Data { folders: vec!["Work".into(), "Personal".into(), "Finance".into()], ..Default::default() };
        let login = |name: &str, folder: &str, user: &str, pw: &str, uri: &str, totp: &str, fav: bool| Item {
            name: name.into(),
            folder: folder.into(),
            username: user.into(),
            password: pw.into(),
            uris: if uri.is_empty() { vec![] } else { vec![uri.into()] },
            totp: totp.into(),
            favorite: fav,
            ..Item::new(Kind::Login)
        };
        d.items = vec![
            login("Code forge", "Work", "sam.rivers", "q7#Lm2!vRt9@Xe4p", "https://code.example.com", "JBSWY3DPEHPK3PXP", true),
            login("SVN work", "Work", "srivers", "Tr33-house-Lantern", "svn://svn.example.com/repos", "", true),
            login("Mail", "Personal", "sam@example.org", "winter2024", "https://mail.example.org", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", false),
            login("Cloud storage", "Personal", "sam@example.org", "winter2024", "https://cloud.example.net", "", false),
            login("Home router", "", "admin", "Kp9$wZ2#qL8!mN4v", "http://192.168.1.1", "", false),
            login("Forum", "Personal", "samr", "password1", "https://forum.example.com", "", false),
            login("Build server", "Work", "ci-bot", "hV3@pQ8#zR5!tY2w", "https://ci.example.com", "KRSXG5CTMVRXEZLUKN2XAZLSOR4XI2LB", false),
        ];
        let mut card = Item { name: "Everyday card".into(), folder: "Finance".into(), ..Item::new(Kind::Card) };
        for (k, v) in [("cardholderName", "Sam Rivers"), ("brand", "Visa"), ("number", "4111 1111 1111 4242"), ("expMonth", "09"), ("expYear", "2029"), ("code", "123")] {
            card.set_info(k, v.into());
        }
        let mut id = Item { name: "Me".into(), folder: "Personal".into(), ..Item::new(Kind::Identity) };
        for (k, v) in [("firstName", "Sam"), ("lastName", "Rivers"), ("email", "sam@example.org"), ("phone", "+1 555 0100"), ("city", "Springfield")] {
            id.set_info(k, v.into());
        }
        let note = Item { name: "Wi-Fi at home".into(), notes: "Network: Rivers-5G\nPassword: in the router item".into(), ..Item::new(Kind::Note) };
        d.items.extend([card, id, note]);
        d.items[0].notes = "Recovery codes are in the safe.".into();
        d.items[0].custom = vec![Field { name: "Team".into(), value: "Platform".into(), hidden: false }, Field { name: "API token".into(), value: "tok_demo_8d1f2c".into(), hidden: true }];
        Self { path: None, key: Zeroizing::new([0; 32]), salt: [0; 16], kdf: Kdf::default(), hint: String::new(), fingerprint: false, data: d }
    }

    #[cfg(test)]
    pub fn kdf(&self) -> Kdf {
        self.kdf
    }
}

/// Whether fingerprint unlocking is on, readable before the vault opens.
pub fn read_fingerprint(path: &Path) -> bool {
    std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str::<File>(&t).ok()).is_some_and(|f| f.fingerprint)
}

pub fn read_hint(path: &Path) -> String {
    std::fs::read_to_string(path).ok().and_then(|t| serde_json::from_str::<File>(&t).ok()).map(|f| f.hint).unwrap_or_default()
}

/// Writes a file only you can read: a temporary file beside it, synced,
/// then renamed over the old one (kept as `.bak`).
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(err)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(err)?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(err)?;
    if path.exists() {
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        std::fs::copy(path, &bak).map_err(err)?;
    }
    std::fs::rename(&tmp, path).map_err(err)
}

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

/// `$OXIVAULT_DIR`, else the user's XDG data folder for oxivault.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("OXIVAULT_DIR").filter(|d| !d.is_empty()) {
        return d.into();
    }
    std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| home().join(".local/share")).join("oxivault")
}

pub fn vault_path() -> PathBuf {
    data_dir().join("vault.json")
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the system's random source is unavailable");
    b
}

pub fn new_id() -> String {
    random_bytes::<12>().iter().map(|b| format!("{b:02x}")).collect()
}

/// "2026-11-13 10:40" in UTC.
pub fn format_time(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86400), t.rem_euclid(86400));
    // Civil date from days since 1970 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", secs / 3600, secs % 3600 / 60)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            s.push(if k <= c.len() { B64[(n >> (18 - 6 * k) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        acc = acc << 6 | B64.iter().position(|&x| x == c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_save_open_and_tamper() {
        let dir = std::env::temp_dir().join(format!("oxivault-test-{}", new_id()));
        let path = dir.join("vault.json");
        let fast = Kdf { m_kib: 1024, t: 1, p: 1 };
        let mut v = Vault::create(Some(path.clone()), "correct horse", "the horse", fast).unwrap();
        v.data.items.push(Item { name: "Mail".into(), password: "s3cret-pass".into(), ..Item::new(Kind::Login) });
        v.save().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("s3cret") && !text.contains("Mail"), "nothing readable on disk");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(read_hint(&path), "the horse");

        assert_eq!(Vault::open(&path, "wrong").err().unwrap(), "Wrong master password");
        let o = Vault::open(&path, "correct horse").unwrap();
        assert_eq!(o.data.items[0].password, "s3cret-pass");
        assert_eq!(o.data.find("mail").unwrap().name, "Mail");
        assert!(o.data.find("nope").is_err());

        // The key alone opens it too (fingerprint), another key doesn't.
        assert!(!read_fingerprint(&path));
        let mut k = Vault::open_key(&path, o.key()).unwrap();
        k.fingerprint = true;
        k.save().unwrap();
        assert!(read_fingerprint(&path));
        assert!(Vault::open(&path, "correct horse").unwrap().fingerprint);
        assert!(Vault::open_key(&path, &[7; 32]).is_err());

        // A flipped bit anywhere in the ciphertext is refused.
        let mut f: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut blob = b64_decode(f["data"].as_str().unwrap()).unwrap();
        blob[3] ^= 1;
        f["data"] = b64_encode(&blob).into();
        std::fs::write(&path, f.to_string()).unwrap();
        assert!(Vault::open(&path, "correct horse").is_err());

        let mut o = o;
        o.path = Some(path.clone());
        o.change_master("new master", "").unwrap();
        assert_eq!(o.kdf(), Kdf::default());
        assert!(Vault::open(&path, "correct horse").is_err());
        assert_eq!(Vault::open(&path, "new master").unwrap().data.items.len(), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn helpers() {
        for s in [&b""[..], b"f", b"fo", b"foo", b"foobar", &[0xff, 0, 0x10]] {
            assert_eq!(b64_decode(&b64_encode(s)).unwrap(), s);
        }
        assert_eq!(b64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(format_time(0), "1970-01-01 00:00");
        assert_eq!(format_time(1_763_030_400), "2025-11-13 10:40");
        let mut c = Item::new(Kind::Card);
        c.set_info("number", "4111 1111 1111 4242".into());
        c.set_info("brand", "Visa".into());
        assert_eq!(c.subtitle(), "Visa, •••• 4242");
    }
}
