//! Reading passwords out of browsers and export files.
//!
//! - Chromium family (Chrome, Chromium, Brave, Vivaldi, Edge, Opera): each
//!   profile's `Login Data` SQLite file. Passwords are AES-128-CBC; the key
//!   comes from PBKDF2-SHA1("peanuts" for `v10`, or the browser's secret from
//!   the GNOME keyring / KWallet for `v11`, "saltysalt", 1 round).
//! - Firefox family (Firefox, LibreWolf, Zen, Floorp, Waterfox): `logins.json`
//!   encrypted with the key in `key4.db` (NSS: PBES2/PBKDF2-SHA256/AES-256 or
//!   the older SHA1/3DES scheme), unlocked with the primary password if one is set.
//! - Files: CSV from any browser or password manager (columns found by name),
//!   and Bitwarden's unencrypted JSON export.
//!
//! The browser databases are copied into a private temporary folder first, so
//! a running browser is never disturbed, and the copies are removed after.

use crate::vault::{b64_decode, Field, Item, Kind};
use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use sha1::{Digest, Sha1};
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Found {
    /// "Vivaldi · Default"
    pub source: String,
    /// Folder the items go into.
    pub folder: String,
    pub items: Vec<Item>,
    /// Entries that couldn't be decrypted.
    pub failed: usize,
    pub error: Option<String>,
}

const CHROMIUM: &[(&str, &str, &[&str])] = &[
    ("Google Chrome", "google-chrome", &["chrome"]),
    ("Chromium", "chromium", &["chromium"]),
    ("Brave", "BraveSoftware/Brave-Browser", &["brave", "chromium"]),
    ("Vivaldi", "vivaldi", &["vivaldi", "chrome", "chromium"]),
    ("Microsoft Edge", "microsoft-edge", &["chromium", "chrome"]),
    ("Opera", "opera", &["opera", "chromium"]),
];

const FIREFOX: &[(&str, &str)] = &[
    ("Firefox", ".mozilla/firefox"),
    ("LibreWolf", ".librewolf"),
    ("Zen", ".zen"),
    ("Floorp", ".floorp"),
    ("Waterfox", ".waterfox"),
    ("Firefox (Flatpak)", ".var/app/org.mozilla.firefox/.mozilla/firefox"),
];

/// Browsers with saved passwords on this computer: (label, profile folder).
pub fn browser_profiles() -> Vec<(String, PathBuf, bool)> {
    let home = crate::vault::home();
    let mut out = vec![];
    let subdirs = |d: PathBuf| -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(d).map(|r| r.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()).unwrap_or_default();
        v.sort();
        v
    };
    for (label, dir, _) in CHROMIUM {
        for p in subdirs(home.join(".config").join(dir)) {
            if p.join("Login Data").is_file() {
                out.push((format!("{label} · {}", p.file_name().unwrap_or_default().to_string_lossy()), p, true));
            }
        }
    }
    for (label, dir) in FIREFOX {
        for p in subdirs(home.join(dir)) {
            if p.join("logins.json").is_file() {
                out.push((format!("{label} · {}", p.file_name().unwrap_or_default().to_string_lossy()), p, false));
            }
        }
    }
    out
}

/// Reads one browser profile. `firefox_password` is the primary password
/// (empty when none is set).
pub fn read_profile(label: &str, dir: &Path, chromium: bool, firefox_password: &str) -> Found {
    let browser = label.split(" · ").next().unwrap_or(label).to_string();
    let mut f = Found { source: label.into(), folder: browser.clone(), items: vec![], failed: 0, error: None };
    let r = if chromium { read_chromium(&browser, dir, &mut f) } else { read_firefox(dir, firefox_password, &mut f) };
    if let Err(e) = r {
        f.error = Some(e);
    }
    for i in &mut f.items {
        i.folder = f.folder.clone();
    }
    f
}

/// A private copy of a browser's database files.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        let d = std::env::temp_dir().join(format!("oxivault-import-{}", crate::vault::new_id()));
        std::fs::DirBuilder::new().mode(0o700).create(&d).map_err(|e| e.to_string())?;
        Ok(Self(d))
    }
    /// Copies `file` and its -wal/-shm/-journal companions; returns the copy.
    fn copy(&self, file: &Path, as_name: &str) -> Result<PathBuf, String> {
        let dst = self.0.join(as_name);
        std::fs::copy(file, &dst).map_err(|e| format!("{}: {e}", file.display()))?;
        for ext in ["-wal", "-shm", "-journal"] {
            let side = PathBuf::from(format!("{}{ext}", file.display()));
            if side.is_file() {
                std::fs::copy(&side, format!("{}{ext}", dst.display())).ok();
            }
        }
        Ok(dst)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

fn login(url: &str, user: String, pw: String, created: i64) -> Item {
    let host = host_of(url);
    let mut i = Item::new(Kind::Login);
    i.name = if host.is_empty() { url.to_string() } else { host };
    i.username = user;
    i.password = pw;
    if !url.is_empty() {
        i.uris.push(url.to_string());
    }
    if created > 0 {
        i.created = created;
    }
    i
}

// ── Chromium ────────────────────────────────────────────────────────────────

fn keyring_secret(apps: &[&str], browser: &str) -> Option<Vec<u8>> {
    let run = |cmd: &mut Command| cmd.output().ok().filter(|o| o.status.success()).map(|o| o.stdout).map(|mut s| {
        while s.last().is_some_and(|c| *c == b'\n') {
            s.pop();
        }
        s
    }).filter(|s| !s.is_empty());
    for app in apps {
        if let Some(s) = run(Command::new("secret-tool").args(["lookup", "application", app])) {
            return Some(s);
        }
    }
    let names = [browser.split_whitespace().last().unwrap_or(browser), "Chromium", "Chrome"];
    names.iter().find_map(|n| run(Command::new("kwallet-query").args(["-r", &format!("{n} Safe Storage"), "-f", &format!("{n} Keys"), "kdewallet"])))
}

pub fn chrome_key(secret: &[u8]) -> [u8; 16] {
    let mut k = [0u8; 16];
    pbkdf2::pbkdf2_hmac::<Sha1>(secret, b"saltysalt", 1, &mut k);
    k
}

/// Decrypts one `password_value`.
pub fn chrome_decrypt(blob: &[u8], key: &[u8; 16]) -> Option<String> {
    let pt = cbc::Decryptor::<aes::Aes128>::new(key.into(), &[b' '; 16].into()).decrypt_padded_vec_mut::<Pkcs7>(blob.get(3..)?).ok()?;
    String::from_utf8(pt).ok()
}

fn read_chromium(browser: &str, dir: &Path, f: &mut Found) -> Result<(), String> {
    let apps = CHROMIUM.iter().find(|c| c.0 == browser).map(|c| c.2).unwrap_or(&["chromium"]);
    let scratch = Scratch::new()?;
    let mut rows = vec![];
    for name in ["Login Data", "Login Data For Account"] {
        let src = dir.join(name);
        if !src.is_file() {
            continue;
        }
        let db = scratch.copy(&src, &name.replace(' ', "_"))?;
        let c = rusqlite::Connection::open(&db).map_err(|e| format!("{name}: {e}"))?;
        let mut st = c.prepare("SELECT origin_url, username_value, password_value, date_created FROM logins WHERE blacklisted_by_user = 0").map_err(|e| format!("{name}: {e}"))?;
        let it = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, i64>(3).unwrap_or(0))))
            .map_err(|e| e.to_string())?;
        rows.extend(it.flatten());
    }
    let v10 = chrome_key(b"peanuts");
    let empty = chrome_key(b"");
    let mut v11: Option<Option<[u8; 16]>> = None;
    for (url, user, blob, created) in rows {
        // Chromium's microseconds since 1601 → Unix seconds.
        let created = if created > 0 { created / 1_000_000 - 11_644_473_600 } else { 0 };
        let pw = if blob.starts_with(b"v11") {
            let key = *v11.get_or_insert_with(|| keyring_secret(apps, browser).map(|s| chrome_key(&s)));
            key.and_then(|k| chrome_decrypt(&blob, &k)).or_else(|| chrome_decrypt(&blob, &empty))
        } else if blob.starts_with(b"v10") {
            chrome_decrypt(&blob, &v10).or_else(|| chrome_decrypt(&blob, &empty))
        } else {
            String::from_utf8(blob).ok()
        };
        match pw {
            Some(pw) => f.items.push(login(&url, user, pw, created)),
            None => f.failed += 1,
        }
    }
    if f.failed > 0 && v11 == Some(None) {
        f.error = Some(format!("{browser}'s key wasn't found in the GNOME keyring or KWallet (is the keyring unlocked?)"));
    }
    Ok(())
}

// ── Firefox (NSS) ───────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
enum Der {
    Seq(Vec<Der>),
    Bytes(u8, Vec<u8>),
}

fn der(b: &[u8]) -> Option<(Der, &[u8])> {
    let tag = *b.first()?;
    let (len, hdr) = match *b.get(1)? {
        l if l < 0x80 => (l as usize, 2),
        l => {
            let n = (l & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            (b.get(2..2 + n)?.iter().fold(0usize, |a, x| a << 8 | *x as usize), 2 + n)
        }
    };
    let body = b.get(hdr..hdr + len)?;
    let rest = &b[hdr + len..];
    if tag == 0x30 {
        let mut items = vec![];
        let mut s = body;
        while !s.is_empty() {
            let (d, r) = der(s)?;
            items.push(d);
            s = r;
        }
        Some((Der::Seq(items), rest))
    } else {
        Some((Der::Bytes(tag, body.to_vec()), rest))
    }
}

impl Der {
    fn seq(&self) -> Option<&[Der]> {
        match self {
            Der::Seq(v) => Some(v),
            _ => None,
        }
    }
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Der::Bytes(_, v) => Some(v),
            _ => None,
        }
    }
    fn at(&self, i: usize) -> Option<&Der> {
        self.seq()?.get(i)
    }
    fn int(&self) -> Option<u32> {
        Some(self.bytes()?.iter().fold(0u32, |a, x| a << 8 | *x as u32))
    }
}

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_SHA1_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03];

fn tdes(key: &[u8], iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    cbc::Decryptor::<des::TdesEde3>::new_from_slices(key.get(..24)?, iv).ok()?.decrypt_padded_vec_mut::<Pkcs7>(ct).ok()
}

fn aes256(key: &[u8], iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    cbc::Decryptor::<aes::Aes256>::new_from_slices(key.get(..32)?, iv).ok()?.decrypt_padded_vec_mut::<Pkcs7>(ct).ok()
}

/// Decrypts an NSS password-based-encryption blob from key4.db.
fn nss_pbe(blob: &[u8], global_salt: &[u8], password: &str) -> Option<Vec<u8>> {
    let (d, _) = der(blob)?;
    let alg = d.at(0)?;
    let oid = alg.at(0)?.bytes()?;
    let ct = d.at(1)?.bytes()?;
    let hp: Vec<u8> = Sha1::new().chain_update(global_salt).chain_update(password.as_bytes()).finalize().to_vec();
    if oid == OID_PBES2 {
        let kdf = alg.at(1)?.at(0)?.at(1)?;
        let salt = kdf.at(0)?.bytes()?;
        let iter = kdf.at(1)?.int()?;
        let iv = alg.at(1)?.at(1)?.at(1)?.bytes()?;
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&hp, salt, iter, &mut key);
        // NSS stores 14 bytes of the IV after an OCTET STRING header (04 0e).
        let iv: Vec<u8> = if iv.len() == 14 { [0x04, 0x0e].iter().chain(iv).copied().collect() } else { iv.to_vec() };
        aes256(&key, &iv, ct)
    } else if oid == OID_SHA1_3DES {
        use hmac::{Hmac, Mac};
        let salt = alg.at(1)?.at(0)?.bytes()?;
        let chp: Vec<u8> = Sha1::new().chain_update(&hp).chain_update(salt).finalize().to_vec();
        let mut pes = salt.to_vec();
        pes.resize(20.max(salt.len()), 0);
        let h = |parts: &[&[u8]]| {
            let mut m = <Hmac<Sha1> as Mac>::new_from_slice(&chp).ok()?;
            parts.iter().for_each(|p| m.update(p));
            Some(m.finalize().into_bytes().to_vec())
        };
        let k1 = h(&[&pes, salt])?;
        let tk = h(&[&pes])?;
        let k2 = h(&[&tk, salt])?;
        let k: Vec<u8> = k1.into_iter().chain(k2).collect();
        tdes(&k[..24], &k[k.len() - 8..], ct)
    } else {
        None
    }
}

/// The keys that encrypt logins.json, from key4.db, with their key ids.
fn firefox_keys(key4: &Path, password: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>, String> {
    let c = rusqlite::Connection::open(key4).map_err(|e| format!("key4.db: {e}"))?;
    let (salt, check): (Vec<u8>, Vec<u8>) =
        c.query_row("SELECT item1, item2 FROM metaData WHERE id = 'password'", [], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| format!("key4.db: {e}"))?;
    match nss_pbe(&check, &salt, password) {
        Some(v) if v.starts_with(b"password-check") => {}
        _ if password.is_empty() => return Err("This Firefox profile has a primary password: type it below and scan again".into()),
        _ => return Err("Wrong Firefox primary password".into()),
    }
    let mut st = c.prepare("SELECT a11, a102 FROM nssPrivate").map_err(|e| e.to_string())?;
    let rows: Vec<(Vec<u8>, Vec<u8>)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?.flatten().collect();
    let keys: Vec<(Vec<u8>, Vec<u8>)> = rows.iter().filter_map(|(k, id)| Some((id.clone(), nss_pbe(k, &salt, password)?))).collect();
    if keys.is_empty() {
        return Err("key4.db holds no key that opens".into());
    }
    Ok(keys)
}

/// One encrypted logins.json field. A profile can hold an old 3DES key and an
/// AES key under the same id, so every key with that id (then the rest) is tried.
fn firefox_field(b64: &str, keys: &[(Vec<u8>, Vec<u8>)]) -> Option<String> {
    let (d, _) = der(&b64_decode(b64)?)?;
    let id = d.at(0)?.bytes()?;
    let iv = d.at(1)?.at(1)?.bytes()?;
    let ct = d.at(2)?.bytes()?;
    let mut order: Vec<&Vec<u8>> = keys.iter().filter(|k| k.0 == id).map(|k| &k.1).collect();
    order.extend(keys.iter().filter(|k| k.0 != id).map(|k| &k.1));
    order.into_iter().find_map(|key| {
        let pt = if iv.len() == 8 { tdes(key, iv, ct)? } else { aes256(key, iv, ct)? };
        String::from_utf8(pt).ok()
    })
}

fn read_firefox(dir: &Path, password: &str, f: &mut Found) -> Result<(), String> {
    let scratch = Scratch::new()?;
    let key4 = scratch.copy(&dir.join("key4.db"), "key4.db")?;
    let keys = firefox_keys(&key4, password)?;
    let text = std::fs::read_to_string(dir.join("logins.json")).map_err(|e| format!("logins.json: {e}"))?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("logins.json: {e}"))?;
    for l in v["logins"].as_array().into_iter().flatten() {
        let s = |k: &str| l[k].as_str().unwrap_or("");
        let user = firefox_field(s("encryptedUsername"), &keys);
        let pw = firefox_field(s("encryptedPassword"), &keys);
        match (user, pw) {
            (Some(u), Some(p)) => f.items.push(login(s("hostname"), u, p, l["timeCreated"].as_i64().unwrap_or(0) / 1000)),
            _ => f.failed += 1,
        }
    }
    Ok(())
}

// ── Files ───────────────────────────────────────────────────────────────────

/// RFC 4180 CSV: quoted fields may hold commas, quotes ("") and newlines.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut cell, mut quoted) = (vec![], vec![], String::new(), false);
    let mut it = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(c) = it.next() {
        match (c, quoted) {
            ('"', true) if it.peek() == Some(&'"') => {
                cell.push('"');
                it.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => row.push(std::mem::take(&mut cell)),
            ('\r', false) => {}
            ('\n', false) => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            (c, _) => cell.push(c),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows.retain(|r| r.iter().any(|c| !c.trim().is_empty()));
    rows
}

pub fn from_csv(text: &str) -> Result<Vec<Item>, String> {
    let rows = parse_csv(text);
    let (head, body) = rows.split_first().ok_or("The file is empty")?;
    let head: Vec<String> = head.iter().map(|h| h.trim().to_lowercase()).collect();
    let col = |names: &[&str]| names.iter().find_map(|n| head.iter().position(|h| h == n));
    let url = col(&["login_uri", "url", "origin", "website", "web site", "uri", "hostname", "login url"]);
    let user = col(&["login_username", "username", "user", "login", "email", "user name", "login name"]);
    let pw = col(&["login_password", "password", "pass"]);
    if pw.is_none() && col(&["notes", "note"]).is_none() {
        return Err("No password column found (expected a header row such as url,username,password)".into());
    }
    let name = col(&["name", "title", "account"]);
    let notes = col(&["notes", "note", "extra", "comments"]);
    let totp = col(&["login_totp", "totp", "otpauth", "otp", "one-time password"]);
    let folder = col(&["folder", "grouping", "group"]);
    let fav = col(&["favorite", "fav"]);
    let kind = col(&["type"]);
    let fields = col(&["fields"]);
    let mut out = vec![];
    for r in body {
        let g = |c: Option<usize>| c.and_then(|c| r.get(c)).map(|s| s.trim().to_string()).unwrap_or_default();
        let mut i = login(&g(url), g(user), g(pw), 0);
        if !g(name).is_empty() {
            i.name = g(name);
        }
        if g(kind).eq_ignore_ascii_case("note") {
            i.kind = Kind::Note;
        }
        i.notes = g(notes);
        i.totp = g(totp);
        i.folder = g(folder);
        i.favorite = g(fav) == "1" || g(fav).eq_ignore_ascii_case("true");
        for line in g(fields).lines() {
            if let Some((k, v)) = line.split_once(": ") {
                i.custom.push(Field { name: k.into(), value: v.into(), hidden: false });
            }
        }
        if i.name.is_empty() {
            i.name = "Untitled".into();
        }
        out.push(i);
    }
    Ok(out)
}

pub fn from_bitwarden_json(text: &str) -> Result<Vec<Item>, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| format!("Not valid JSON: {e}"))?;
    if v["encrypted"].as_bool() == Some(true) {
        return Err("This is an encrypted Bitwarden export: export again as \"JSON\" (not encrypted)".into());
    }
    let items = v["items"].as_array().ok_or("No \"items\" list: not a Bitwarden JSON export")?;
    let folders: std::collections::HashMap<&str, &str> =
        v["folders"].as_array().into_iter().flatten().filter_map(|f| Some((f["id"].as_str()?, f["name"].as_str()?))).collect();
    let s = |x: &serde_json::Value| match x {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        _ => String::new(),
    };
    let mut out = vec![];
    for x in items {
        let kind = match x["type"].as_i64() {
            Some(2) => Kind::Note,
            Some(3) => Kind::Card,
            Some(4) => Kind::Identity,
            _ => Kind::Login,
        };
        let mut i = Item::new(kind);
        i.name = s(&x["name"]);
        i.notes = s(&x["notes"]);
        i.favorite = x["favorite"].as_bool().unwrap_or(false);
        i.folder = x["folderId"].as_str().and_then(|id| folders.get(id)).unwrap_or(&"").to_string();
        let l = &x["login"];
        i.username = s(&l["username"]);
        i.password = s(&l["password"]);
        i.totp = s(&l["totp"]);
        i.uris = l["uris"].as_array().into_iter().flatten().map(|u| s(&u["uri"])).filter(|u| !u.is_empty()).collect();
        let info = if kind == Kind::Card { &x["card"] } else { &x["identity"] };
        for (k, _, _) in kind.info_fields() {
            i.set_info(k, s(&info[*k]));
        }
        for f in x["fields"].as_array().into_iter().flatten() {
            i.custom.push(Field { name: s(&f["name"]), value: s(&f["value"]), hidden: f["type"].as_i64() == Some(1) });
        }
        out.push(i);
    }
    Ok(out)
}

pub fn from_file(path: &Path) -> Found {
    let label = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mut f = Found { source: label, folder: String::new(), items: vec![], failed: 0, error: None };
    match std::fs::read_to_string(path) {
        Err(e) => f.error = Some(e.to_string()),
        Ok(t) => {
            let r = if t.trim_start().starts_with('{') { from_bitwarden_json(&t) } else { from_csv(&t) };
            match r {
                Ok(items) => f.items = items,
                Err(e) => f.error = Some(e),
            }
        }
    }
    f
}

/// CSV and JSON files in Downloads and home that look like password exports.
pub fn candidate_files() -> Vec<PathBuf> {
    let home = crate::vault::home();
    let mut v: Vec<(std::time::SystemTime, PathBuf)> = [home.join("Downloads"), home.clone(), home.join("Documents")]
        .iter()
        .flat_map(|d| std::fs::read_dir(d).into_iter().flatten().flatten())
        .map(|e| e.path())
        .filter(|p| {
            let n = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
            (n.ends_with(".csv") || n.ends_with(".json")) && ["pass", "login", "bitwarden", "vault", "export", "chrome", "firefox", "vivaldi", "brave"].iter().any(|k| n.contains(k))
        })
        .filter_map(|p| Some((std::fs::metadata(&p).and_then(|m| m.modified()).ok()?, p)))
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v.into_iter().map(|x| x.1).take(12).collect()
}

/// The existing login an imported two-step key belongs to: its site or name holds the import's site (or issuer), it has
/// no key yet, and a matching username wins. Without a username match, only a
/// bare authenticator entry (no password) is attached.
pub fn totp_target(items: &[Item], new: &Item) -> Option<usize> {
    if new.totp.trim().is_empty() {
        return None;
    }
    let norm = |s: &str| s.to_lowercase().replace(' ', "");
    let needle = norm(&new.uris.first().map(|u| host_of(u)).filter(|h| !h.is_empty()).unwrap_or_else(|| new.name.clone()));
    if needle.is_empty() {
        return None;
    }
    let hits: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, x)| x.deleted.is_none() && x.kind == Kind::Login && x.totp.trim().is_empty())
        .filter(|(_, x)| {
            let hosts: Vec<String> = x.uris.iter().map(|u| norm(&host_of(u))).filter(|h| !h.is_empty()).collect();
            norm(&format!("{} {}", hosts.join(" "), x.name)).contains(&needle) || hosts.iter().any(|h| needle.contains(h.as_str()))
        })
        .map(|(k, _)| k)
        .collect();
    hits.iter().copied().find(|k| items[*k].username.eq_ignore_ascii_case(&new.username)).or_else(|| hits.first().copied().filter(|_| new.password.is_empty()))
}

/// The same account as something already there: the same kind and username
/// (any case) on the same site, or with the same name and password when
/// there's no site. Passwords may differ (one of the two is older).
pub fn same_account(a: &Item, b: &Item) -> bool {
    let host = |i: &Item| i.uris.first().map(|u| host_of(u)).filter(|h| !h.is_empty());
    a.kind == b.kind
        && a.username.eq_ignore_ascii_case(&b.username)
        && match (host(a), host(b)) {
            (Some(x), Some(y)) => x.eq_ignore_ascii_case(&y),
            _ => a.name.eq_ignore_ascii_case(&b.name) && a.password == b.password && (a.kind == Kind::Login || a.notes == b.notes),
        }
}

/// Bitwarden's unencrypted JSON export format (readable by Bitwarden and by
/// `from_bitwarden_json`).
pub fn to_bitwarden_json(d: &crate::vault::Data) -> String {
    use serde_json::{json, Map, Value};
    let folders = d.folder_names();
    let fid = |f: &str| folders.iter().position(|x| x == f).map(|k| format!("folder-{k}"));
    let items: Vec<Value> = d
        .items
        .iter()
        .filter(|i| i.deleted.is_none())
        .map(|i| {
            let mut info = Map::new();
            for f in &i.info {
                info.insert(f.name.clone(), f.value.clone().into());
            }
            let t = match i.kind {
                Kind::Login => 1,
                Kind::Note => 2,
                Kind::Card => 3,
                Kind::Identity => 4,
            };
            let mut x = json!({
                "id": i.id, "type": t, "name": i.name, "notes": if i.notes.is_empty() { Value::Null } else { i.notes.clone().into() },
                "favorite": i.favorite, "folderId": fid(&i.folder),
                "fields": i.custom.iter().map(|f| json!({"name": f.name, "value": f.value, "type": if f.hidden { 1 } else { 0 }})).collect::<Vec<_>>(),
            });
            match i.kind {
                Kind::Login => x["login"] = json!({"username": i.username, "password": i.password, "totp": if i.totp.is_empty() { Value::Null } else { i.totp.clone().into() }, "uris": i.uris.iter().map(|u| json!({"match": null, "uri": u})).collect::<Vec<_>>()}),
                Kind::Card => x["card"] = Value::Object(info),
                Kind::Identity => x["identity"] = Value::Object(info),
                Kind::Note => x["secureNote"] = json!({"type": 0}),
            }
            x
        })
        .collect();
    let folders: Vec<Value> = folders.iter().enumerate().map(|(k, f)| json!({"id": format!("folder-{k}"), "name": f})).collect();
    serde_json::to_string_pretty(&json!({"encrypted": false, "folders": folders, "items": items})).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncryptMut;

    /// `cargo test -- --ignored real_profiles`: reads this computer's browsers
    /// and prints only how many entries opened (never a value).
    #[test]
    #[ignore]
    fn real_profiles_count_only() {
        for (l, d, c) in browser_profiles() {
            let f = read_profile(&l, &d, c, "");
            let with_pw = f.items.iter().filter(|i| !i.password.is_empty()).count();
            println!("{l}: {} read ({with_pw} with a password), {} failed, error: {:?}", f.items.len(), f.failed, f.error);
        }
    }

    #[test]
    fn code_matching() {
        let got = [
            Item { name: "GitHub".into(), uris: vec!["https://github.com/login".into()], username: "sam".into(), password: "pw".into(), totp: "JBSWY3DPEHPK3PXP".into(), ..Item::new(Kind::Login) },
            Item { name: "Proton".into(), uris: vec!["Proton".into()], username: "sam@proton.me".into(), totp: "GEZDGNBVGY3TQOJQ".into(), ..Item::new(Kind::Login) },
        ];
        // Codes find the logins already in the vault.
        let other = login("https://github.com", "someone".into(), "x".into(), 0);
        let gh = login("https://www.github.com/", "SAM".into(), "pw".into(), 0);
        let proton = login("https://account.proton.me", "sam@proton.me".into(), "p".into(), 0);
        let have = vec![other, gh, proton];
        assert_eq!(totp_target(&have, &got[0]), Some(1));
        assert_eq!(totp_target(&have, &got[1]), Some(2));
        let no_code = Item { totp: String::new(), ..got[0].clone() };
        assert_eq!(totp_target(&have, &no_code), None);
        let stranger = Item { username: "nobody".into(), ..got[0].clone() };
        assert_eq!(totp_target(&have, &stranger), None, "a login with a password only joins its own account");
    }

    #[test]
    fn csv_formats() {
        let rows = parse_csv("a,\"b,c\",\"say \"\"hi\"\"\"\r\n\"multi\nline\",x,\n\n");
        assert_eq!(rows, vec![vec!["a", "b,c", "say \"hi\""], vec!["multi\nline", "x", ""]]);

        // Chrome / Vivaldi export
        let c = from_csv("name,url,username,password,note\nexample.com,https://www.example.com/login,bob,pw1,\n").unwrap();
        assert_eq!((c[0].name.as_str(), c[0].username.as_str(), c[0].password.as_str()), ("example.com", "bob", "pw1"));
        // Firefox export
        let f = from_csv("\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\"https://mail.example.org\",\"amy\",\"p,w\",,\"\",\"{x}\"\n").unwrap();
        assert_eq!((f[0].name.as_str(), f[0].password.as_str()), ("mail.example.org", "p,w"));
        // Bitwarden CSV
        let b = from_csv("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,Forge,n,\"Team: Core\",0,https://forge.example,me,secret,JBSWY3DPEHPK3PXP\n,,note,Memo,hello,,,,,,\n").unwrap();
        assert_eq!((b[0].folder.as_str(), b[0].favorite, b[0].totp.as_str()), ("Work", true, "JBSWY3DPEHPK3PXP"));
        assert_eq!(b[0].custom[0], Field { name: "Team".into(), value: "Core".into(), hidden: false });
        assert_eq!((b[1].kind, b[1].notes.as_str()), (Kind::Note, "hello"));
        assert!(from_csv("a,b\n1,2\n").is_err());
    }

    #[test]
    fn bitwarden_json_round_trip() {
        let mut v = crate::vault::Vault::demo();
        v.data.items.retain(|i| i.kind != Kind::Note || !i.notes.is_empty());
        let text = to_bitwarden_json(&v.data);
        let back = from_bitwarden_json(&text).unwrap();
        assert_eq!(back.len(), v.data.items.len());
        for (a, b) in v.data.items.iter().zip(&back) {
            assert_eq!((&a.name, &a.username, &a.password, &a.totp, &a.uris, &a.folder, a.kind), (&b.name, &b.username, &b.password, &b.totp, &b.uris, &b.folder, b.kind));
            assert_eq!((&a.info, &a.custom), (&b.info, &b.custom));
        }
        assert!(from_bitwarden_json("{\"encrypted\": true}").is_err());
    }

    #[test]
    fn chromium_values() {
        let enc = |pt: &[u8], key: &[u8; 16]| {
            let mut v = b"v10".to_vec();
            v.extend(cbc::Encryptor::<aes::Aes128>::new(key.into(), &[b' '; 16].into()).encrypt_padded_vec_mut::<Pkcs7>(pt));
            v
        };
        let k = chrome_key(b"peanuts");
        assert_eq!(chrome_decrypt(&enc(b"hunter2", &k), &k).unwrap(), "hunter2");
        assert!(chrome_decrypt(&enc(b"x", &k), &chrome_key(b"other")).is_none_or(|s| s != "x"));
        assert_eq!(host_of("https://user@www.example.com:8443/a?b"), "example.com");
    }

    #[test]
    fn firefox_pbes2() {
        // Build an NSS PBES2 blob the way key4.db stores it and read it back.
        let (gsalt, pw, salt, iter) = (b"global-salt".as_slice(), "primary", [9u8; 32], 1000u32);
        let hp: Vec<u8> = Sha1::new().chain_update(gsalt).chain_update(pw.as_bytes()).finalize().to_vec();
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&hp, &salt, iter, &mut key);
        let iv14 = [3u8; 14];
        let mut iv = vec![0x04, 0x0e];
        iv.extend(iv14);
        use aes::cipher::KeyIvInit;
        let ct = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(b"password-check");
        let t = |tag: u8, body: &[u8]| {
            let mut v = vec![tag];
            if body.len() < 128 {
                v.push(body.len() as u8);
            } else {
                v.extend([0x81, body.len() as u8]);
            }
            v.extend(body);
            v
        };
        let seq = |parts: &[Vec<u8>]| t(0x30, &parts.concat());
        let kdf = seq(&[t(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]), seq(&[t(0x04, &salt), t(0x02, &iter.to_be_bytes()), t(0x02, &[32])])]);
        let enc = seq(&[t(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]), t(0x04, &iv14)]);
        let blob = seq(&[seq(&[t(0x06, OID_PBES2), seq(&[kdf, enc])]), t(0x04, &ct)]);
        assert_eq!(nss_pbe(&blob, gsalt, pw).unwrap(), b"password-check");
        assert!(nss_pbe(&blob, gsalt, "wrong").is_none_or(|v| !v.starts_with(b"password-check")));

        // A logins.json field: SEQ { key id, SEQ { aes256-cbc, iv }, ciphertext }.
        let fiv = [5u8; 16];
        let fct = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &fiv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(b"alice");
        let field = seq(&[t(0x04, &[0xf8; 16]), seq(&[t(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]), t(0x04, &fiv)]), t(0x04, &fct)]);
        let keys = vec![(vec![0xf8; 16], vec![0u8; 24]), (vec![0xf8; 16], key.to_vec())];
        assert_eq!(firefox_field(&crate::vault::b64_encode(&field), &keys).unwrap(), "alice");
    }
}


