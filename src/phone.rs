//! The phone paired with Oxidroid. With "Keep a copy on the phone" on, each
//! saved vault file goes to Oxidroid with the vault's key, and on to the phone,
//! which keeps the key behind its fingerprint. Edits made there come back as
//! the phone's whole sealed file and merge in while the vault is open (an
//! item changed on both sides is kept twice). While the vault is locked the
//! phone can unlock it: Oxidroid asks with a fresh challenge each time and
//! hands the key over only for a fitting answer, once.
//!
//! Oxidroid's socket (`$XDG_RUNTIME_DIR/oxidroid-vault.sock`, yours only)
//! speaks JSON lines; see Oxidroid's PROTOCOL.md, "Oxivault".

use crate::vault::{b64_decode, b64_encode, Vault};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

pub fn socket() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()).map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("oxidroid-vault.sock")
}

/// What the phone did, for the window.
pub enum Heard {
    /// The key, approved on the phone.
    Key(Zeroizing<[u8; 32]>),
    No(String),
}

pub struct Phone {
    rx: Receiver<Value>,
    out: Arc<Mutex<Option<UnixStream>>>,
    /// The paired phone's name, while it's connected.
    pub name: String,
    pub on: bool,
    /// The phone holds this vault's key.
    pub copy: bool,
    pub asking: bool,
    /// Said no, or didn't fit: asked again only on request.
    pub refused: bool,
    /// The phone's latest edit not taken in yet.
    pub edit: Option<(String, u64)>,
    sent: String,
    copying: bool,
    /// Said once that Oxidroid can't be reached; when it started looking.
    warned: bool,
    since: std::time::Instant,
}

impl Phone {
    /// Keeps trying to reach Oxidroid in the background.
    pub fn start(ctx: &eframe::egui::Context, path: PathBuf) -> Self {
        let (tx, rx) = channel();
        let out: Arc<Mutex<Option<UnixStream>>> = Arc::default();
        let (o, ctx) = (out.clone(), ctx.clone());
        std::thread::spawn(move || {
            loop {
                if let Ok(s) = UnixStream::connect(&path) {
                    s.set_write_timeout(Some(Duration::from_secs(2))).ok();
                    if let Ok(w) = s.try_clone() {
                        (&w).write_all(b"{\"t\":\"hello\"}\n").ok();
                        *o.lock().unwrap() = Some(w);
                        for line in BufReader::new(s).lines().map_while(Result::ok) {
                            if let Ok(v) = serde_json::from_str::<Value>(&line) {
                                if tx.send(v).is_err() {
                                    return;
                                }
                                ctx.request_repaint();
                            }
                        }
                        o.lock().unwrap().take();
                        if tx.send(json!({ "t": "gone" })).is_err() {
                            return;
                        }
                        ctx.request_repaint();
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        Self { rx, out, name: String::new(), on: false, copy: false, asking: false, refused: false, edit: None, sent: String::new(), copying: false, warned: false, since: std::time::Instant::now() }
    }

    /// Someone to ask: the phone is there and holds the key.
    pub fn ready(&self) -> bool {
        self.on && self.copy
    }

    fn line(&self, v: Value) {
        let mut o = self.out.lock().unwrap();
        if o.as_mut().is_some_and(|s| s.write_all(format!("{v}\n").as_bytes()).is_err()) {
            *o = None;
        }
    }

    pub fn take(&mut self) -> Vec<Heard> {
        let mut heard = vec![];
        for v in self.rx.try_iter().collect::<Vec<_>>() {
            match v["t"].as_str().unwrap_or_default() {
                "state" => {
                    let was = (self.on, self.copy);
                    self.name = v["phone"].as_str().unwrap_or_default().to_string();
                    (self.on, self.copy) = (v["on"] == true, v["copy"] == true);
                    if (self.on, self.copy) != was {
                        self.refused = false;
                        // The phone may need the file again.
                        self.sent.clear();
                    }
                    if !self.on {
                        self.asking = false;
                    }
                }
                "asking" => self.asking = true,
                "edit" => {
                    if let (Some(f), Some(rev)) = (v["file"].as_str(), v["rev"].as_u64()) {
                        self.edit = Some((f.to_string(), rev));
                    }
                }
                "key" => {
                    self.asking = false;
                    let k = v["key"].as_str().and_then(b64_decode).and_then(|k| <[u8; 32]>::try_from(k).ok());
                    heard.push(match k {
                        Some(k) => Heard::Key(Zeroizing::new(k)),
                        None => Heard::No("The phone's answer didn't fit".into()),
                    });
                }
                "no" => {
                    (self.asking, self.refused) = (false, true);
                    heard.push(Heard::No(v["why"].as_str().unwrap_or("The phone said no").to_string()));
                }
                "gone" => (self.on, self.copy, self.asking, self.sent) = (false, false, false, String::new()),
                _ => {}
            }
        }
        heard
    }

    pub fn ask(&mut self) {
        (self.asking, self.refused) = (true, false);
        self.line(json!({ "t": "ask" }));
    }

    pub fn cancel(&mut self) {
        if std::mem::take(&mut self.asking) {
            self.line(json!({ "t": "cancel" }));
        }
    }

    /// While the vault is open: the saved file and key to the phone when
    /// either changed, or the copy given up when it was turned off. Says
    /// once when Oxidroid can't be reached, so the copy waits.
    pub fn keep(&mut self, v: &Vault) -> Option<String> {
        let Some(path) = &v.path else { return None };
        if !v.data.settings.phone_copy {
            if std::mem::take(&mut self.copying) {
                self.line(json!({ "t": "forget" }));
                self.sent.clear();
            }
            return None;
        }
        self.copying = true;
        if self.out.lock().unwrap().is_none() {
            // A moment to connect first.
            if self.warned || self.since.elapsed() < Duration::from_secs(6) {
                return None;
            }
            self.warned = true;
            return Some("Oxidroid isn't running, so the phone's copy waits until it is".into());
        }
        self.warned = false;
        let Ok(file) = std::fs::read_to_string(path) else { return None };
        if file == self.sent {
            return None;
        }
        let key = Zeroizing::new(b64_encode(v.key()));
        self.line(json!({ "t": "put", "file": file, "key": *key, "merged": v.data.phone_merged }));
        self.sent = file;
        None
    }
}

/// Takes the phone's edit (its whole sealed file) into the open vault: how
/// many items changed on both sides and were kept twice.
pub fn take_edit(v: &mut Vault, file: &str, rev: u64) -> Result<usize, String> {
    if rev <= v.data.phone_merged {
        return Ok(0);
    }
    let theirs = Vault::read_with(file, v.key())?;
    let mut mine: Vec<Value> = serde_json::to_value(&v.data.items).map_err(|e| e.to_string())?.as_array().cloned().unwrap_or_default();
    let their_items = serde_json::to_value(&theirs.data.items).map_err(|e| e.to_string())?.as_array().cloned().unwrap_or_default();
    if v.data.phone_base.is_empty() {
        // Nothing agreed yet: only what's the same on both sides counts as agreed.
        v.data.phone_base = mine.iter().filter(|m| their_items.contains(m)).map(|m| (m["id"].as_str().unwrap_or_default().to_string(), m["updated"].as_i64().unwrap_or(0))).collect();
    }
    let clashes = crate::vaultmerge::merge(&mut mine, their_items, &mut v.data.phone_base, "phone", crate::vault::new_id);
    v.data.items = serde_json::from_value(Value::Array(mine)).map_err(|e| e.to_string())?;
    v.data.phone_merged = rev;
    v.save()?;
    Ok(clashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{Item, Kdf, Kind};

    /// A vault for the phone app's own tests (OXIVAULT_PHONE_FIXTURE=<file>),
    /// and a check that a file the phone app sealed opens here with the
    /// master password (OXIVAULT_PHONE_SEALED=<file>). Nothing without them.
    #[test]
    fn files_for_the_phone_app() {
        if let Some(out) = std::env::var_os("OXIVAULT_PHONE_FIXTURE") {
            let mut v = Vault::create(Some(out.into()), "master pw", "", Kdf { m_kib: 1024, t: 1, p: 1 }).unwrap();
            v.data.items = vec![Item { id: "a".into(), name: "Mail".into(), username: "sam".into(), password: "pw-ő".into(), totp: "JBSWY3DPEHPK3PXP".into(), updated: 5, ..Item::new(Kind::Login) }];
            v.save().unwrap();
        }
        if let Some(p) = std::env::var_os("OXIVAULT_PHONE_SEALED") {
            let v = Vault::open(std::path::Path::new(&p), "master pw").unwrap();
            assert_eq!((v.data.items[0].name.as_str(), v.data.items[0].password.as_str()), ("Mail on the phone", "pw-ő"));
        }
    }

    #[test]
    fn the_phones_edit_merges_and_clashes_keep_both() {
        let dir = std::env::temp_dir().join(format!("oxivault-phone-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.json");
        let mut v = Vault::create(Some(path.clone()), "master pw", "", Kdf { m_kib: 1024, t: 1, p: 1 }).unwrap();
        let item = |id: &str, name: &str, at: i64| Item { id: id.into(), name: name.into(), updated: at, ..Item::new(Kind::Login) };
        v.data.items = vec![item("a", "Mail", 1), item("b", "Bank", 1), item("c", "Forum", 1)];
        v.data.settings.phone_copy = true;
        v.save().unwrap();
        // The phone's copy, as sent, edited there: Bank, and Forum also here.
        let mut phone = Vault::read_with(&std::fs::read_to_string(&path).unwrap(), v.key()).unwrap();
        phone.data.items[1] = item("b", "Bank there", 900);
        phone.data.items[2] = item("c", "Forum there", 901);
        phone.data.items.push(item("f", "From the phone", 902));
        let there = dir.join("there.json");
        phone.path = Some(there.clone());
        phone.save().unwrap();
        v.data.items[0] = item("a", "Mail (work)", 5);
        v.data.items[2] = item("c", "Forum here", 6);
        v.data.phone_base = [("a", 1), ("b", 1), ("c", 1)].map(|(k, t)| (k.to_string(), t)).into();
        let file = std::fs::read_to_string(&there).unwrap();
        assert_eq!(take_edit(&mut v, &file, 1).unwrap(), 1);
        let names: Vec<&str> = v.data.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Mail (work)", "Bank there", "Forum here", "Forum there (phone)", "From the phone"]);
        assert_eq!(v.data.phone_merged, 1);
        // The same edit again changes nothing; one sealed with another key opens nothing.
        let before = v.data.items.clone();
        assert_eq!(take_edit(&mut v, &file, 1).unwrap(), 0);
        assert_eq!(v.data.items, before);
        let other = Vault::create(Some(dir.join("other.json")), "another", "", Kdf { m_kib: 1024, t: 1, p: 1 }).unwrap();
        assert!(take_edit(&mut v, &std::fs::read_to_string(dir.join("other.json")).unwrap(), 2).is_err());
        drop(other);
        // It was saved, and opens with the master password.
        assert_eq!(Vault::open(&path, "master pw").unwrap().data.items.len(), 5);
        std::fs::remove_dir_all(&dir).ok();
    }
}
