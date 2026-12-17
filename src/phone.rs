//! The copy on the phone (the Oxivault app there), through the Oxisync relay.
//! While the vault is open, each saved file goes up as `state`: the same
//! file as on disk, still locked with the master password, sealed once more
//! for the pairing. What was changed on the phone comes back as `edit`, the
//! phone's whole file, and merges in here (an item changed on both sides is
//! kept twice). The phone sends one edit, then waits for a `state` that says
//! it was taken in, so each edit starts from something this PC has seen.

use crate::sync::Pairing;
use crate::vault::Vault;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Default)]
struct Shared {
    pairing: Option<Pairing>,
    loaded: bool,
    /// The saved file last handed to the worker, and what waits to go up.
    sent: String,
    put: Option<String>,
    /// The phone's last edit taken in, while the vault is open.
    watch: Option<u64>,
}

static SHARED: Mutex<Shared> = Mutex::new(Shared { pairing: None, loaded: false, sent: String::new(), put: None, watch: None });

fn file() -> PathBuf {
    crate::vault::vault_path().with_file_name("sync.json")
}

fn shared() -> std::sync::MutexGuard<'static, Shared> {
    let mut s = SHARED.lock().unwrap_or_else(|e| e.into_inner());
    if !std::mem::replace(&mut s.loaded, true) {
        s.pairing = Pairing::load(&file());
    }
    s
}

pub fn pairing() -> Option<Pairing> {
    shared().pairing.clone()
}

pub fn pair() -> Result<(), String> {
    let p = Pairing::create(&file())?;
    let mut s = shared();
    (s.pairing, s.put) = (Some(p), None);
    s.sent.clear();
    Ok(())
}

pub fn unpair() -> Result<(), String> {
    let Some(p) = shared().pairing.take() else { return Ok(()) };
    p.remove(&file())
}

pub enum Heard {
    Edit(String, u64),
    Trouble(String),
}

pub struct Phone {
    rx: Receiver<Heard>,
}

impl Phone {
    pub fn start(ctx: &eframe::egui::Context) -> Self {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let (mut said, mut n) = (String::new(), 0u32);
            loop {
                std::thread::sleep(Duration::from_secs(3));
                n += 1;
                let (pairing, put, watch) = {
                    let s = shared();
                    (s.pairing.clone(), s.put.clone(), s.watch)
                };
                let Some(p) = pairing else { continue };
                let mut r = Ok(());
                if let Some(text) = put {
                    r = p.put("state", text.as_bytes()).map(drop);
                    if r.is_ok() {
                        let mut s = shared();
                        if s.put.as_ref() == Some(&text) {
                            s.put = None;
                        }
                    }
                }
                let mut heard = None;
                if let (Ok(()), Some(after), true) = (&r, watch, n % 5 == 0) {
                    r = p.get("edit", after).and_then(|got| {
                        let Some((rev, body)) = got else { return Ok(()) };
                        let v: Value = serde_json::from_slice(&body).map_err(|_| "The phone's edit isn't as expected".to_string())?;
                        heard = Some(Heard::Edit(v["file"].as_str().ok_or("The phone's edit isn't as expected")?.to_string(), rev));
                        Ok(())
                    });
                }
                // Trouble is said once, until something works again.
                match r {
                    Ok(()) => said.clear(),
                    Err(e) if e != said => {
                        said = e.clone();
                        heard = Some(Heard::Trouble(e));
                    }
                    Err(_) => {}
                }
                if let Some(h) = heard {
                    if tx.send(h).is_err() {
                        return;
                    }
                    ctx.request_repaint();
                }
            }
        });
        Self { rx }
    }

    /// Once a second or so. With the vault open: the phone's edits in, the
    /// saved file out. What to tell, and whether it's good news.
    pub fn tick(&mut self, vault: Option<&mut Vault>) -> Option<(String, bool)> {
        let Some(v) = vault else {
            shared().watch = None;
            return None;
        };
        let mut say = None;
        for h in self.rx.try_iter() {
            say = Some(match h {
                Heard::Edit(file, rev) => match take_edit(v, &file, rev) {
                    Ok(0) => ("Took in the changes from the phone".to_string(), true),
                    Ok(n) => (format!("Took in the changes from the phone; {n} changed here too, so both versions are kept"), true),
                    Err(e) => (e, false),
                },
                Heard::Trouble(e) => (e, false),
            });
        }
        let mut s = shared();
        s.watch = Some(v.data.phone_merged);
        if s.pairing.is_none() {
            return say;
        }
        let Some(file) = v.path.as_ref().and_then(|p| std::fs::read_to_string(p).ok()) else { return say };
        if file != s.sent {
            s.put = Some(json!({ "file": file, "merged": v.data.phone_merged }).to_string());
            s.sent = file;
        }
        say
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
