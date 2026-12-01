//! The browser add-on's way in.
//!
//! The add-on asks a small helper (this program, started by the browser with
//! the add-on's address as its argument), which passes each question on to the
//! running Oxivault window through a socket only you can open. The window
//! answers while the vault is unlocked; it keeps answering when hidden, and
//! keeps to the auto-lock on its own.
//!
//! Only logins saved for the asking page's own site come back (subdomains
//! included; an https login never goes to an http page), and the add-on fills
//! them only when you click. Logins the add-on saves are written at once and
//! taken into the window's copy on its next frame; every save of the window
//! includes them meanwhile, so neither side overwrites the other.

use crate::vault::{Item, Kind, Past, Vault};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The add-on's address; the browser starts the helper only for it.
pub const EXTENSION_ID: &str = "jacjahacifdeihnifblpkiabbpccnekc";
const HOST_NAME: &str = "com.oxivault.browser";
const UNLOCK_WAIT: Duration = Duration::from_secs(40);

/// Logins the add-on wrote that the window's copy doesn't have yet, by vault file.
static INBOX: Mutex<Vec<(PathBuf, Item)>> = Mutex::new(Vec::new());

/// Held while a vault file is written: every save goes through it.
pub fn inbox() -> MutexGuard<'static, Vec<(PathBuf, Item)>> {
    INBOX.lock().unwrap_or_else(|e| e.into_inner())
}

/// The waiting logins of one vault file.
pub fn waiting<'a>(pending: &'a [(PathBuf, Item)], path: &'a Path) -> impl Iterator<Item = &'a Item> + 'a {
    pending.iter().filter(move |(p, _)| p == path).map(|(_, i)| i)
}

/// Takes one vault file's waiting logins out of the inbox.
pub fn take_waiting(path: &Path) -> Vec<Item> {
    let mut pending = inbox();
    let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut *pending).into_iter().partition(|(p, _)| p == path);
    *pending = rest;
    mine.into_iter().map(|(_, i)| i).collect()
}

/// Puts the add-on's logins into `items` (replacing older copies by id).
pub fn take_in<'a>(items: &mut Vec<Item>, pending: impl IntoIterator<Item = &'a Item>) {
    for p in pending {
        match items.iter_mut().find(|i| i.id == p.id) {
            Some(i) => *i = p.clone(),
            None => items.push(p.clone()),
        }
    }
}

pub fn socket() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()).map(|d| PathBuf::from(d).join("oxivault-browser.sock"))
}

/// What the socket (or the helper) knows.
#[derive(Default)]
struct State {
    key: Option<Zeroizing<[u8; 32]>>,
    lock_after: Option<Duration>,
    last_input: Option<Instant>,
    fingerprint: bool,
    /// The window or the socket is waiting for a finger.
    unlocking: bool,
    /// Unlocked here; the window opens it on its next frame.
    opened: Option<Vault>,
    /// Locked from the browser; the window locks on its next frame.
    lock_asked: bool,
}

/// Answers the add-on: in the Oxivault window (`window`), or in the helper the
/// browser starts, which then keeps the vault unlocked itself while the
/// window is closed.
#[derive(Clone)]
pub struct Bridge {
    state: Arc<Mutex<State>>,
    path: PathBuf,
    window: Option<eframe::egui::Context>,
}

impl Bridge {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The helper's own: locked until you unlock it in the browser.
    fn own(path: PathBuf) -> Self {
        Self { state: Arc::default(), path, window: None }
    }

    /// Starts answering on the socket; None without a private runtime folder,
    /// or when another Oxivault already answers there.
    pub fn start(ctx: &eframe::egui::Context, path: PathBuf) -> Option<Self> {
        let sock = socket()?;
        if UnixStream::connect(&sock).is_ok() {
            return None;
        }
        std::fs::remove_file(&sock).ok();
        let listener = UnixListener::bind(&sock).ok()?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).ok()?;
        let bridge = Self { state: Arc::default(), path, window: Some(ctx.clone()) };
        let b = bridge.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let b = b.clone();
                std::thread::spawn(move || b.serve(conn));
            }
        });
        Some(bridge)
    }

    /// The window's state, every frame: the key while unlocked, and when you
    /// last did something (for the auto-lock).
    pub fn sync(&self, vault: Option<&Vault>, last_input: Instant, scanning: bool) {
        let mut s = self.state();
        s.key = vault.map(|v| Zeroizing::new(*v.key()));
        s.lock_after = vault.and_then(lock_after);
        s.last_input = Some(last_input);
        s.fingerprint = vault.map_or_else(|| crate::vault::read_fingerprint(&self.path), |v| v.fingerprint);
        if scanning {
            s.unlocking = true;
        } else if s.opened.is_none() && s.unlocking && vault.is_some() {
            s.unlocking = false;
        }
    }

    /// A vault the browser unlocked, for the window to open.
    pub fn take_opened(&self) -> Option<Vault> {
        self.state().opened.take()
    }

    /// The browser asked to lock.
    pub fn take_lock(&self) -> bool {
        std::mem::take(&mut self.state().lock_asked)
    }

    fn serve(&self, conn: UnixStream) {
        conn.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut line = String::new();
        if BufReader::new(&conn).take(1 << 20).read_line(&mut line).is_err() {
            return;
        }
        let answer = match serde_json::from_str::<Value>(&line) {
            Ok(req) => self.answer(&req),
            Err(_) => json!({ "error": "unreadable request" }),
        };
        (&conn).write_all(format!("{answer}\n").as_bytes()).ok();
    }

    /// The key while the vault is unlocked; past the auto-lock it's dropped.
    fn key(&self) -> Option<Zeroizing<[u8; 32]>> {
        let mut s = self.state();
        let expired = s.lock_after.zip(s.last_input).is_some_and(|(after, at)| at.elapsed() >= after);
        if expired {
            s.key = None;
        }
        s.key.clone()
    }

    /// Forgets the key (the window took over, or you locked).
    fn forget(&self) {
        let mut s = self.state();
        s.key = None;
        s.opened = None;
    }

    fn answer(&self, req: &Value) -> Value {
        let op = req["op"].as_str().unwrap_or_default();
        match op {
            "status" => self.status(),
            "unlock" => match req["password"].as_str().filter(|p| !p.is_empty()) {
                Some(pw) => self.unlock_password(pw),
                None => self.unlock_finger(),
            },
            "lock" => {
                self.forget();
                if let Some(ctx) = &self.window {
                    self.state().lock_asked = true;
                    ctx.request_repaint();
                }
                self.status()
            }
            "open" => {
                if let Some(ctx) = &self.window {
                    ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Focus);
                    ctx.request_repaint();
                }
                json!({ "ok": true })
            }
            _ => {
                let Some(key) = self.key() else { return json!({ "error": "locked", "state": "locked" }) };
                if self.window.is_none() {
                    // In the helper, using the vault counts as using it for the auto-lock.
                    self.state().last_input = Some(Instant::now());
                }
                let url = req["url"].as_str().unwrap_or_default();
                let r = if op == "save" {
                    save(&self.path, &key, url, str_of(req, "username"), str_of(req, "password"), req["dry_run"].as_bool().unwrap_or(false))
                } else {
                    Vault::open_key(&self.path, &key).and_then(|v| read(&v.data.items, op, url, str_of(req, "id")))
                };
                r.unwrap_or_else(|e| json!({ "error": e }))
            }
        }
    }

    fn status(&self) -> Value {
        let unlocked = self.key().is_some();
        let mut s = self.state();
        if self.window.is_none() {
            s.fingerprint = crate::vault::read_fingerprint(&self.path);
        }
        json!({ "state": if unlocked { "unlocked" } else { "locked" }, "fingerprint": s.fingerprint, "unlocking": s.unlocking, "window": self.window.is_some() })
    }

    fn opened(&self, v: Vault) {
        let mut s = self.state();
        s.key = Some(Zeroizing::new(*v.key()));
        s.lock_after = lock_after(&v);
        s.last_input = Some(Instant::now());
        if let Some(ctx) = &self.window {
            s.opened = Some(v);
            ctx.request_repaint();
        }
    }

    /// Your master password, typed in the add-on.
    fn unlock_password(&self, password: &str) -> Value {
        if !self.path.exists() {
            return json!({ "error": "There's no vault yet: create it in Oxivault first" });
        }
        match Vault::open(&self.path, password) {
            Ok(v) => {
                self.opened(v);
                self.status()
            }
            Err(e) => json!({ "error": e, "state": "locked" }),
        }
    }

    /// Waits for a finger (or for the window, already waiting for one).
    fn unlock_finger(&self) -> Value {
        let start = Instant::now();
        if self.window.is_none() {
            self.state().fingerprint = crate::vault::read_fingerprint(&self.path);
        }
        let mine = {
            let mut s = self.state();
            if !s.unlocking && s.key.is_none() && s.fingerprint {
                s.unlocking = true;
                true
            } else {
                false
            }
        };
        if mine {
            crate::finger::announce("Your browser", "a login");
            let r = crate::finger::unlock(&self.path, &crate::finger::Stop::default());
            self.state().unlocking = false;
            match r {
                Ok(v) => self.opened(v),
                Err(e) => return json!({ "error": e, "state": "locked" }),
            }
        }
        while self.key().is_none() && self.state().unlocking && start.elapsed() < UNLOCK_WAIT {
            std::thread::sleep(Duration::from_millis(150));
        }
        let st = self.status();
        if st["state"] == "unlocked" {
            st
        } else if st["fingerprint"] == false {
            json!({ "error": "Fingerprint unlocking is off: use your master password", "state": "locked" })
        } else {
            json!({ "error": "The vault is still locked", "state": "locked" })
        }
    }
}

fn lock_after(v: &Vault) -> Option<Duration> {
    Some(v.data.settings.auto_lock_min).filter(|m| *m > 0).map(|m| Duration::from_secs(m as u64 * 60))
}

fn str_of<'a>(req: &'a Value, k: &str) -> &'a str {
    req[k].as_str().unwrap_or_default()
}

/// (scheme, host without "www.", port) of an address; a bare "host/path" is https.
fn site(url: &str) -> Option<(String, String, Option<u16>)> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    // "[::1]:8080" keeps the colons inside the brackets.
    let split = match hostport.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map(|(h, rest)| (h, rest.strip_prefix(':'))),
        None => Some(hostport.rsplit_once(':').map_or((hostport, None), |(h, p)| (h, Some(p)))),
    };
    let (host, port) = split?;
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok()?),
        None => None,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    (!host.is_empty()).then_some((scheme, host, port))
}

/// Whether a login saved for `saved` belongs on the page `page`.
// Same host or a subdomain of it; a public-suffix list would let
// "login.example.co.uk" logins match "shop.example.co.uk" too.
pub fn fits(saved: &str, page: &str) -> bool {
    let (Some((ss, sh, sp)), Some((ps, ph, pp))) = (site(saved), site(page)) else { return false };
    let scheme_ok = ss == ps || (ss == "http" && ps == "https");
    let port_ok = sp.is_none() || sp == pp;
    scheme_ok && port_ok && (ph == sh || ph.ends_with(&format!(".{sh}")))
}

fn logins<'a>(items: &'a [Item], url: &'a str) -> impl Iterator<Item = &'a Item> + 'a {
    items.iter().filter(move |i| i.kind == Kind::Login && i.deleted.is_none() && i.uris.iter().any(|u| fits(u, url)))
}

fn read(items: &[Item], op: &str, url: &str, id: &str) -> Result<Value, String> {
    if op == "logins" {
        let mut list: Vec<&Item> = logins(items, url).collect();
        list.sort_by_key(|i| (!i.favorite, i.name.to_lowercase(), i.username.to_lowercase()));
        let rows: Vec<Value> = list.iter().map(|i| json!({ "id": i.id, "name": i.name, "username": i.username, "totp": i.totp().is_some() })).collect();
        return Ok(json!({ "logins": rows }));
    }
    let item = logins(items, url).find(|i| i.id == id).ok_or("That login isn't saved for this site")?;
    let code = item.totp().map(|t| t.now().0);
    match op {
        "fill" => Ok(json!({ "username": item.username, "password": item.password, "totp": code })),
        "totp" => code.map(|c| json!({ "totp": c })).ok_or_else(|| "This login has no two-step code".into()),
        _ => Err(format!("unknown request {op:?}")),
    }
}

/// Adds a login for the page, or gives a saved one with that username the new
/// password (the old one goes to its history). With `dry_run`, only says which.
fn save(path: &Path, key: &[u8; 32], url: &str, username: &str, password: &str, dry_run: bool) -> Result<Value, String> {
    let (scheme, host, port) = site(url).ok_or("Logins are saved for web pages only")?;
    if password.is_empty() {
        return Err("There's no password to save".into());
    }
    let mut pending = inbox();
    let mut v = Vault::open_key(path, key)?;
    let same_user = |i: &Item| i.username.trim().eq_ignore_ascii_case(username.trim());
    let found = logins(&v.data.items, url).find(|i| same_user(i)).map(|i| i.id.clone());
    let result = match &found {
        Some(id) if v.data.item(id).is_some_and(|i| i.password == password) => "same",
        Some(_) => "updated",
        None => "added",
    };
    if dry_run || result == "same" {
        return Ok(json!({ "result": result, "host": host }));
    }
    let now = crate::vault::now();
    let item = match found {
        Some(id) => {
            let i = v.data.items.iter_mut().find(|i| i.id == id).expect("found above");
            i.history.insert(0, Past { at: now, value: std::mem::replace(&mut i.password, password.into()) });
            i.history.truncate(20);
            i.updated = now;
            i.clone()
        }
        None => {
            let origin = match port {
                Some(p) => format!("{scheme}://{host}:{p}"),
                None => format!("{scheme}://{host}"),
            };
            let item = Item { name: host.clone(), username: username.trim().into(), password: password.into(), uris: vec![origin], ..Item::new(Kind::Login) };
            v.data.items.push(item.clone());
            item
        }
    };
    // The window's next save includes it, so it never overwrites this one.
    v.write_file()?;
    pending.retain(|(p, i)| p != path || i.id != item.id);
    pending.push((path.to_path_buf(), item));
    Ok(json!({ "result": result, "host": host }))
}

// ── the helper the browser starts ───────────────────────────────────────────

/// The browser's messages: a 4-byte length (native byte order) and JSON.
fn read_message(input: &mut impl Read) -> Option<Value> {
    let mut len = [0u8; 4];
    input.read_exact(&mut len).ok()?;
    let len = u32::from_ne_bytes(len) as usize;
    if len > 1 << 20 {
        return None;
    }
    let mut buf = vec![0u8; len];
    input.read_exact(&mut buf).ok()?;
    serde_json::from_slice(&buf).ok()
}

fn write_message(out: &mut impl Write, v: &Value) -> std::io::Result<()> {
    let bytes = v.to_string().into_bytes();
    out.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    out.write_all(&bytes)?;
    out.flush()
}

fn ask_window(req: &Value, wait: Duration) -> Option<Value> {
    let conn = UnixStream::connect(socket()?).ok()?;
    conn.set_read_timeout(Some(wait)).ok();
    (&conn).write_all(format!("{req}\n").as_bytes()).ok()?;
    let mut line = String::new();
    BufReader::new(&conn).read_line(&mut line).ok()?;
    serde_json::from_str(&line).ok()
}

/// Starts the Oxivault window, on its own so the browser closing the helper
/// doesn't close it too.
fn start_window() -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let null = std::process::Stdio::null;
    std::process::Command::new(exe).process_group(0).stdin(null()).stdout(null()).stderr(null()).spawn().map(|_| ()).map_err(|e| format!("Couldn't start Oxivault: {e}"))
}

/// The window answers while it runs (it's the one copy that writes then);
/// otherwise the helper answers from its own unlocked vault.
// The window opening the vault just as the helper writes a login
// can miss that login; a lock file shared by both would close that gap.
fn relay(own: &Bridge, req: &Value) -> Value {
    let op = req["op"].as_str().unwrap_or_default();
    let wait = if op == "unlock" { UNLOCK_WAIT + Duration::from_secs(5) } else { Duration::from_secs(10) };
    if let Some(answer) = ask_window(req, wait) {
        own.forget();
        return answer;
    }
    if op != "open" {
        return own.answer(req);
    }
    if let Err(e) = start_window() {
        return json!({ "error": e });
    }
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(250));
        if let Some(s) = ask_window(&json!({ "op": "status" }), Duration::from_secs(2)) {
            own.forget();
            return s;
        }
    }
    json!({ "error": "Oxivault didn't start" })
}

/// Run by the browser: answers its messages (each numbered by "seq") until it
/// closes the pipe, which locks what the helper unlocked.
pub fn host(origin: &str) -> i32 {
    if origin.trim_end_matches('/') != format!("chrome-extension://{EXTENSION_ID}") {
        eprintln!("oxivault: {HOST_NAME} only answers the Oxivault add-on");
        return 1;
    }
    let own = Bridge::own(crate::vault::vault_path());
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let mut input = std::io::stdin().lock();
    while let Some(req) = read_message(&mut input) {
        let (own, out) = (own.clone(), out.clone());
        // A finger can take a while; other questions don't wait for it.
        std::thread::spawn(move || {
            let mut answer = relay(&own, &req);
            answer["seq"] = req["seq"].clone();
            write_message(&mut *out.lock().unwrap_or_else(|e| e.into_inner()), &answer).ok();
        });
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_sites_own_logins() {
        assert!(fits("https://github.com/login", "https://github.com/session"));
        assert!(fits("https://www.github.com", "https://gist.github.com/x"));
        assert!(fits("github.com", "https://github.com/"));
        assert!(fits("http://192.168.1.1", "http://192.168.1.1/admin"));
        assert!(fits("http://example.com", "https://example.com"), "an upgrade to https is fine");
        assert!(!fits("https://example.com", "http://example.com"), "never down to http");
        assert!(!fits("https://github.com", "https://github.com.evil.io/"));
        assert!(!fits("https://github.com", "https://notgithub.com/"));
        assert!(!fits("https://login.example.com", "https://example.com/"), "a subdomain's login stays there");
        assert!(!fits("https://example.com:8443", "https://example.com/"));
        assert!(fits("https://example.com:8443", "https://example.com:8443/x"));
        assert!(!fits("https://example.com", "https://user@evil.io/?u=https://example.com"));
        assert!(fits("https://example.com", "https://bob@example.com/"));
        assert!(fits("http://[::1]:8080", "http://[::1]:8080/x") && !fits("http://[::1]:8080", "http://[::1]/"));
        assert!(!fits("https://example.com", "https://example.com:x/"));
        assert!(!fits("androidapp://com.example", "https://com.example/"));
        assert!(!fits("https://example.com", "file:///home/x/example.com"));
    }

    #[test]
    fn answers_and_saves() {
        let dir = std::env::temp_dir().join(format!("oxivault-browser-{}", crate::vault::new_id()));
        let path = dir.join("vault.json");
        let mut v = Vault::create(Some(path.clone()), "master pw", "", crate::vault::Kdf { m_kib: 1024, t: 1, p: 1 }).unwrap();
        let login = |name: &str, uri: &str, user: &str, pw: &str, totp: &str| Item { name: name.into(), uris: vec![uri.into()], username: user.into(), password: pw.into(), totp: totp.into(), ..Item::new(Kind::Login) };
        v.data.items = vec![login("Forge", "https://code.example.com", "sam", "pw1", "JBSWY3DPEHPK3PXP"), login("Other", "https://other.org", "sam", "pw2", "")];
        v.save().unwrap();
        let key = *v.key();
        let id = v.data.items[0].id.clone();
        let items = Vault::open_key(&path, &key).unwrap().data.items.clone();
        let rows = read(&items, "logins", "https://code.example.com/login", "").unwrap();
        assert_eq!(rows["logins"].as_array().unwrap().len(), 1);
        assert_eq!(rows["logins"][0]["totp"], true);
        let f = read(&items, "fill", "https://code.example.com/", &id).unwrap();
        assert_eq!((f["username"].as_str(), f["password"].as_str(), f["totp"].as_str().map(str::len)), (Some("sam"), Some("pw1"), Some(6)));
        assert!(read(&items, "fill", "https://other.org/", &id).is_err(), "another site can't ask for it by id");

        let page = "https://code.example.com/login";
        assert_eq!(save(&path, &key, page, "SAM", "pw1", false).unwrap()["result"], "same");
        assert_eq!(save(&path, &key, page, "sam", "pw9", true).unwrap()["result"], "updated");
        assert_eq!(Vault::open_key(&path, &key).unwrap().data.items[0].password, "pw1", "a dry run writes nothing");
        assert_eq!(save(&path, &key, page, "sam", "pw9", false).unwrap()["result"], "updated");
        assert_eq!(save(&path, &key, "https://new.example.net/signup", "kim", "k-pw", false).unwrap()["result"], "added");
        let on_disk = Vault::open_key(&path, &key).unwrap();
        let forge = on_disk.data.item(&id).unwrap();
        assert_eq!((forge.password.as_str(), forge.history[0].value.as_str()), ("pw9", "pw1"));
        let new = on_disk.data.items.iter().find(|i| i.username == "kim").unwrap();
        assert_eq!((new.name.as_str(), new.uris[0].as_str()), ("new.example.net", "https://new.example.net"));

        // The window's copy, saved before taking them in, still keeps them.
        assert_eq!(waiting(&inbox(), &path).count(), 2);
        let mut window = Vault::open_key(&path, &key).unwrap();
        window.data.items.retain(|i| i.id != new.id);
        window.data.items[0].password = "pw1".into();
        window.save().unwrap();
        let after = Vault::open_key(&path, &key).unwrap();
        assert!(after.data.items.iter().any(|i| i.username == "kim") && after.data.item(&id).unwrap().password == "pw9");
        let pending = take_waiting(&path);
        take_in(&mut window.data.items, &pending);
        assert_eq!(waiting(&inbox(), &path).count(), 0);
        assert_eq!(window.data.items.len(), 3);
        assert!(save(&path, &key, "file:///etc/x", "a", "b", false).is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn the_helper_unlocks_and_locks() {
        let dir = std::env::temp_dir().join(format!("oxivault-helper-{}", crate::vault::new_id()));
        let path = dir.join("vault.json");
        let mut v = Vault::create(Some(path.clone()), "master pw", "", crate::vault::Kdf { m_kib: 1024, t: 1, p: 1 }).unwrap();
        v.data.items.push(Item { name: "Mail".into(), uris: vec!["https://mail.example.org".into()], username: "sam".into(), password: "pw".into(), ..Item::new(Kind::Login) });
        v.save().unwrap();
        let own = Bridge::own(path.clone());
        let ask = |r: Value| own.answer(&r);
        let logins = || ask(json!({ "op": "logins", "url": "https://mail.example.org/" }));
        assert_eq!(logins()["state"], "locked");
        assert_eq!(ask(json!({ "op": "unlock", "password": "wrong" }))["error"], "Wrong master password");
        assert_eq!(ask(json!({ "op": "unlock", "password": "master pw" }))["state"], "unlocked");
        assert_eq!(logins()["logins"][0]["username"], "sam");
        assert_eq!(ask(json!({ "op": "unlock" }))["state"], "unlocked", "already open: no finger needed");
        assert_eq!(ask(json!({ "op": "lock" }))["state"], "locked");
        assert_eq!(logins()["state"], "locked");
        assert!(ask(json!({ "op": "unlock" }))["error"].as_str().unwrap().contains("Fingerprint unlocking is off"));
        // Past the auto-lock without use, it locks by itself.
        ask(json!({ "op": "unlock", "password": "master pw" }));
        own.state().lock_after = Some(Duration::from_millis(50));
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(logins()["state"], "locked");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn browser_messages() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({ "op": "status" })).unwrap();
        assert_eq!(read_message(&mut buf.as_slice()), Some(json!({ "op": "status" })));
        let huge = (2u32 << 20).to_ne_bytes();
        assert_eq!(read_message(&mut &huge[..]), None);
        assert_eq!(host("chrome-extension://someoneelse/"), 1);
    }
}
