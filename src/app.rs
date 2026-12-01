//! Application state and what the buttons do; drawing lives in `views.rs`.

use crate::finger::{self, Scan};
use crate::import::{self, Found};
use crate::theme::{Palette, Watcher};
use crate::vault::{now, Item, Kind, Past, Vault};
use eframe::egui;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

#[derive(Clone, PartialEq, Debug)]
pub enum Filter {
    All,
    Favorites,
    Kind(Kind),
    Folder(String),
    NoFolder,
    TwoFactor,
    Weak,
    Reused,
    Trash,
}

impl Filter {
    pub fn title(&self) -> String {
        match self {
            Filter::All => "All items".into(),
            Filter::Favorites => "Favorites".into(),
            Filter::Kind(k) => k.plural().into(),
            Filter::Folder(f) => f.clone(),
            Filter::NoFolder => "No folder".into(),
            Filter::TwoFactor => "Two-step codes".into(),
            Filter::Weak => "Weak passwords".into(),
            Filter::Reused => "Reused passwords".into(),
            Filter::Trash => "Trash".into(),
        }
    }
}

#[derive(PartialEq)]
pub enum Center {
    List,
    Generator,
}

pub struct Lock {
    pub password: String,
    pub confirm: String,
    pub hint: String,
    pub error: Option<String>,
    pub busy: bool,
    pub create: bool,
    pub show_hint: bool,
    /// Fingerprint unlocking is on for this vault.
    pub fingerprint: bool,
    /// Waiting for a finger; typing the password works meanwhile.
    pub scan: Option<Scan<Vault>>,
}

pub struct Edit {
    pub item: Item,
    pub new: bool,
    pub show_pw: bool,
}

pub struct ImportState {
    pub profiles: Vec<(String, PathBuf, bool)>,
    pub files: Vec<PathBuf>,
    pub path: String,
    pub ff_password: String,
    /// Scan results, each with "import this" ticked.
    pub found: Vec<(Found, bool)>,
    pub rx: Option<Receiver<Vec<Found>>>,
}

pub struct SettingsState {
    pub old: String,
    pub new: String,
    pub confirm: String,
    pub hint: String,
    pub error: Option<String>,
    /// Turning fingerprint on: the master password, then a touch.
    pub finger_pw: String,
    pub finger_error: Option<String>,
    pub finger_scan: Option<Scan<()>>,
}

pub enum Modal {
    Import(ImportState),
    Settings(SettingsState),
    Delete { id: String, forever: bool },
    EmptyTrash,
    Folder { old: Option<String>, name: String },
    Export,
}

pub struct Session {
    pub vault: Vault,
    pub filter: Filter,
    pub search: String,
    pub sel: Option<String>,
    pub center: Center,
    pub edit: Option<Edit>,
    /// Revealed secrets, as "item id/field".
    pub reveal: HashSet<String>,
    pub modal: Option<Modal>,
    pub gen_value: String,
    pub focus_search: bool,
}

pub enum Screen {
    Locked(Lock),
    Open(Box<Session>),
}

/// Toast and clipboard clearing, shared by every screen.
#[derive(Default)]
pub struct Notice {
    pub toast: Option<(String, bool, Instant)>,
    pub clip_clear: Option<Instant>,
}

impl Notice {
    pub fn say(&mut self, text: impl Into<String>, ok: bool) {
        self.toast = Some((text.into(), ok, Instant::now()));
    }

    /// Copies a secret; it's cleared from the clipboard after `secs` (0 never).
    pub fn copy(&mut self, ctx: &egui::Context, text: &str, what: &str, secs: u32) {
        if text.is_empty() {
            return;
        }
        ctx.copy_text(text.to_string());
        self.clip_clear = (secs > 0).then(|| Instant::now() + Duration::from_secs(secs as u64));
        self.say(if secs > 0 { format!("Copied {what} — the clipboard clears in {secs} s") } else { format!("Copied {what}") }, true);
    }
}

pub struct App {
    pub pal: Palette,
    watcher: Watcher,
    last_poll: Instant,
    pub screen: Screen,
    pub notice: Notice,
    pub last_input: Instant,
    unlock_rx: Option<Receiver<Result<Vault, String>>>,
    /// The phone, through Oxidroid.
    pub phone: Option<crate::phone::Phone>,
    /// The browser add-on's way in.
    bridge: Option<crate::browser::Bridge>,
    phone_poll: Instant,
    /// --screenshot: file and frames drawn so far.
    shot: Option<(PathBuf, u32)>,
    shot_rx: Option<Receiver<Result<(), String>>>,
}

pub fn filtered<'a>(d: &'a crate::vault::Data, filter: &Filter, search: &str) -> Vec<&'a Item> {
    let q = search.trim().to_lowercase();
    let uses = d.password_uses();
    let mut v: Vec<&Item> = d
        .items
        .iter()
        .filter(|i| (*filter == Filter::Trash) == i.deleted.is_some())
        .filter(|i| match filter {
            Filter::All | Filter::Trash => true,
            Filter::Favorites => i.favorite,
            Filter::Kind(k) => i.kind == *k,
            Filter::Folder(f) => &i.folder == f,
            Filter::NoFolder => i.folder.is_empty(),
            Filter::TwoFactor => !i.totp.trim().is_empty(),
            Filter::Weak => i.kind == Kind::Login && !i.password.is_empty() && crate::passgen::strength(&i.password).0 < 2,
            Filter::Reused => uses.get(i.password.as_str()).is_some_and(|n| *n > 1),
        })
        .filter(|i| i.matches(&q))
        .collect();
    v.sort_by_cached_key(|i| (i.name.to_lowercase(), i.username.to_lowercase()));
    v
}

impl Session {
    pub fn new(vault: Vault) -> Self {
        let gen_value = crate::passgen::generate(&vault.data.settings.generator);
        Self { vault, filter: Filter::All, search: String::new(), sel: None, center: Center::List, edit: None, reveal: HashSet::new(), modal: None, gen_value, focus_search: false }
    }

    pub fn save(&mut self, notice: &mut Notice) {
        if let Err(e) = self.vault.save() {
            notice.say(format!("Couldn't save the vault: {e}"), false);
        }
    }

    /// The touch that turns fingerprint on came in: keep the key in the keyring.
    fn finish_fingerprint(&mut self, notice: &mut Notice) {
        let Some(Modal::Settings(st)) = &mut self.modal else { return };
        let Some(r) = st.finger_scan.as_ref().and_then(|s| s.rx.try_recv().ok()) else { return };
        st.finger_scan = None;
        let Some(path) = self.vault.path.clone() else { return };
        let r = r.and_then(|()| finger::store(&path, self.vault.key())).and_then(|()| {
            self.vault.fingerprint = true;
            self.vault.save().inspect_err(|_| self.vault.fingerprint = false)
        });
        match r {
            Ok(()) => notice.say("Fingerprint unlocking is on", true),
            Err(e) => {
                finger::clear(&path).ok();
                st.finger_error = Some(e);
            }
        }
    }

    /// Forgets the key in the keyring.
    pub fn fingerprint_off(&mut self) -> Result<(), String> {
        let Some(path) = self.vault.path.clone() else { return Ok(()) };
        finger::clear(&path)?;
        self.vault.fingerprint = false;
        self.vault.save()
    }

    /// Items shown for the filter and search, sorted by name.
    pub fn visible(&self) -> Vec<&Item> {
        filtered(&self.vault.data, &self.filter, &self.search)
    }

    pub fn count(&self, f: &Filter) -> usize {
        filtered(&self.vault.data, f, "").len()
    }

    pub fn start_new(&mut self, kind: Kind) {
        let mut item = Item::new(kind);
        if let Filter::Folder(f) = &self.filter {
            item.folder = f.clone();
        }
        item.favorite = self.filter == Filter::Favorites;
        if kind == Kind::Login {
            item.password = crate::passgen::generate(&self.vault.data.settings.generator);
        }
        self.center = Center::List;
        self.edit = Some(Edit { item, new: true, show_pw: false });
    }

    pub fn start_edit(&mut self, id: &str) {
        if let Some(i) = self.vault.data.item(id) {
            self.edit = Some(Edit { item: i.clone(), new: false, show_pw: false });
        }
    }

    pub fn commit_edit(&mut self, notice: &mut Notice) {
        let Some(mut e) = self.edit.take() else { return };
        let it = &mut e.item;
        it.name = it.name.trim().to_string();
        if it.name.is_empty() {
            it.name = it.uris.first().map(|u| u.split("://").last().unwrap_or(u).split('/').next().unwrap_or(u).to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "Untitled".into());
        }
        it.uris.retain(|u| !u.trim().is_empty());
        it.custom.retain(|f| !f.name.trim().is_empty() || !f.value.is_empty());
        it.info.retain(|f| !f.value.is_empty());
        it.updated = now();
        let d = &mut self.vault.data;
        match d.items.iter_mut().find(|x| x.id == it.id) {
            Some(old) => {
                if !old.password.is_empty() && old.password != it.password {
                    it.history.insert(0, Past { at: now(), value: old.password.clone() });
                    it.history.truncate(20);
                }
                *old = e.item.clone();
            }
            None => d.items.push(e.item.clone()),
        }
        self.sel = Some(e.item.id.clone());
        self.save(notice);
        notice.say(if e.new { format!("Added {}", e.item.name) } else { format!("Saved {}", e.item.name) }, true);
    }

    pub fn update_item(&mut self, id: &str, notice: &mut Notice, f: impl FnOnce(&mut Item)) {
        if let Some(i) = self.vault.data.items.iter_mut().find(|i| i.id == id) {
            f(i);
            i.updated = now();
            self.save(notice);
        }
    }

    pub fn delete(&mut self, id: &str, forever: bool, notice: &mut Notice) {
        let name = self.vault.data.item(id).map(|i| i.name.clone()).unwrap_or_default();
        if forever {
            self.vault.data.items.retain(|i| i.id != id);
            notice.say(format!("Deleted {name} for good"), true);
        } else {
            self.update_item(id, notice, |i| i.deleted = Some(now()));
            notice.say(format!("Moved {name} to the trash"), true);
        }
        if self.sel.as_deref() == Some(id) {
            self.sel = None;
        }
        self.save(notice);
    }

    pub fn duplicate(&mut self, id: &str, notice: &mut Notice) {
        let Some(src) = self.vault.data.item(id).cloned() else { return };
        let t = now();
        let copy = Item { id: crate::vault::new_id(), name: format!("{} (copy)", src.name), created: t, updated: t, history: vec![], ..src };
        self.sel = Some(copy.id.clone());
        self.vault.data.items.push(copy);
        self.save(notice);
    }

    /// Adds imported items. A two-step key whose login is already in the vault
    /// goes onto that login; copies of what's already there are skipped.
    /// Returns (added, codes attached, skipped).
    pub fn add_imported(&mut self, items: Vec<Item>, notice: &mut Notice) -> (usize, usize, usize) {
        let (mut added, mut attached, mut skipped) = (0, 0, 0);
        for i in items {
            let d = &mut self.vault.data.items;
            // The same account already here: merge into it instead of adding a copy.
            let twin = d.iter().position(|x| x.deleted.is_none() && import::same_account(x, &i)).or_else(|| import::totp_target(d, &i));
            let Some(k) = twin else {
                d.push(i);
                added += 1;
                continue;
            };
            let x = &mut d[k];
            let mut changed = false;
            if x.totp.trim().is_empty() && !i.totp.trim().is_empty() {
                x.totp = i.totp;
                attached += 1;
                changed = true;
            }
            if x.notes.is_empty() && !i.notes.is_empty() {
                x.notes = i.notes;
                changed = true;
            }
            if x.password.is_empty() && !i.password.is_empty() {
                x.password = i.password.clone();
                changed = true;
            }
            // A different password for the same account goes into its history, not lost.
            if !i.password.is_empty() && i.password != x.password && !x.history.iter().any(|p| p.value == i.password) {
                x.history.insert(0, Past { at: now(), value: i.password });
                changed = true;
            }
            if changed {
                x.updated = now();
            } else {
                skipped += 1;
            }
        }
        self.save(notice);
        (added, attached, skipped)
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, shot: Option<PathBuf>) -> Self {
        crate::views::install_fonts(&cc.egui_ctx);
        let watcher = Watcher::new();
        watcher.palette.apply(&cc.egui_ctx);
        let path = crate::vault::vault_path();
        let screen = if shot.is_some() {
            let mut s = Session::new(Vault::demo());
            s.sel = s.vault.data.items.first().map(|i| i.id.clone());
            match std::env::var("OXIVAULT_SHOT_VIEW").as_deref() {
                Ok("lock") => Screen::Locked(Lock::new(false)),
                Ok("create") => Screen::Locked(Lock::new(true)),
                Ok("generator") => {
                    s.center = Center::Generator;
                    Screen::Open(Box::new(s))
                }
                Ok("edit") => {
                    let id = s.sel.clone().unwrap_or_default();
                    s.start_edit(&id);
                    Screen::Open(Box::new(s))
                }
                Ok("import") => {
                    s.modal = Some(Modal::Import(ImportState::new()));
                    Screen::Open(Box::new(s))
                }
                Ok("settings") => {
                    s.modal = Some(Modal::Settings(SettingsState::new(&s.vault.hint)));
                    Screen::Open(Box::new(s))
                }
                _ => Screen::Open(Box::new(s)),
            }
        } else {
            Screen::Locked(Lock::new(!path.exists()))
        };
        let wait = shot.is_none();
        let mut app = Self { pal: watcher.palette, watcher, last_poll: Instant::now(), screen, notice: Notice::default(), last_input: Instant::now(), unlock_rx: None, phone: wait.then(|| crate::phone::Phone::start(&cc.egui_ctx, crate::phone::socket())), phone_poll: Instant::now(), bridge: wait.then(|| crate::browser::Bridge::start(&cc.egui_ctx, path.clone())).flatten(), shot: shot.map(|p| (p, 0)), shot_rx: None };
        // At start only: after an auto-lock the reader stays free for the screen lock.
        if wait {
            app.unlock_finger(&cc.egui_ctx);
        }
        app
    }

    /// Waits for a finger in the background.
    pub fn unlock_finger(&mut self, ctx: &egui::Context) {
        let Screen::Locked(l) = &mut self.screen else { return };
        if l.busy || l.scan.is_some() || !l.fingerprint {
            return;
        }
        l.error = None;
        l.scan = Some(Scan::start(ctx, |stop| finger::unlock(&crate::vault::vault_path(), stop)));
    }

    /// Opens or creates the vault in the background (Argon2 takes a moment).
    pub fn unlock(&mut self) {
        let Screen::Locked(l) = &mut self.screen else { return };
        if l.busy {
            return;
        }
        if l.create {
            if l.password.chars().count() < 8 {
                l.error = Some("Use at least 8 characters (a few words is easiest to remember)".into());
                return;
            }
            if l.password != l.confirm {
                l.error = Some("The two passwords don't match".into());
                return;
            }
        }
        l.scan = None;
        l.busy = true;
        l.error = None;
        let (tx, rx) = channel();
        let master = zeroize::Zeroizing::new(std::mem::take(&mut l.password));
        l.confirm.clear();
        let (create, hint) = (l.create, l.hint.clone());
        std::thread::spawn(move || {
            let path = crate::vault::vault_path();
            let r = if create { Vault::create(Some(path), &master, &hint, Default::default()) } else { Vault::open(&path, &master) };
            tx.send(r).ok();
        });
        self.unlock_rx = Some(rx);
    }

    pub fn lock(&mut self) {
        if let Screen::Open(s) = &self.screen {
            if s.vault.path.is_none() {
                return; // demo
            }
        }
        // Dropping the session zeroes the decrypted data and the key.
        self.screen = Screen::Locked(Lock::new(false));
        if self.notice.clip_clear.take().is_some() {
            self.notice.toast = None;
        }
        self.notice.say("Vault locked", true);
    }

    pub fn tick(&mut self, ctx: &egui::Context) {
        if let Screen::Locked(l) = &mut self.screen {
            if let Some(r) = l.scan.as_ref().and_then(|s| s.rx.try_recv().ok()) {
                l.scan = None;
                match r {
                    Ok(v) => {
                        self.screen = Screen::Open(Box::new(Session::new(v)));
                        self.last_input = Instant::now();
                    }
                    Err(e) => l.error = Some(e),
                }
            }
        }
        if let Some(rx) = &self.unlock_rx {
            if let Ok(r) = rx.try_recv() {
                self.unlock_rx = None;
                match r {
                    Ok(v) => {
                        self.screen = Screen::Open(Box::new(Session::new(v)));
                        self.last_input = Instant::now();
                    }
                    Err(e) => {
                        if let Screen::Locked(l) = &mut self.screen {
                            l.busy = false;
                            l.error = Some(e);
                        }
                    }
                }
            }
        }
        self.phone_tick();
        if self.last_poll.elapsed() >= Duration::from_secs(2) {
            self.last_poll = Instant::now();
            if self.watcher.poll() {
                self.pal = self.watcher.palette;
                self.pal.apply(ctx);
            }
        }
        if self.notice.clip_clear.is_some_and(|t| Instant::now() >= t) {
            self.notice.clip_clear = None;
            ctx.copy_text(String::new());
        }
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_input = Instant::now();
        }
        if let Screen::Open(s) = &mut self.screen {
            s.finish_fingerprint(&mut self.notice);
            if let Some(Modal::Import(st)) = &mut s.modal {
                if let Some(found) = st.rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
                    st.rx = None;
                    st.found = found.into_iter().map(|f| {
                        let pick = f.error.is_none() && !f.items.is_empty();
                        (f, pick)
                    }).collect();
                }
            }
            let mins = s.vault.data.settings.auto_lock_min;
            if mins > 0 && self.last_input.elapsed() >= Duration::from_secs(mins as u64 * 60) {
                self.lock();
            }
        }
        self.browser_tick();
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    /// Unlocked from the browser, logins it saved, and what it may know.
    fn browser_tick(&mut self) {
        let Some(b) = self.bridge.clone() else { return };
        if b.take_lock() && matches!(self.screen, Screen::Open(_)) {
            self.lock();
        }
        if matches!(self.screen, Screen::Locked(_)) {
            if let Some(v) = b.take_opened() {
                self.screen = Screen::Open(Box::new(Session::new(v)));
                self.last_input = Instant::now();
                self.notice.say("Unlocked from your browser", true);
            }
        }
        if let Screen::Open(s) = &mut self.screen {
            let pending = s.vault.path.as_deref().map(crate::browser::take_waiting).unwrap_or_default();
            if !pending.is_empty() {
                crate::browser::take_in(&mut s.vault.data.items, &pending);
                s.save(&mut self.notice);
                self.notice.say(if pending.len() == 1 { format!("Saved {} from your browser", pending[0].name) } else { format!("Saved {} logins from your browser", pending.len()) }, true);
            }
        }
        match &self.screen {
            Screen::Open(s) => b.sync(Some(&s.vault).filter(|v| v.path.is_some()), self.last_input, false),
            Screen::Locked(l) => b.sync(None, self.last_input, l.scan.is_some()),
        }
    }

    /// The phone's answers, edits and copy.
    fn phone_tick(&mut self) {
        use crate::phone::Heard;
        let Some(p) = &mut self.phone else { return };
        for h in p.take() {
            let Screen::Locked(l) = &mut self.screen else {
                // Open: Oxidroid didn't take the copy.
                if let Heard::No(why) = h {
                    self.notice.say(why, false);
                }
                continue;
            };
            match h {
                Heard::Key(k) => match Vault::open_key(&crate::vault::vault_path(), &k) {
                    Ok(v) => {
                        self.screen = Screen::Open(Box::new(Session::new(v)));
                        self.last_input = Instant::now();
                        self.notice.say(format!("Unlocked with {}", p.name), true);
                    }
                    Err(e) => {
                        l.error = Some(e);
                        p.refused = true;
                    }
                },
                Heard::No(why) => l.error = Some(why),
            }
        }
        match &mut self.screen {
            Screen::Locked(l) => {
                if !l.create && !l.busy && p.ready() && !p.asking && !p.refused {
                    p.ask();
                }
            }
            Screen::Open(s) => {
                p.cancel();
                if self.phone_poll.elapsed() < Duration::from_secs(1) {
                    return;
                }
                self.phone_poll = Instant::now();
                if let Some((file, rev)) = p.edit.take().filter(|_| s.vault.data.settings.phone_copy) {
                    match crate::phone::take_edit(&mut s.vault, &file, rev) {
                        Ok(0) => self.notice.say("Took in the changes from the phone", true),
                        Ok(n) => self.notice.say(format!("Took in the changes from the phone; {n} changed here too, so both versions are kept"), true),
                        Err(e) => self.notice.say(e, false),
                    }
                }
                if let Some(why) = p.keep(&s.vault) {
                    self.notice.say(why, false);
                }
            }
        }
    }

    fn screenshot(&mut self, ctx: &egui::Context) {
        let Some((path, frames)) = &mut self.shot else { return };
        *frames += 1;
        ctx.request_repaint();
        if *frames == 120 {
            let (tx, rx) = channel();
            let path = path.clone();
            ctx.request_screenshot(move |img| {
                let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
                let r = image::save_buffer(&path, &bytes, img.size[0] as u32, img.size[1] as u32, image::ExtendedColorType::Rgba8).map_err(|e| e.to_string());
                tx.send(r).ok();
            });
            self.shot_rx = Some(rx);
        }
        if let Some(r) = self.shot_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            if let Err(e) = r {
                eprintln!("oxivault: screenshot failed: {e}");
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl Lock {
    pub fn new(create: bool) -> Self {
        Self { password: String::new(), confirm: String::new(), hint: String::new(), error: None, busy: false, create, show_hint: false, fingerprint: !create && crate::vault::read_fingerprint(&crate::vault::vault_path()), scan: None }
    }
}

impl ImportState {
    pub fn new() -> Self {
        Self { profiles: import::browser_profiles(), files: import::candidate_files(), path: String::new(), ff_password: String::new(), found: vec![], rx: None }
    }

    /// Reads every browser profile in the background.
    pub fn scan(&mut self, ctx: &egui::Context) {
        let (tx, rx) = channel();
        let profiles = self.profiles.clone();
        let pw = zeroize::Zeroizing::new(self.ff_password.clone());
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let found = profiles.iter().map(|(l, d, c)| import::read_profile(l, d, *c, &pw)).collect();
            tx.send(found).ok();
            ctx.request_repaint();
        });
        self.found.clear();
        self.rx = Some(rx);
    }
}

impl SettingsState {
    pub fn new(hint: &str) -> Self {
        Self { old: String::new(), new: String::new(), confirm: String::new(), hint: hint.into(), error: None, finger_pw: String::new(), finger_error: None, finger_scan: None }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
        self.screenshot(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        crate::views::draw(self, ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_merges_instead_of_duplicating() {
        let mut s = Session::new(Vault::demo());
        let mut n = Notice::default();
        let before = s.vault.data.items.len();
        let mk = |name: &str, url: &str, user: &str, pw: &str, totp: &str| Item { name: name.into(), uris: vec![url.into()], username: user.into(), password: pw.into(), totp: totp.into(), ..Item::new(Kind::Login) };
        let (added, attached, skipped) = s.add_imported(
            vec![
                mk("Cloud", "https://cloud.example.net/login", "SAM@example.org", "winter2024", "JBSWY3DPEHPK3PXP"), // same account: gets the code
                mk("Router", "http://192.168.1.1/", "admin", "Kp9$wZ2#qL8!mN4v", ""),                              // exact copy: skipped
                mk("Forum", "https://forum.example.com", "samr", "older-pass", ""),                                  // other password: kept in history
                mk("New site", "https://new.example.com", "sam", "x", ""),
            ],
            &mut n,
        );
        assert_eq!((added, attached, skipped), (1, 1, 1));
        assert_eq!(s.vault.data.items.len(), before + 1);
        let d = &s.vault.data;
        let cloud = d.items.iter().find(|i| i.name == "Cloud storage").unwrap();
        assert_eq!(cloud.totp, "JBSWY3DPEHPK3PXP");
        let forum = d.items.iter().find(|i| i.name == "Forum").unwrap();
        assert_eq!((forum.password.as_str(), forum.history[0].value.as_str()), ("password1", "older-pass"));
        // Importing the same thing again changes nothing.
        let again = s.add_imported(vec![mk("Forum", "https://forum.example.com", "samr", "older-pass", "")], &mut n);
        assert_eq!(again, (0, 0, 1));
    }
}
