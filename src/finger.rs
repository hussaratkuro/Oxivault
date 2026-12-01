//! Fingerprint unlocking: fprintd checks the finger, and the vault's key (never
//! the master password) waits in the desktop keyring until it matches.
//!
//! The keyring is what keeps the key safe at rest. The finger is Oxivault's own
//! check in front of it: like anything in an unlocked keyring, a program already
//! running as you could read the key without it. That's why it's off by default.

use crate::vault::{b64_decode, b64_encode, Vault};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const VERIFY: &str = "fprintd-verify";
const CANCELLED: &str = "Cancelled";
const TRIES: u32 = 3;
const TIMEOUT: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(2);
/// One touch serves an app that asks for several logins in a row.
const GRACE_MS: u128 = 15_000;
/// A refused touch also answers the app's next requests, so they don't queue up.
const REFUSED_MS: u128 = 700;

#[derive(Default)]
struct Running {
    cancelled: bool,
    child: Option<Child>,
}

/// Stops a check that is waiting for a finger, which frees the reader.
#[derive(Clone, Default)]
pub struct Stop(Arc<Mutex<Running>>);

impl Stop {
    fn cancel(&self) {
        let mut r = self.0.lock().unwrap_or_else(|e| e.into_inner());
        r.cancelled = true;
        if let Some(mut c) = r.child.take() {
            c.kill().ok();
            c.wait().ok();
        }
    }
}

/// A check running in the background; dropping it stops it.
pub struct Scan<T> {
    pub rx: Receiver<Result<T, String>>,
    stop: Stop,
}

impl<T: Send + 'static> Scan<T> {
    pub fn start(ctx: &eframe::egui::Context, work: impl FnOnce(&Stop) -> Result<T, String> + Send + 'static) -> Self {
        let (tx, rx) = channel();
        let (stop, ctx) = (Stop::default(), ctx.clone());
        let inner = stop.clone();
        std::thread::spawn(move || {
            tx.send(work(&inner)).ok();
            ctx.request_repaint();
        });
        Self { rx, stop }
    }
}

impl<T> Drop for Scan<T> {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// Waits for an enrolled finger.
pub fn verify(stop: &Stop) -> Result<(), String> {
    verify_with(Path::new(VERIFY), stop, TIMEOUT)
}

fn verify_with(program: &Path, stop: &Stop, timeout: Duration) -> Result<(), String> {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut tries = 0;
    while tries < TRIES {
        {
            let mut r = stop.0.lock().unwrap_or_else(|e| e.into_inner());
            if r.cancelled {
                return Err(CANCELLED.into());
            }
            // Without "any" it checks only the first enrolled finger.
            let child = Command::new(program).args(["-f", "any"]).env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn();
            r.child = Some(child.map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => "Fingerprint support (fprintd) isn't installed".to_string(),
                _ => format!("Couldn't start the fingerprint reader: {e}"),
            })?);
        }
        let mut child = loop {
            let mut r = stop.0.lock().unwrap_or_else(|e| e.into_inner());
            let Some(c) = r.child.as_mut() else { return Err(CANCELLED.into()) };
            let ended = c.try_wait().map_err(|e| e.to_string())?.is_some();
            if !ended && Instant::now() >= deadline {
                drop(r);
                stop.cancel();
                return Err("No finger was read in time".into());
            }
            if ended {
                break r.child.take().expect("checked above");
            }
            drop(r);
            std::thread::sleep(Duration::from_millis(60));
        };
        let mut text = String::new();
        if let Some(mut o) = child.stdout.take() {
            o.read_to_string(&mut text).ok();
        }
        if let Some(mut e) = child.stderr.take() {
            e.read_to_string(&mut text).ok();
        }
        match result(&text) {
            Some("verify-match") => return Ok(()),
            // Time to lift the finger, so one touch isn't counted as every try.
            Some("verify-no-match") => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(800));
            }
            // Another wait that was just called off may still be letting go.
            _ if busy(&text) && started.elapsed() < SETTLE => std::thread::sleep(Duration::from_millis(300)),
            _ if text.contains("NoEnrolledPrints") || text.contains("No fingers enrolled") => return Err("No fingerprint is enrolled for you on this computer".into()),
            _ if busy(&text) => return Err("The fingerprint reader is busy".into()),
            _ if text.contains("No devices available") || text.contains("NoSuchDevice") => return Err("No fingerprint reader was found".into()),
            _ => return Err("The fingerprint reader gave no answer".into()),
        }
    }
    Err("That fingerprint isn't recognised".into())
}

fn busy(text: &str) -> bool {
    text.contains("AlreadyInUse") || text.contains("already claimed")
}

/// The word after "Verify result:" on the last line that has one.
fn result(text: &str) -> Option<&str> {
    text.lines().rev().find_map(|l| l.trim().strip_prefix("Verify result:"))?.split_whitespace().next()
}

/// Waits for a finger, then opens the vault with the key from the keyring.
pub fn unlock(path: &Path, stop: &Stop) -> Result<Vault, String> {
    verify(stop)?;
    let key = load(path)?;
    Vault::open_key(path, &key)
}

fn secret_tool(args: &[&str], path: &Path) -> Command {
    let mut c = Command::new("secret-tool");
    c.args(args).arg("application").arg("oxivault").arg("vault").arg(path);
    c
}

fn tool_error(e: std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::NotFound => "The keyring helper (secret-tool, from libsecret) isn't installed".into(),
        _ => format!("Couldn't reach the keyring: {e}"),
    }
}

pub fn store(path: &Path, key: &[u8; 32]) -> Result<(), String> {
    let mut child = secret_tool(&["store", "--label", "Oxivault fingerprint unlock"], path).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(tool_error)?;
    let text = Zeroizing::new(b64_encode(key));
    let written = child.stdin.take().map(|mut i| i.write_all(text.as_bytes()));
    let ok = child.wait().map_err(tool_error)?.success();
    if !ok || !matches!(written, Some(Ok(()))) {
        return Err("The keyring didn't take the key".into());
    }
    if load(path)?[..] != key[..] {
        return Err("The keyring didn't keep the key".into());
    }
    Ok(())
}

fn load(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let out = secret_tool(&["lookup"], path).stdin(Stdio::null()).output().map_err(tool_error)?;
    let text = Zeroizing::new(out.stdout);
    let missing = "The keyring has no key for this vault (or stayed locked). Use your master password";
    let raw = std::str::from_utf8(&text).ok().and_then(b64_decode).map(Zeroizing::new).ok_or(missing)?;
    Ok(Zeroizing::new(raw[..].try_into().map_err(|_| missing)?))
}

pub fn clear(path: &Path) -> Result<(), String> {
    // Exits with 1 when there was nothing to remove, which is fine too.
    secret_tool(&["clear"], path).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|_| ()).map_err(tool_error)
}

/// What the program that started us is: its id, and a number that tells it
/// from a later program given the same id.
fn caller() -> Option<(u32, String, String)> {
    let pid = std::os::unix::process::parent_id();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (head, tail) = stat.rsplit_once(')')?;
    let name = head.split_once('(')?.1.to_string();
    let start = tail.split_whitespace().nth(19)?.to_string();
    (pid > 1).then_some((pid, start, name))
}

fn millis() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0)
}

/// Whether an earlier answer ("ok"/"no", when, for whom) still counts.
fn remembered(note: &str, who: &str, now: u128) -> Option<bool> {
    let mut l = note.lines();
    let (ok, at, whose) = (l.next()? == "ok", l.next()?.parse::<u128>().ok()?, l.next()?);
    let age = now.checked_sub(at)?;
    (whose == who && age <= if ok { GRACE_MS } else { REFUSED_MS }).then_some(ok)
}

/// `unlock` for another app: says who is asking, and one touch covers the
/// logins that same running app asks for in the next few seconds. With
/// `watch`, the app closing our standard input calls the wait off.
pub fn unlock_for_app(path: &Path, reference: &str, watch: bool) -> Result<Vault, String> {
    let caller = caller();
    let who = caller.as_ref().map(|(pid, start, _)| format!("{pid} {start} {}", path.display()));
    let note = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()).map(|d| Path::new(&d).join("oxivault-touch"));
    let seen = match (&note, &who) {
        (Some(n), Some(w)) => std::fs::read_to_string(n).ok().and_then(|t| remembered(&t, w, millis())),
        _ => None,
    };
    match seen {
        Some(true) => {}
        Some(false) => return Err("That fingerprint wasn't accepted".into()),
        None => {
            let name = caller.map(|c| c.2).unwrap_or_else(|| "An app".into());
            announce(&name, reference);
            let stop = Stop::default();
            if let Some(mut pipe) = stdin_pipe().filter(|_| watch) {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    std::io::copy(&mut pipe, &mut std::io::sink()).ok();
                    stop.cancel();
                });
            }
            let r = verify(&stop);
            // A wait the app called off says nothing about the finger.
            let called_off = r.as_ref().is_err_and(|e| e == CANCELLED);
            if let (Some(n), Some(w), false) = (&note, &who, called_off) {
                use std::os::unix::fs::OpenOptionsExt;
                let text = format!("{}\n{}\n{w}\n", if r.is_ok() { "ok" } else { "no" }, millis());
                // Without the note every login simply asks for its own touch.
                std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(n).and_then(|mut f| f.write_all(text.as_bytes())).ok();
            }
            r?;
        }
    }
    let key = load(path)?;
    Vault::open_key(path, &key)
}

/// Standard input when it's a pipe: only that can be closed on purpose, a
/// terminal or an empty input can't. Its own handle, because the command line
/// holds the lock on the shared one.
fn stdin_pipe() -> Option<std::fs::File> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::FileTypeExt;
    let file = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned().ok()?);
    let kind = file.metadata().ok()?.file_type();
    (kind.is_fifo() || kind.is_socket()).then_some(file)
}

pub fn announce(app: &str, reference: &str) {
    use std::io::IsTerminal;
    if std::io::stderr().is_terminal() {
        eprintln!("Touch the fingerprint reader");
    }
    let body = format!("{app} is asking Oxivault for “{reference}”").replace('&', "&amp;").replace('<', "&lt;");
    Command::new("notify-send").args(["-a", "Oxivault", "-t", "8000", "--", "Touch the fingerprint reader", &body]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_result() {
        assert_eq!(result("Verify started!\nVerify result: verify-match (done)\n"), Some("verify-match"));
        assert_eq!(result("Verify result: verify-no-match (done)"), Some("verify-no-match"));
        assert_eq!(result("Verify result: verify-retry-scan (not done)\nVerify result: verify-match (done)"), Some("verify-match"));
        assert_eq!(result("failed to claim device: verify-match"), None);
    }

    #[test]
    fn only_a_match_passes() {
        let dir = std::env::temp_dir().join(format!("oxivault-finger-{}", crate::vault::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |name: &str, body: &str, stop: &Stop, secs: u64| {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            // Another test forking while the script is open makes it briefly busy.
            loop {
                match verify_with(&p, stop, Duration::from_secs(secs)) {
                    Err(e) if e.contains("os error 26") => std::thread::sleep(Duration::from_millis(20)),
                    r => break r,
                }
            }
        };
        let s = Stop::default;
        assert!(run("yes", "[ \"$*\" = '-f any' ] && echo 'Verify result: verify-match (done)'", &s(), 5).is_ok());
        assert!(run("no", "echo 'Verify result: verify-no-match (done)'", &s(), 5).unwrap_err().contains("recognised"));
        assert!(run("silent", "exit 0", &s(), 5).is_err(), "a clean exit alone isn't a match");
        assert!(run("none", "echo 'VerifyStart failed: NoEnrolledPrints' >&2; exit 1", &s(), 5).unwrap_err().contains("enrolled"));
        assert!(run("held", "echo 'failed to claim device: GDBus.Error:net.reactivated.Fprint.Error.AlreadyInUse: Device was already claimed' >&2; exit 1", &s(), 8).unwrap_err().contains("busy"));
        let freed = format!("[ -e {0} ] && echo 'Verify result: verify-match (done)' || {{ touch {0}; echo AlreadyInUse >&2; exit 1; }}", dir.join("freed").display());
        assert!(run("freeing", &freed, &s(), 8).is_ok(), "a reader being let go is waited for");
        assert!(run("slow", "exec sleep 20", &s(), 1).unwrap_err().contains("in time"));
        assert!(verify_with(&dir.join("missing"), &s(), Duration::from_secs(1)).unwrap_err().contains("installed"));
        let stop = s();
        let other = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            other.cancel();
        });
        assert_eq!(run("wait", "exec sleep 20", &stop, 10).unwrap_err(), CANCELLED);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_touch_counts_briefly_and_for_one_app() {
        let note = "ok\n1000\n42 7 v\n";
        assert_eq!(remembered(note, "42 7 v", 1000 + GRACE_MS), Some(true));
        assert_eq!(remembered(note, "42 7 v", 1001 + GRACE_MS), None);
        assert_eq!(remembered(note, "43 7 v", 1001), None);
        assert_eq!(remembered(note, "42 7 v", 999), None, "a time in the future doesn't count");
        assert_eq!(remembered("no\n1000\n42 7 v\n", "42 7 v", 1100), Some(false));
        assert_eq!(remembered("no\n1000\n42 7 v\n", "42 7 v", 1001 + REFUSED_MS), None);
        assert_eq!(remembered("", "42 7 v", 0), None);
    }
}
