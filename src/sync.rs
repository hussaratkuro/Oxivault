//! Keeping a phone's copy in step through the Oxisync relay. The same file is
//! `sync.rs` in every Oxi app that has a phone app; keep them identical.
//!
//! Pairing makes up a space (where the relay keeps this app's files) and a
//! secret, and shows both to the phone as a QR code. From the secret come the
//! key that seals every file (AES-256-GCM, a fresh nonce each time, the file's
//! name as associated data) and the token the relay asks for; the relay sees
//! neither the secret nor anything readable. The PC writes `state` (what the
//! phone shows) and reads `edit` (what was changed on the phone); the phone
//! does the opposite, so the two never write the same file.
//!
//! `~/.config/oxisync/relay.json` says where the relay is and the key that
//! lets this PC open a space there; Oxisync's setup.sh writes it. Requests go
//! through `curl`, with every secret on its standard input.

// Not every app reads and writes both ways.
#![allow(dead_code)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone, PartialEq, Debug)]
pub struct Pairing {
    pub relay: String,
    /// Lets this PC open a new space on the relay; never shown to the phone.
    create: String,
    pub space: String,
    secret: [u8; 32],
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (s.len() % 2 == 0).then(|| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()).flatten()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the system's random numbers");
    b
}

fn derived(what: &str, secret: &[u8; 32]) -> [u8; 32] {
    Sha256::new().chain_update(format!("oxisync {what}|")).chain_update(secret).finalize().into()
}

fn config_home() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config"))
}

/// Where the relay is, and the key that opens a space on it.
pub fn relay() -> Option<(String, String)> {
    let file = std::env::var_os("OXISYNC_RELAY_FILE").map(PathBuf::from).unwrap_or_else(|| config_home().join("oxisync/relay.json"));
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
    let (relay, key) = (v["relay"].as_str()?.trim_end_matches('/').to_string(), v["key"].as_str()?.to_string());
    ((relay.starts_with("https://") || relay.starts_with("http://127.0.0.1:")) && !key.is_empty()).then_some((relay, key))
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("new");
    let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

impl Pairing {
    /// The pairing kept in `file` (this app's `sync.json`), if there is one.
    pub fn load(file: &Path) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
        let (relay, create) = relay()?;
        let secret = unhex(v["secret"].as_str()?)?.try_into().ok()?;
        let space = v["space"].as_str().filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))?.to_string();
        Some(Self { relay, create, space, secret })
    }

    /// A new pairing, kept in `file` (readable by you only).
    pub fn create(file: &Path) -> Result<Self, String> {
        let (relay, create) = relay().ok_or("The sync relay isn't set up on this PC yet: run Oxisync's setup.sh once")?;
        let p = Self { relay, create, space: hex(&random::<16>()), secret: random() };
        let text = serde_json::json!({ "space": p.space, "secret": hex(&p.secret) }).to_string();
        write_private(file, text.as_bytes()).map_err(|e| format!("{}: {e}", file.display()))?;
        Ok(p)
    }

    /// Forgets the pairing here and on the relay; the phone's copy stops following.
    pub fn remove(&self, file: &Path) -> Result<(), String> {
        let r = self.call("DELETE", "", None).map(drop);
        std::fs::remove_file(file).map_err(|e| e.to_string())?;
        r
    }

    /// What the phone reads from the QR code.
    pub fn uri(&self, app: &str) -> String {
        format!("oxisync://pair?a={app}&r={}&s={}&k={}", self.relay, self.space, hex(&self.secret))
    }

    fn token(&self) -> String {
        hex(&derived("auth", &self.secret))
    }

    pub fn seal(&self, name: &str, plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; 12] = random();
        let mut out = nonce.to_vec();
        out.extend(Aes256Gcm::new(&derived("enc", &self.secret).into()).encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: name.as_bytes() }).expect("sealing"));
        out
    }

    pub fn open(&self, name: &str, sealed: &[u8]) -> Result<Vec<u8>, String> {
        if sealed.len() < 12 {
            return Err("The relay's copy is damaged".into());
        }
        Aes256Gcm::new(&derived("enc", &self.secret).into())
            .decrypt(Nonce::from_slice(&sealed[..12]), Payload { msg: &sealed[12..], aad: name.as_bytes() })
            .map_err(|_| "The relay's copy wasn't sealed by this pairing".to_string())
    }

    /// Seals `plain` and stores it as `name`; the relay's number for it.
    pub fn put(&self, name: &str, plain: &[u8]) -> Result<u64, String> {
        let (_, _, body) = self.call("PUT", name, Some(&self.seal(name, plain)))?;
        serde_json::from_slice::<serde_json::Value>(&body).ok().and_then(|v| v["rev"].as_u64()).ok_or_else(|| "the relay's answer isn't as expected".to_string())
    }

    /// What's stored as `name`, opened, with its number; `None` when there's
    /// nothing, or nothing newer than `after`.
    pub fn get(&self, name: &str, after: u64) -> Result<Option<(u64, Vec<u8>)>, String> {
        let (status, rev, body) = self.call("GET", &format!("{name}?after={after}"), None)?;
        match status {
            200 => Ok(Some((rev, self.open(name, &body)?))),
            _ => Ok(None),
        }
    }

    /// One request: (status, X-Rev, body). 204 and 404 are answers, the rest errors.
    fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, u64, Vec<u8>), String> {
        let dir = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| !d.is_empty()).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let stem = format!("oxisync-{}-{}", std::process::id(), hex(&random::<4>()));
        let (out, up) = (dir.join(format!("{stem}.out")), dir.join(format!("{stem}.up")));
        let q = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let url = if path.is_empty() { format!("{}/v1/s/{}", self.relay, self.space) } else { format!("{}/v1/s/{}/{path}", self.relay, self.space) };
        let mut cfg = format!(
            "url = \"{}\"\nrequest = \"{method}\"\nheader = \"Authorization: Bearer {}\"\nheader = \"X-Oxisync-Key: {}\"\noutput = \"{}\"\nwrite-out = \"%{{http_code}} %header{{x-rev}}\"\n",
            q(&url),
            self.token(),
            q(&self.create),
            q(&out.display().to_string())
        );
        if let Some(b) = body {
            write_private(&up, b).map_err(|e| e.to_string())?;
            cfg += &format!("header = \"Content-Type: application/octet-stream\"\ndata-binary = \"@{}\"\n", q(&up.display().to_string()));
        }
        let run = || -> Result<(u16, u64, Vec<u8>), String> {
            let mut c = Command::new("curl")
                .args(["-sS", "--max-time", "60", "--proto", "=https,http", "-K", "-"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("curl: {e}"))?;
            c.stdin.take().map(|mut i| i.write_all(cfg.as_bytes())).transpose().map_err(|e| e.to_string())?;
            let o = c.wait_with_output().map_err(|e| e.to_string())?;
            if !o.status.success() {
                return Err(format!("The sync relay can't be reached ({})", String::from_utf8_lossy(&o.stderr).trim()));
            }
            let said = String::from_utf8_lossy(&o.stdout).into_owned();
            let mut words = said.split_whitespace();
            let status: u16 = words.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let rev = words.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let body = std::fs::read(&out).unwrap_or_default();
            match status {
                200 | 204 | 404 => Ok((status, rev, body)),
                401 => Err("The sync relay doesn't know this pairing any more: pair the phone again".into()),
                _ => Err(format!("The sync relay answered {status}")),
            }
        };
        let r = run();
        for f in [&out, &up] {
            std::fs::remove_file(f).ok();
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairing(relay: &str, create: &str) -> Pairing {
        Pairing { relay: relay.into(), create: create.into(), space: hex(&random::<16>()), secret: [7; 32] }
    }

    #[test]
    fn sealed_for_this_pairing_and_this_name_only() {
        let p = pairing("https://r.example", "k");
        let s = p.seal("state", "árvíztűrő".as_bytes());
        assert_eq!(p.open("state", &s).unwrap(), "árvíztűrő".as_bytes());
        assert!(p.open("edit", &s).is_err(), "another file's name");
        assert!(Pairing { secret: [8; 32], ..p.clone() }.open("state", &s).is_err(), "another pairing");
        assert!(p.open("state", &s[..5]).is_err());
        assert_ne!(p.seal("state", b"x"), p.seal("state", b"x"), "a fresh nonce each time");
        // The phone app's tests check the same values.
        assert_eq!(p.token(), "f05d11bd221f30300330136014e5210cd5529cb200bbcd973c1438dac2003936");
        assert!(p.uri("app").starts_with("oxisync://pair?a=app&r=https://r.example&s="));
        assert!(p.uri("app").ends_with(&format!("&k={}", "07".repeat(32))));
    }

    /// What the phone app sealed (OXISYNC_TEST_ENVELOPE=<file>, from its own tests) opens here.
    #[test]
    fn the_phones_envelope() {
        let Some(f) = std::env::var_os("OXISYNC_TEST_ENVELOPE") else { return };
        assert_eq!(pairing("https://r.example", "k").open("edit", &std::fs::read(f).unwrap()).unwrap(), "from the phone ő".as_bytes());
    }

    /// Against a real relay: OXISYNC_TEST_RELAY=http://127.0.0.1:8787 with
    /// OXISYNC_TEST_KEY its OXISYNC_KEY (Oxisync's test.sh starts one). Not run without it.
    #[test]
    fn files_through_the_relay() {
        let (Ok(relay), Ok(key)) = (std::env::var("OXISYNC_TEST_RELAY"), std::env::var("OXISYNC_TEST_KEY")) else { return };
        let p = pairing(&relay, &key);
        assert!(p.get("state", 0).is_err(), "the relay says nothing about a space that isn't there");
        assert_eq!(p.put("state", b"one").unwrap(), 1);
        assert_eq!(p.get("edit", 0).unwrap(), None);
        assert_eq!(p.put("state", &vec![9u8; 2_500_000]).unwrap(), 2);
        assert_eq!(p.get("state", 1).unwrap(), Some((2, vec![9u8; 2_500_000])));
        assert_eq!(p.get("state", 2).unwrap(), None, "nothing newer");
        // The phone has the secret but not this PC's key.
        let phone = Pairing { create: String::new(), ..p.clone() };
        assert_eq!(phone.put("edit", b"from the phone").unwrap(), 1);
        assert_eq!(p.get("edit", 0).unwrap(), Some((1, b"from the phone".to_vec())));
        assert!(Pairing { secret: [8; 32], ..p.clone() }.get("state", 0).is_err(), "another secret reads nothing");
    }
}
