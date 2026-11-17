//! What other apps (Oxitrunk and the rest) call to get a stored password:
//!
//! ```text
//! oxivault credential get --ref <ref> --password-stdin
//!   <ref>:  the item's name, "folder/name", or its id (any case)
//!   stdin:  the master password and a newline
//!   stdout: {"username": "...", "password": "...", "totp": "123456"|null, "uri": "..."|null}
//!   exit 1 with the reason on stderr when it fails
//! ```

use std::io::{BufRead, Write};

const USAGE: &str = "usage:\n  oxivault                     open the vault window\n  oxivault credential get --ref <name> --password-stdin\n                               print {\"username\",\"password\",\"totp\",\"uri\"} as JSON\n  oxivault --screenshot <file.png>\n                               draw a demo vault, save the window as PNG, exit";

/// Some(exit code) when the arguments asked for the command line.
pub fn run(args: &[String]) -> Option<i32> {
    match args.first().map(String::as_str) {
        Some("credential") => Some(match credential(&args[1..], &mut std::io::stdin().lock(), &mut std::io::stdout().lock(), &crate::vault::vault_path()) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("oxivault: {e}");
                1
            }
        }),
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            Some(0)
        }
        _ => None,
    }
}

fn credential(args: &[String], input: &mut dyn BufRead, out: &mut dyn Write, path: &std::path::Path) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("get") {
        return Err(format!("unknown credential command\n{USAGE}"));
    }
    let mut reference = None;
    let mut stdin_pw = false;
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--ref" => reference = it.next().cloned(),
            "--password-stdin" => stdin_pw = true,
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    let reference = reference.ok_or("--ref <name> is required")?;
    if !stdin_pw {
        return Err("give the master password on stdin with --password-stdin".into());
    }
    let mut master = zeroize::Zeroizing::new(String::new());
    input.read_line(&mut master).map_err(|e| e.to_string())?;
    let master = master.trim_end_matches(['\n', '\r']);
    if !path.exists() {
        return Err(format!("no vault at {} (open Oxivault to create one)", path.display()));
    }
    let v = crate::vault::Vault::open(path, master)?;
    let item = v.data.find(&reference)?;
    let answer = serde_json::json!({
        "username": item.username,
        "password": item.password,
        "totp": item.totp().map(|t| t.now().0),
        "uri": item.uris.first(),
    });
    writeln!(out, "{answer}").map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use crate::vault::{Item, Kdf, Kind, Vault};

    #[test]
    fn credential_contract() {
        let dir = std::env::temp_dir().join(format!("oxivault-cli-{}", crate::vault::new_id()));
        let path = dir.join("vault.json");
        let mut v = Vault::create(Some(path.clone()), "master pw", "", Kdf { m_kib: 1024, t: 1, p: 1 }).unwrap();
        v.data.items.push(Item { name: "SVN work".into(), folder: "Work".into(), username: "bob".into(), password: "p-work".into(), ..Item::new(Kind::Login) });
        v.save().unwrap();
        let run = |pw: &str, r: &str| {
            let args: Vec<String> = ["get", "--ref", r, "--password-stdin"].iter().map(|s| s.to_string()).collect();
            let mut out = Vec::new();
            super::credential(&args, &mut format!("{pw}\n").as_bytes(), &mut out, &path).map(|_| String::from_utf8(out).unwrap())
        };
        let j: serde_json::Value = serde_json::from_str(&run("master pw", "svn WORK").unwrap()).unwrap();
        assert_eq!((j["username"].as_str(), j["password"].as_str()), (Some("bob"), Some("p-work")));
        assert!(j["totp"].is_null());
        assert!(run("master pw", "work/svn work").is_ok());
        assert_eq!(run("nope", "SVN work").unwrap_err(), "Wrong master password");
        assert!(run("master pw", "missing").is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
