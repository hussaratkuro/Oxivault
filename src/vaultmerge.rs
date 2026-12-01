//! Merging the vault's items with the phone's copy (Oxidroid). The same file is
//! `vaultmerge.rs` in Oxidroid, where its tests run it against a simulated
//! phone; keep the two identical.
//!
//! A three-way merge by item id. `base` holds each item's `updated` from when
//! the two sides last agreed, so only equality of those times counts and the
//! phone's clock may be off. An item changed on one side takes that side's
//! version; changed on both, both are kept, the other side's as a copy named
//! after it; deleted on one side and untouched on the other, it goes.

use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

fn id(v: &Value) -> String {
    v["id"].as_str().unwrap_or_default().to_string()
}

fn updated(v: &Value) -> i64 {
    v["updated"].as_i64().unwrap_or(0)
}

/// Merges `theirs` into `mine`; returns how many items conflicted.
pub fn merge(mine: &mut Vec<Value>, theirs: Vec<Value>, base: &mut BTreeMap<String, i64>, them: &str, new_id: impl Fn() -> String) -> usize {
    let mut conflicts = 0;
    let at: HashMap<String, usize> = mine.iter().enumerate().map(|(i, v)| (id(v), i)).collect();
    let theirs_ids: std::collections::HashSet<String> = theirs.iter().map(id).collect();
    let mut gone = vec![];
    let mut added = vec![];
    for t in theirs {
        let k = id(&t);
        if k.is_empty() {
            continue;
        }
        let b = base.get(&k).copied();
        match at.get(&k) {
            Some(&i) if mine[i] == t => {}
            Some(&i) if b == Some(updated(&mine[i])) => mine[i] = t,
            Some(_) if b == Some(updated(&t)) => {}
            Some(_) => {
                conflicts += 1;
                let mut copy = t;
                copy["id"] = new_id().into();
                let name = copy["name"].as_str().unwrap_or_default().to_string();
                copy["name"] = format!("{name} ({them})").into();
                added.push(copy);
            }
            // Deleted here; it stays deleted unless they changed it since.
            None if b == Some(updated(&t)) => {}
            None => added.push(t),
        }
    }
    for (i, m) in mine.iter().enumerate() {
        let k = id(m);
        // Gone there and untouched here.
        if !theirs_ids.contains(&k) && base.get(&k) == Some(&updated(m)) {
            gone.push(i);
        }
    }
    for i in gone.into_iter().rev() {
        mine.remove(i);
    }
    mine.extend(added);
    *base = mine.iter().map(|v| (id(v), updated(v))).collect();
    conflicts
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn item(id: &str, name: &str, updated: i64) -> Value {
        json!({ "id": id, "name": name, "updated": updated })
    }

    #[test]
    fn both_sides_edits_merge_and_conflicts_keep_both() {
        let start = vec![item("a", "Mail", 1), item("b", "Bank", 1), item("c", "Forum", 1), item("d", "Old", 1)];
        let mut base: BTreeMap<String, i64> = start.iter().map(|v| (id(v), 1)).collect();
        let mut pc = start.clone();
        let mut phone = start;
        // Here: Mail changed, Old deleted, New added. There: Bank changed, Forum changed on both.
        pc[0] = item("a", "Mail (work)", 5);
        pc[2] = item("c", "Forum here", 6);
        pc.remove(3);
        pc.push(item("e", "New", 7));
        phone[1] = item("b", "Bank there", 900);
        phone[2] = item("c", "Forum there", 901);
        phone.push(item("f", "From the phone", 902));
        let n = merge(&mut pc, phone, &mut base, "phone", || "copy".into());
        assert_eq!(n, 1);
        let names: Vec<&str> = pc.iter().map(|v| v["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["Mail (work)", "Bank there", "Forum here", "New", "Forum there (phone)", "From the phone"]);
        assert_eq!(base.get("copy"), Some(&901));
        // Merging the same again changes nothing.
        let again = pc.clone();
        assert_eq!(merge(&mut pc, again.clone(), &mut base, "phone", || unreachable!()), 0);
        assert_eq!(pc, again);
        // Deleted there, untouched here: gone; changed here meanwhile: kept.
        let mut there = pc.clone();
        there.retain(|v| v["id"] != "a" && v["id"] != "b");
        pc[1] = item("b", "Bank again", 1000);
        merge(&mut pc, there, &mut base, "phone", || unreachable!());
        assert!(pc.iter().all(|v| v["id"] != "a") && pc.iter().any(|v| v["name"] == "Bank again"));
    }
}
