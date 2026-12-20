//! Persistent IMAP UID mapping. Proton message IDs (strings) are mapped to the
//! increasing integer UIDs IMAP expects, per folder and STABLE across reconnects, so
//! Thunderbird doesn't re-download messages over and over.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct FolderUids {
    /// Highest UID assigned in this folder.
    pub next: u32,
    /// ProtonMsgID → UID.
    pub map: HashMap<String, u32>,
    /// Stable UIDVALIDITY for the folder (assigned when first seen).
    pub uidvalidity: u32,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct UidStore {
    /// labelID → folder UID state.
    pub folders: HashMap<String, FolderUids>,
    /// Where `save` writes; `None` keeps the map in memory only (demo mode, tests).
    #[serde(skip)]
    path: Option<std::path::PathBuf>,
}

fn config_dir() -> Option<std::path::PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "thunderbridge")?;
    let dir = dirs.config_dir().to_path_buf();
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// The map's file name for an account: `uidmap-<user>.json`, with anything that is not
/// safe in a file name replaced.
fn file_name(user: &str) -> String {
    let safe: String = user
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '@' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("uidmap-{}.json", safe.trim_start_matches('.'))
}

/// The single map file of releases that served one account.
const LEGACY: &str = "uidmap.json";

impl UidStore {
    /// Loads an account's persistent map from the config directory. With `claim_legacy`
    /// (one account is served), an old single `uidmap.json` becomes this account's map,
    /// so the mail client keeps its cache across the upgrade.
    pub fn load_for(user: &str, claim_legacy: bool) -> Self {
        match config_dir() {
            Some(dir) => Self::load_in(&dir, user, claim_legacy),
            None => Self::default(),
        }
    }

    fn load_in(dir: &std::path::Path, user: &str, claim_legacy: bool) -> Self {
        let p = dir.join(file_name(user));
        let legacy = dir.join(LEGACY);
        if claim_legacy && !p.exists() && legacy.exists() {
            let _ = std::fs::rename(&legacy, &p);
        }
        let mut store: Self = match std::fs::read_to_string(&p) {
            Ok(s) if !s.trim().is_empty() => serde_json::from_str(&s).unwrap_or_default(),
            _ => Self::default(),
        };
        store.path = Some(p);
        store
    }

    /// A map that is never written to disk.
    pub fn in_memory() -> Self {
        Self::default()
    }

    pub fn save(&self) {
        if let Some(p) = &self.path
            && let Ok(s) = serde_json::to_string(self)
        {
            let _ = crate::store::write_private(p, s.as_bytes());
        }
    }

    /// Returns a folder's UIDVALIDITY (deterministically assigned on first call).
    pub fn uidvalidity(&mut self, label: &str) -> u32 {
        let f = self.folders.entry(label.to_string()).or_default();
        if f.uidvalidity == 0 {
            f.uidvalidity = fnv1a(label).max(1);
        }
        f.uidvalidity
    }

    /// Persistent UID for a ProtonMsgID; assigns a new (increasing) one if absent.
    pub fn uid_for(&mut self, label: &str, msg_id: &str) -> u32 {
        let f = self.folders.entry(label.to_string()).or_default();
        if f.uidvalidity == 0 {
            f.uidvalidity = fnv1a(label).max(1);
        }
        if let Some(u) = f.map.get(msg_id) {
            return *u;
        }
        f.next += 1;
        let u = f.next;
        f.map.insert(msg_id.to_string(), u);
        u
    }

    /// Drops a message's UID in a folder (it left the folder). If it comes back, it gets
    /// a new, higher UID, as IMAP requires for messages that appear in a mailbox.
    pub fn forget(&mut self, label: &str, msg_id: &str) {
        if let Some(f) = self.folders.get_mut(label) {
            f.map.remove(msg_id);
        }
    }

    pub fn uidnext(&self, label: &str) -> u32 {
        self.folders.get(label).map(|f| f.next + 1).unwrap_or(1)
    }
}

fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uids_are_stable_and_increasing() {
        let mut s = UidStore::in_memory();
        assert_eq!(s.uidnext("0"), 1);
        let a = s.uid_for("0", "msg-a");
        let b = s.uid_for("0", "msg-b");
        assert_eq!((a, b), (1, 2));
        assert_eq!(s.uid_for("0", "msg-a"), 1, "same message keeps its UID");
        assert_eq!(s.uidnext("0"), 3);
    }

    #[test]
    fn folders_are_independent() {
        let mut s = UidStore::in_memory();
        s.uid_for("0", "x");
        assert_eq!(s.uid_for("7", "x"), 1);
        assert_ne!(s.uidvalidity("0"), s.uidvalidity("7"));
        assert_eq!(s.uidvalidity("0"), s.uidvalidity("0"));
        assert_ne!(s.uidvalidity("0"), 0);
    }

    #[test]
    fn a_returning_message_gets_a_new_uid() {
        let mut s = UidStore::in_memory();
        assert_eq!(s.uid_for("0", "x"), 1);
        s.forget("0", "x");
        assert_eq!(s.uid_for("0", "x"), 2);
    }

    #[test]
    fn round_trips_through_json() {
        let mut s = UidStore::in_memory();
        s.uid_for("0", "x");
        let json = serde_json::to_string(&s).unwrap();
        let mut back: UidStore = serde_json::from_str(&json).unwrap();
        assert_eq!(back.uid_for("0", "x"), 1);
        assert_eq!(back.uid_for("0", "y"), 2);
    }

    #[test]
    fn per_account_files_and_legacy_claim() {
        let dir = std::env::temp_dir().join(format!("tb-uidmap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut old = UidStore {
            path: Some(dir.join(LEGACY)),
            ..Default::default()
        };
        let uid = old.uid_for("0", "m1");
        old.save();

        // Serving several accounts: nobody claims the old file.
        let other = UidStore::load_in(&dir, "bob", false);
        assert!(other.folders.is_empty());
        assert!(dir.join(LEGACY).exists());

        // Serving one account: it takes the old map over.
        let mut mine = UidStore::load_in(&dir, "Alice@Proton.me", true);
        assert_eq!(mine.uid_for("0", "m1"), uid);
        assert!(!dir.join(LEGACY).exists());
        assert!(dir.join("uidmap-alice@proton.me.json").exists());
        assert_eq!(file_name("../x y"), "uidmap-_x_y.json");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
