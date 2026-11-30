//! `keys.json`: what privd records about a repository's keys (ipc.md section 2.3, decisions 38,
//! 46, 47 and 53 to 59).
//!
//! `<state dir>/backup/<desktop id>/keys.json` (root, 0600, atomic, unknown fields refused) holds
//! the host key's id, the **history** of the recovery keys privd issued (who first read each box,
//! whether the owner confirmed it, whether it was removed), the orphan and unknown key ids and
//! `repository_missing`. It describes the repository, which outlives the desktop, so
//! `DestroyDesktop` leaves it (ipc.md section 35); only an uninstall removes it.
//!
//! Every read-modify-write takes the desktop's mutex in [`KeysStore`] and writes atomically, so no
//! update is lost; reads (the precheck of admission, status) need no lock because the file is
//! replaced by `rename`. A record that exists and does not parse is [`RecordError::Corrupt`], never
//! reset.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::clock::Monotonic;
use super::slot::{BackupDirs, FORMAT, RecordError, hex, parse_hex16, parse_hex32, read_strict};

/// Who first read a recovery key's box through `GetRecoveryKeyBox`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoxReadBy {
    /// Nobody yet.
    None,
    /// The Gateway role.
    Gateway,
    /// The Admin role (the CLI printed the key).
    Admin,
}

/// One recovery key privd issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryKeyEntry {
    /// The rustic key id, 64 lower-case hex digits.
    pub rustic_key_id: String,
    /// When privd issued it, Unix seconds.
    pub issued_unix: u64,
    /// The `GenerateRecoveryKey` job, 32 hex digits.
    pub job_id: String,
    /// Who first read the box.
    pub box_read_by: BoxReadBy,
    /// `ConfirmRecoveryKey` proved that the owner re-typed it.
    pub confirmed: bool,
    /// A `KEYS` job removed it from the repository.
    pub removed: bool,
}

/// `keys.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysRecord {
    /// Always [`FORMAT`].
    pub format: u32,
    /// The key id of the host's backup key; never removed.
    pub host_key_id: String,
    /// When the repository was created (or adopted), Unix seconds.
    pub initialized_unix: u64,
    /// The history of every recovery key issued, newest last.
    pub recovery_keys: Vec<RecoveryKeyEntry>,
    /// Keys a failed job added that were never delivered.
    pub orphan_key_ids: Vec<String>,
    /// Keys found in an adopted repository or by a listing; removed only by an Admin.
    pub unknown_key_ids: Vec<String>,
    /// privd confirmed that the repository is gone (ipc.md decision 56).
    pub repository_missing: bool,
}

/// What a reconciliation changed (decision 64).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Orphans and unknown ids forgotten, undelivered keys marked removed.
    pub gone: Vec<String>,
    /// Delivered, held or confirmed keys the listing leaves out: not changed, audited only.
    pub missing: Vec<String>,
    /// Keys recorded as removed that the listing shows again: now unknown ids.
    pub back: Vec<String>,
    /// Such keys that did not fit the bound of [`MAX_UNKNOWN`] (audited, not recorded).
    pub overflow: Vec<String>,
}

/// The most ids `unknown_key_ids` holds in all (decision 62).
pub const MAX_UNKNOWN: usize = 64;

/// Recovery keys by delivery (ipc.md section 2.3, decisions 59 and 62).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delivery {
    /// Live keys whose box was read by either role.
    pub delivered: usize,
    /// Live keys that are unread but whose box is still in the in-memory store.
    pub held: usize,
    /// Live keys that are unread and whose box is not in the in-memory store.
    pub undelivered: Vec<String>,
}

impl KeysRecord {
    /// A record for a repository whose host key is `host_key_id`, with no recovery key yet.
    pub fn new(host_key_id: &[u8; 32], now: u64) -> Self {
        Self {
            format: FORMAT,
            host_key_id: hex(host_key_id),
            initialized_unix: now,
            recovery_keys: Vec::new(),
            orphan_key_ids: Vec::new(),
            unknown_key_ids: Vec::new(),
            repository_missing: false,
        }
    }

    fn well_formed(&self) -> bool {
        let id = |s: &String| parse_hex32(s).is_some();
        self.format == FORMAT
            && id(&self.host_key_id)
            && self
                .recovery_keys
                .iter()
                .all(|k| id(&k.rustic_key_id) && parse_hex16(&k.job_id).is_some())
            && self.orphan_key_ids.iter().all(id)
            && self.unknown_key_ids.iter().all(id)
    }

    /// The host key's id as bytes.
    pub fn host_key(&self) -> Option<[u8; 32]> {
        parse_hex32(&self.host_key_id)
    }

    /// The live recovery keys, oldest first.
    pub fn live(&self) -> impl Iterator<Item = &RecoveryKeyEntry> {
        self.recovery_keys.iter().filter(|k| !k.removed)
    }

    /// Whether a live key was read by either role: backups may run (decision 46).
    pub fn has_delivered(&self) -> bool {
        self.live().any(|k| k.box_read_by != BoxReadBy::None)
    }

    /// Whether a live key is confirmed (`recovery_unconfirmed` is the opposite, decision 57).
    pub fn has_confirmed(&self) -> bool {
        self.live().any(|k| k.confirmed)
    }

    /// Delivered and undelivered live keys; `box_is_held` says whether the in-memory store still
    /// holds the box of a job.
    pub fn delivery(&self, box_is_held: &dyn Fn(&str) -> bool) -> Delivery {
        let mut d = Delivery::default();
        for k in self.live() {
            if k.box_read_by != BoxReadBy::None {
                d.delivered += 1;
            } else if box_is_held(&k.job_id) {
                d.held += 1;
            } else {
                d.undelivered.push(k.rustic_key_id.clone());
            }
        }
        d
    }

    /// What a Gateway call is counted against (decision 62): the live keys that are not
    /// undelivered, and the ids a job cannot drain for it (orphans, undelivered keys and unknown
    /// ids together).
    pub fn gateway_counts(&self, d: &Delivery) -> (usize, usize) {
        (
            d.delivered + d.held,
            self.orphan_key_ids.len() + d.undelivered.len() + self.unknown_key_ids.len(),
        )
    }

    /// The ids the next `KEYS` job removes first: the orphans in recorded order, then the
    /// undelivered live keys in recorded order (decision 59).
    pub fn automatic_removals(&self, delivery: &Delivery) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for id in self.orphan_key_ids.iter().chain(&delivery.undelivered) {
            // The host key is never removable, whatever the record says.
            if *id != self.host_key_id && !out.contains(id) {
                out.push(id.clone());
            }
        }
        out
    }

    /// The entry of a job's key.
    pub fn entry_of_job(&self, job_id: &str) -> Option<&RecoveryKeyEntry> {
        self.recovery_keys.iter().find(|k| k.job_id == job_id)
    }

    /// Whether `id` is any key privd knows: the host key, a recovery key (live or not), an orphan
    /// or an unknown one.
    pub fn knows(&self, id: &str) -> bool {
        self.host_key_id == id
            || self.recovery_keys.iter().any(|k| k.rustic_key_id == id)
            || self.orphan_key_ids.iter().any(|k| k == id)
            || self.unknown_key_ids.iter().any(|k| k == id)
    }

    /// Records `id` as an orphan unless it is already known.
    pub fn add_orphan(&mut self, id: &str) {
        if !self.knows(id) {
            self.orphan_key_ids.push(id.to_owned());
        }
    }

    /// Records ids found by a listing as unknown (at most `room` of the ones nothing knows yet, and
    /// never more than [`MAX_UNKNOWN`] in all); returns how many were left out.
    pub fn add_unknown(&mut self, ids: &[String], room: usize) -> usize {
        let room = room.min(MAX_UNKNOWN.saturating_sub(self.unknown_key_ids.len()));
        let mut left_out = 0;
        let mut taken = 0;
        for id in ids {
            if self.knows(id) {
                continue;
            }
            if taken < room {
                self.unknown_key_ids.push(id.clone());
                taken += 1;
            } else {
                left_out += 1;
            }
        }
        left_out
    }

    /// The repository no longer has `id` (a job removed it, or it was never there): a recovery key
    /// is marked removed, an orphan or an unknown id is forgotten.
    pub fn mark_removed(&mut self, id: &str) {
        for k in &mut self.recovery_keys {
            if k.rustic_key_id == id {
                k.removed = true;
            }
        }
        self.orphan_key_ids.retain(|k| k != id);
        self.unknown_key_ids.retain(|k| k != id);
    }

    /// Reconciles the record with a complete listing `present` (decision 64). Only what the user
    /// cannot hold changes: orphans and unknown ids that are absent are forgotten, undelivered live
    /// keys (unread, box not held) that are absent are marked removed. A delivered, held or
    /// confirmed key that is absent only appears in [`Reconciled::missing`]. A key recorded as
    /// removed that is listed again comes back as an unknown id ([`Reconciled::back`]).
    pub fn reconcile(
        &mut self,
        present: &HashSet<String>,
        box_is_held: &dyn Fn(&str) -> bool,
    ) -> Reconciled {
        let mut out = Reconciled::default();
        for k in &mut self.recovery_keys {
            if k.removed || present.contains(&k.rustic_key_id) {
                continue;
            }
            if k.box_read_by == BoxReadBy::None && !k.confirmed && !box_is_held(&k.job_id) {
                k.removed = true;
                out.gone.push(k.rustic_key_id.clone());
            } else {
                out.missing.push(k.rustic_key_id.clone());
            }
        }
        for id in &self.orphan_key_ids {
            if !present.contains(id) {
                out.gone.push(id.clone());
            }
        }
        self.orphan_key_ids.retain(|id| present.contains(id));
        for id in &self.unknown_key_ids {
            if !present.contains(id) {
                out.gone.push(id.clone());
            }
        }
        self.unknown_key_ids.retain(|id| present.contains(id));
        let again: Vec<String> = self
            .recovery_keys
            .iter()
            .filter(|k| k.removed && present.contains(&k.rustic_key_id))
            .map(|k| k.rustic_key_id.clone())
            .collect();
        for id in again {
            if self.unknown_key_ids.contains(&id) {
                continue;
            }
            if self.unknown_key_ids.len() < MAX_UNKNOWN {
                self.unknown_key_ids.push(id.clone());
                out.back.push(id);
            } else {
                out.overflow.push(id);
            }
        }
        out
    }

    /// Turns the orphan `id` (a key a job added) into a recovery key entry, after its box was
    /// sealed.
    pub fn issue(&mut self, id: &str, job_id: &str, now: u64) {
        self.orphan_key_ids.retain(|k| k != id);
        self.recovery_keys.push(RecoveryKeyEntry {
            rustic_key_id: id.to_owned(),
            issued_unix: now,
            job_id: job_id.to_owned(),
            box_read_by: BoxReadBy::None,
            confirmed: false,
            removed: false,
        });
    }
}

/// Reads and updates the records of every desktop, one mutex per desktop.
pub struct KeysStore {
    dirs: BackupDirs,
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// The first `NO_REPOSITORY` report of a job, per desktop (in memory, decision 56).
    suspects: Mutex<HashSet<String>>,
    /// When `recovery_unconfirmed` was last audited, per desktop, on the monotonic clock (in
    /// memory, decisions 57 and 65).
    unconfirmed_alert: Mutex<HashMap<String, u64>>,
    mono: Arc<dyn Monotonic>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The alert of decision 57 is audited at most this often per desktop.
pub const UNCONFIRMED_ALERT_EVERY_S: u64 = 24 * 3600;

/// Test hook: make the directory sync after the rename fail (the `test-support` feature only).
#[cfg(any(test, feature = "test-support"))]
pub static SYNC_FAULT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Writes `bytes` to `path` atomically like `state::write_atomic`, except that a failure to sync the
/// directory **after** the rename is a warning: the new record is the record (decision 65 d).
fn write_keys(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no directory"))?;
    let tmp = dir.join("keys.json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    #[cfg(any(test, feature = "test-support"))]
    let injected = SYNC_FAULT.load(std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(any(test, feature = "test-support")))]
    let injected = false;
    let synced = if injected {
        Err(std::io::Error::other("injected directory sync failure"))
    } else {
        std::fs::File::open(dir).and_then(|d| d.sync_all())
    };
    if let Err(e) = synced {
        crate::privd::log::warn(&format!(
            "keys.json: the directory sync after the rename failed: {:?}",
            e.kind()
        ));
    }
    Ok(())
}

impl KeysStore {
    /// A store over the runner's directories.
    pub fn new(dirs: BackupDirs, mono: Arc<dyn Monotonic>) -> Self {
        Self {
            mono,
            dirs,
            locks: Mutex::new(HashMap::new()),
            suspects: Mutex::new(HashSet::new()),
            unconfirmed_alert: Mutex::new(HashMap::new()),
        }
    }

    /// `<desktop dir>/keys.json`.
    pub fn path(&self, desktop: &str) -> Result<PathBuf, RecordError> {
        self.dirs
            .desktop_dir(desktop)
            .map(|d| d.join("keys.json"))
            .map_err(|source| RecordError::Io {
                what: "keys.json",
                source,
            })
    }

    /// Reads the record; `None` when there is none. No lock: the file is replaced atomically.
    pub fn load(&self, desktop: &str) -> Result<Option<KeysRecord>, RecordError> {
        match read_strict::<KeysRecord>(&self.path(desktop)?, "keys.json")? {
            Some(r) if r.well_formed() => Ok(Some(r)),
            Some(_) => Err(RecordError::Corrupt("keys.json")),
            None => Ok(None),
        }
    }

    /// Writes the record atomically (the caller holds the mutex, or is the only writer).
    fn store(&self, desktop: &str, rec: &KeysRecord) -> Result<(), RecordError> {
        self.dirs
            .ensure_desktop_dir(desktop)
            .map_err(|source| RecordError::Io {
                what: "keys.json",
                source,
            })?;
        let bytes = serde_json::to_vec(rec).map_err(|_| RecordError::Corrupt("keys.json"))?;
        write_keys(&self.path(desktop)?, &bytes).map_err(|source| RecordError::Io {
            what: "keys.json",
            source,
        })
    }

    /// Runs `f` on the record under the desktop's mutex and writes the result when it changed. `f`
    /// sees `None` when there is no record and may create one. An unreadable record is an error
    /// and is never reset. The mutex is a `std` one and is not held across an `.await`.
    pub fn update<R>(
        &self,
        desktop: &str,
        f: impl FnOnce(&mut Option<KeysRecord>) -> R,
    ) -> Result<R, RecordError> {
        let m = lock(&self.locks)
            .entry(desktop.to_owned())
            .or_default()
            .clone();
        let _g = lock(&m);
        let before = self.load(desktop)?;
        let mut after = before.clone();
        let r = f(&mut after);
        if after != before
            && let Some(rec) = &after
        {
            self.store(desktop, rec)?;
        }
        Ok(r)
    }

    /// Notes a `NO_REPOSITORY` report of a job (decision 56). Returns `true` when it is the
    /// **second** one for the desktop (the first was remembered): the caller then sets
    /// `repository_missing`.
    pub fn note_no_repository(&self, desktop: &str) -> bool {
        !lock(&self.suspects).insert(desktop.to_owned())
    }

    /// Forgets a remembered first report (a job that found the repository).
    pub fn clear_suspect(&self, desktop: &str) {
        lock(&self.suspects).remove(desktop);
    }

    /// Whether the alert of decision 57 is due for `desktop` on the monotonic clock; if so it is
    /// recorded as sent.
    pub fn unconfirmed_alert_due(&self, desktop: &str) -> bool {
        let now = self.mono.now_ms();
        let mut m = lock(&self.unconfirmed_alert);
        match m.get(desktop) {
            Some(t) if now.saturating_sub(*t) < UNCONFIRMED_ALERT_EVERY_S * 1000 => false,
            _ => {
                m.insert(desktop.to_owned(), now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs() -> (tempfile::TempDir, KeysStore) {
        let t = tempfile::tempdir().unwrap();
        let d = BackupDirs::new(t.path());
        d.ensure_desktop_dir("main").unwrap();
        (
            t,
            KeysStore::new(d, Arc::new(crate::privd::backup::clock::ManualMono::new())),
        )
    }

    fn id(n: u8) -> String {
        hex(&[n; 32])
    }

    #[test]
    fn a_record_round_trips_and_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let (_t, s) = dirs();
        assert!(s.load("main").unwrap().is_none());
        s.update("main", |r| {
            let mut rec = KeysRecord::new(&[1; 32], 100);
            rec.issue(&id(2), &hex(&[7; 16]), 101);
            rec.add_orphan(&id(3));
            rec.unknown_key_ids.push(id(4));
            *r = Some(rec);
        })
        .unwrap();
        let got = s.load("main").unwrap().unwrap();
        assert_eq!(got.host_key(), Some([1; 32]));
        assert_eq!(got.recovery_keys.len(), 1);
        assert_eq!(got.recovery_keys[0].box_read_by, BoxReadBy::None);
        assert_eq!(got.orphan_key_ids, vec![id(3)]);
        assert_eq!(got.unknown_key_ids, vec![id(4)]);
        let mode = std::fs::metadata(s.path("main").unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // The text of the format of ipc.md 2.3.
        let text = std::fs::read_to_string(s.path("main").unwrap()).unwrap();
        for field in [
            "\"format\":1",
            "\"host_key_id\"",
            "\"initialized_unix\":100",
            "\"recovery_keys\"",
            "\"box_read_by\":\"none\"",
            "\"confirmed\":false",
            "\"removed\":false",
            "\"orphan_key_ids\"",
            "\"unknown_key_ids\"",
            "\"repository_missing\":false",
        ] {
            assert!(text.contains(field), "{field} in {text}");
        }
    }

    #[test]
    fn unknown_fields_a_bad_id_and_a_bad_format_are_refused_and_left_alone() {
        let (_t, s) = dirs();
        let p = s.path("main").unwrap();
        let good = serde_json::to_value(KeysRecord::new(&[1; 32], 1)).unwrap();
        let cases: Vec<serde_json::Value> = {
            let mut v = Vec::new();
            let mut a = good.clone();
            a["surprise"] = true.into();
            v.push(a);
            let mut b = good.clone();
            b["host_key_id"] = "xyz".into();
            v.push(b);
            let mut c = good.clone();
            c["format"] = 2.into();
            v.push(c);
            let mut d = good.clone();
            d["orphan_key_ids"] = serde_json::json!([id(0xab).to_uppercase()]);
            v.push(d);
            let mut e = good.clone();
            e["recovery_keys"] = serde_json::json!([{
                "rustic_key_id": id(2), "issued_unix": 1, "job_id": hex(&[1;16]),
                "box_read_by": "nobody", "confirmed": false, "removed": false}]);
            v.push(e);
            let mut f = good.clone();
            f["recovery_keys"] = serde_json::json!([{
                "rustic_key_id": id(2), "issued_unix": 1, "job_id": hex(&[1;16]),
                "box_read_by": "none", "confirmed": false, "removed": false, "extra": 1}]);
            v.push(f);
            v
        };
        for case in cases {
            let text = serde_json::to_vec(&case).unwrap();
            std::fs::write(&p, &text).unwrap();
            assert!(
                matches!(s.load("main"), Err(RecordError::Corrupt(_))),
                "{case}"
            );
            // An update does not reset it either.
            assert!(s.update("main", |r| *r = None).is_err());
            assert_eq!(std::fs::read(&p).unwrap(), text, "left as it was");
        }
        // A symlink is not a record.
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", &p).unwrap();
        assert!(s.load("main").is_err());
    }

    #[test]
    fn delivery_counts_reads_and_the_boxes_still_held() {
        let mut r = KeysRecord::new(&[1; 32], 1);
        let jobs: Vec<String> = (1..=4).map(|n| hex(&[n; 16])).collect();
        for (i, j) in jobs.iter().enumerate() {
            r.issue(&id(10 + i as u8), j, 5);
        }
        r.recovery_keys[0].box_read_by = BoxReadBy::Gateway;
        r.recovery_keys[1].removed = true;
        // key 2 (job 3) is unread and its box is held; key 3 (job 4) is unread and not held.
        let held = |j: &str| j == jobs[2];
        let d = r.delivery(&held);
        assert_eq!(d.delivered, 1);
        assert_eq!(d.undelivered, vec![id(13)]);
        assert!(r.has_delivered());
        assert!(!r.has_confirmed());
        r.add_orphan(&id(50));
        r.add_orphan(&id(13));
        assert_eq!(
            r.orphan_key_ids,
            vec![id(50)],
            "a known id is not an orphan"
        );
        assert_eq!(r.automatic_removals(&d), vec![id(50), id(13)]);
        // Removing forgets orphans and unknowns and marks the recovery keys.
        r.unknown_key_ids.push(id(60));
        for x in [id(50), id(60), id(10)] {
            r.mark_removed(&x);
        }
        assert!(r.orphan_key_ids.is_empty() && r.unknown_key_ids.is_empty());
        assert!(r.recovery_keys[0].removed);
        assert!(!r.has_delivered(), "the only read key was removed");
    }

    #[test]
    fn discovery_takes_at_most_the_room_and_counts_the_rest() {
        let mut r = KeysRecord::new(&[1; 32], 1);
        r.issue(&id(2), &hex(&[1; 16]), 1);
        let found: Vec<String> = (1..=20).map(id).collect();
        // 1 is the host key and 2 a recovery key: known, so not recorded.
        let left_out = r.add_unknown(&found, 16);
        assert_eq!(r.unknown_key_ids.len(), 16);
        assert_eq!(left_out, 2);
        assert!(!r.unknown_key_ids.contains(&id(1)) && !r.unknown_key_ids.contains(&id(2)));
    }

    #[test]
    fn the_second_no_repository_report_and_the_daily_alert() {
        let (_t, s) = dirs();
        assert!(
            !s.note_no_repository("main"),
            "the first report latches nothing"
        );
        assert!(s.note_no_repository("main"), "the second does");
        s.clear_suspect("main");
        assert!(!s.note_no_repository("main"));
    }

    #[test]
    fn the_daily_alert_runs_on_the_monotonic_clock() {
        let t = tempfile::tempdir().unwrap();
        let mono = Arc::new(crate::privd::backup::clock::ManualMono::new());
        let s = KeysStore::new(BackupDirs::new(t.path()), mono.clone());
        assert!(s.unconfirmed_alert_due("main"));
        mono.advance_secs(UNCONFIRMED_ALERT_EVERY_S - 1);
        assert!(!s.unconfirmed_alert_due("main"));
        mono.advance_secs(1);
        assert!(s.unconfirmed_alert_due("main"));
        assert!(s.unconfirmed_alert_due("other"), "per desktop");
    }

    #[test]
    fn the_host_key_is_never_on_an_automatic_list() {
        let mut r = KeysRecord::new(&[1; 32], 1);
        r.orphan_key_ids = vec![id(1), id(9)];
        let d = r.delivery(&|_| false);
        assert_eq!(r.automatic_removals(&d), vec![id(9)]);
    }

    #[test]
    fn a_complete_listing_changes_only_what_the_user_cannot_hold() {
        let mut r = KeysRecord::new(&[1; 32], 1);
        for (n, job) in [(2u8, 1u8), (3, 2), (4, 3), (5, 4)] {
            r.issue(&id(n), &hex(&[job; 16]), 1);
        }
        r.recovery_keys[1].box_read_by = BoxReadBy::Gateway; // key 3: delivered
        r.recovery_keys[2].confirmed = true; // key 4: confirmed
        r.orphan_key_ids = vec![id(6), id(7)];
        r.unknown_key_ids = vec![id(8), id(9)];
        // Keys 2 (undelivered, no box held), 3 (delivered), 4 (confirmed) and 5 (held box) are all
        // missing; orphan 6 and unknown 8 are missing.
        let present: HashSet<String> = [id(1), id(7), id(9)].into_iter().collect();
        let held = |j: &str| j == hex(&[4; 16]);
        let out = r.reconcile(&present, &held);
        assert_eq!(out.gone, vec![id(2), id(6), id(8)]);
        assert_eq!(out.missing, vec![id(3), id(4), id(5)]);
        assert!(r.recovery_keys[0].removed, "the undelivered one");
        assert!(!r.recovery_keys[1].removed, "delivered stays");
        assert!(!r.recovery_keys[2].removed, "confirmed stays");
        assert!(!r.recovery_keys[3].removed, "held stays");
        assert_eq!(r.orphan_key_ids, vec![id(7)]);
        assert_eq!(r.unknown_key_ids, vec![id(9)]);
    }

    #[test]
    fn a_removed_key_listed_again_past_the_bound_is_reported_not_recorded() {
        let mut r = KeysRecord::new(&[1; 32], 1);
        r.issue(&id(2), &hex(&[1; 16]), 1);
        r.recovery_keys[0].removed = true;
        r.unknown_key_ids = (0..MAX_UNKNOWN as u8).map(|i| id(100 + i)).collect();
        let present: HashSet<String> = std::iter::once(id(2))
            .chain(r.unknown_key_ids.iter().cloned())
            .collect();
        let out = r.reconcile(&present, &|_| false);
        assert!(out.back.is_empty());
        assert_eq!(out.overflow, vec![id(2)]);
        assert_eq!(r.unknown_key_ids.len(), MAX_UNKNOWN);
    }

    #[test]
    fn a_removed_key_that_is_listed_again_comes_back_as_unknown() {
        let mut r = KeysRecord::new(&[1; 32], 1);
        r.issue(&id(2), &hex(&[1; 16]), 1);
        r.recovery_keys[0].removed = true;
        let present: HashSet<String> = [id(1), id(2)].into_iter().collect();
        let out = r.reconcile(&present, &|_| false);
        assert_eq!(out.back, vec![id(2)]);
        assert_eq!(r.unknown_key_ids, vec![id(2)]);
        assert!(r.recovery_keys[0].removed, "the history keeps it removed");
        // Once recorded as unknown it is not added again.
        assert!(r.reconcile(&present, &|_| false).back.is_empty());
    }

    #[test]
    fn unknown_ids_are_bounded_in_all_and_count_toward_the_gateway_limit() {
        let mut r = KeysRecord::new(&[1; 32], 1);
        let found: Vec<String> = (0..80u8).map(|i| id(100 + i)).collect();
        let mut left = 0;
        for chunk in found.chunks(16) {
            left += r.add_unknown(chunk, 16);
        }
        assert_eq!(r.unknown_key_ids.len(), MAX_UNKNOWN);
        assert_eq!(left, 80 - MAX_UNKNOWN);
        let d = r.delivery(&|_| false);
        assert_eq!(r.gateway_counts(&d), (0, MAX_UNKNOWN));
        // Held boxes count toward the first number, undelivered keys toward the second.
        r.issue(&id(2), &hex(&[1; 16]), 1);
        r.issue(&id(3), &hex(&[2; 16]), 1);
        let d = r.delivery(&|j| j == hex(&[1; 16]));
        assert_eq!(d.held, 1);
        assert_eq!(r.gateway_counts(&d), (1, MAX_UNKNOWN + 1));
    }

    #[test]
    fn a_failed_directory_sync_after_the_rename_is_a_warning_not_an_error() {
        /// Switches the fault off again when the test ends, even by a panic.
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                SYNC_FAULT.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        // The fault only turns an fsync into a warning, so another test that writes a record at
        // the same time (threads of one `cargo test` process) is not affected either way.
        SYNC_FAULT.store(true, std::sync::atomic::Ordering::SeqCst);
        let _reset = Reset;
        let (_t, s) = dirs();
        s.update("main", |r| *r = Some(KeysRecord::new(&[1; 32], 1)))
            .expect("the rename succeeded, so the write did");
        assert_eq!(s.load("main").unwrap().unwrap().host_key(), Some([1; 32]));
        assert!(!s.path("main").unwrap().with_extension("json.tmp").exists());
    }

    #[test]
    fn the_writes_of_one_desktop_do_not_lose_each_other() {
        let (_t, s) = dirs();
        let s = Arc::new(s);
        s.update("main", |r| *r = Some(KeysRecord::new(&[1; 32], 1)))
            .unwrap();
        let threads: Vec<_> = (0..8u8)
            .map(|n| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for k in 0..10u8 {
                        s.update("main", |r| {
                            r.as_mut()
                                .unwrap()
                                .orphan_key_ids
                                .push(hex(&[n * 16 + k + 1; 32]));
                        })
                        .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(s.load("main").unwrap().unwrap().orphan_key_ids.len(), 80);
    }
}
