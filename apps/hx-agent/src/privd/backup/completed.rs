//! privd's own record of the backups it completed, retention, and the `FORGET_PRUNE` spec builder
//! (ipc.md section 35 and section 36 decision 10).
//!
//! **Retention reads only from this record.** The repository is writable by anyone who holds a
//! repository key (a compromised `BACKUP` worker does), so a listing of it is not evidence: two
//! forged snapshots dated in the future would displace every real backup from the keep rules and
//! the floor. [`forget_list`] therefore takes the record and nothing else: a snapshot that privd
//! did not record is neither counted nor forgotten, and a lost record forgets nothing.

use std::path::Path;

use bytes::Bytes;
use hx_ipc::repo::pb;
use hx_ipc::repo::{ID_LEN, MAX_FORGET};
use serde::{Deserialize, Serialize};

use super::slot::{FORMAT, RecordError, hex, parse_hex16, parse_hex32};
use crate::privd::state::write_atomic;
use crate::privd::timefmt::civil;

/// One backup privd completed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedBackup {
    /// The snapshot's id, 64 lower-case hex digits.
    pub snapshot_id: String,
    /// The job that made it, 32 hex digits.
    pub job_id: String,
    /// privd's clock when the job's result was accepted, Unix seconds.
    pub time_unix: u64,
    /// `files_new` of the job.
    pub files_new: u64,
    /// `files_changed`.
    pub files_changed: u64,
    /// `files_unmodified`.
    pub files_unmodified: u64,
    /// `bytes_processed`.
    pub bytes_processed: u64,
    /// `bytes_added`.
    pub bytes_added: u64,
    /// `entries_unreadable`: reported as a warning count, the backup is a success.
    pub warnings: u64,
}

impl CompletedBackup {
    /// The snapshot id as bytes, if the entry is well formed.
    pub fn id(&self) -> Option<[u8; ID_LEN]> {
        parse_hex32(&self.snapshot_id)
    }
}

/// `completed.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedRecord {
    /// Always [`FORMAT`].
    pub format: u32,
    /// The backups, oldest first by the order they were added.
    pub backups: Vec<CompletedBackup>,
}

impl Default for CompletedRecord {
    fn default() -> Self {
        Self {
            format: FORMAT,
            backups: Vec::new(),
        }
    }
}

impl CompletedRecord {
    /// Reads `completed.json`; none yet is an empty record, a file that does not parse (or has
    /// an entry that is not well formed) is [`RecordError::Corrupt`] and is left alone.
    pub fn load(path: &Path) -> Result<Self, RecordError> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(RecordError::Io {
                    what: "completed.json",
                    source,
                });
            }
        };
        let r: Self =
            serde_json::from_slice(&bytes).map_err(|_| RecordError::Corrupt("completed.json"))?;
        if r.format != FORMAT
            || r.backups.len() > MAX_FORGET
            || r.backups
                .iter()
                .any(|b| b.id().is_none() || parse_hex16(&b.job_id).is_none())
        {
            return Err(RecordError::Corrupt("completed.json"));
        }
        Ok(r)
    }

    /// Writes it atomically (0600).
    pub fn store(&self, path: &Path) -> Result<(), RecordError> {
        let bytes = serde_json::to_vec(self).map_err(|_| RecordError::Corrupt("completed.json"))?;
        write_atomic(path, &bytes, 0o600).map_err(|source| RecordError::Io {
            what: "completed.json",
            source,
        })
    }

    /// Adds a backup. At most 4 096 entries: past that the oldest *record* is dropped (the
    /// snapshot stays in the repository and is never forgotten: unrecorded means untouchable).
    /// Returns whether the entry was added (`false` for a snapshot that is already recorded).
    pub fn add(&mut self, entry: CompletedBackup) -> bool {
        if self
            .backups
            .iter()
            .any(|b| b.snapshot_id == entry.snapshot_id)
        {
            return false;
        }
        self.backups.push(entry);
        while self.backups.len() > MAX_FORGET {
            self.backups.remove(0);
        }
        true
    }

    /// Removes the entries named by `ids` (after a `FORGET_PRUNE` that named them succeeded).
    pub fn remove(&mut self, ids: &[[u8; ID_LEN]]) {
        self.backups
            .retain(|b| !b.id().is_some_and(|id| ids.contains(&id)));
    }

    /// Whether `id` is recorded.
    pub fn contains(&self, id: &[u8; ID_LEN]) -> bool {
        self.backups.iter().any(|b| b.id().as_ref() == Some(id))
    }
}

/// An entry built from an accepted `JobResult` of a `BACKUP`.
pub fn entry_from_result(
    job_id: &str,
    now_unix: u64,
    r: &pb::JobResult,
) -> Option<CompletedBackup> {
    if r.snapshot_id.len() != ID_LEN {
        return None;
    }
    Some(CompletedBackup {
        snapshot_id: hex(&r.snapshot_id),
        job_id: job_id.to_string(),
        time_unix: now_unix,
        files_new: r.files_new,
        files_changed: r.files_changed,
        files_unmodified: r.files_unmodified,
        bytes_processed: r.bytes_processed,
        bytes_added: r.bytes_added,
        warnings: r.entries_unreadable,
    })
}

/// The least the quota check expects a backup to add: 64 MiB (ipc.md section 29).
pub const QUOTA_MIN_ESTIMATE: u64 = 64 << 20;

/// How many of the newest backups the quota estimate looks at.
const QUOTA_LOOKBACK: usize = 7;

/// The estimate of the new data of the next backup, bytes (ipc.md section 29, "The quota check";
/// architecture section 9.7).
///
/// With backups recorded: twice the largest `bytes_added` of the newest 7 (by time, ties by the
/// order they were added), at least 64 MiB. Without any, or with `rec` `None` (a record that
/// cannot be read): half the desktop's used disk, 64 MiB when that is unknown. `bytes_added` is
/// the worker's own report, so a record-based estimate is never more than the used disk (at least
/// 64 MiB) when that is known: a backup cannot add more than the disk holds, and a worker that
/// reports a huge figure cannot make later backups `QUOTA_SHORT` beyond what the disk holds.
/// The bound is the used disk when it is known and above 0, else `root_size` (the desktop's root
/// disk size) when it has one, else none: the recording of `bytes_added` is clamped to the bytes
/// privd relayed (the runner), which holds anyway. Saturating throughout: a hostile figure cannot
/// wrap.
pub fn quota_estimate(
    rec: Option<&CompletedRecord>,
    disk_used: Option<u64>,
    root_size: Option<u64>,
) -> u64 {
    let disk_used = disk_used.filter(|d| *d > 0);
    let bound = disk_used.or(root_size.filter(|d| *d > 0));
    match rec.filter(|r| !r.backups.is_empty()) {
        Some(r) => {
            let mut order: Vec<usize> = (0..r.backups.len()).collect();
            order.sort_by(|a, b| {
                r.backups[*b]
                    .time_unix
                    .cmp(&r.backups[*a].time_unix)
                    .then(b.cmp(a))
            });
            let largest = order
                .into_iter()
                .take(QUOTA_LOOKBACK)
                .map(|i| r.backups[i].bytes_added)
                .max()
                .unwrap_or(0);
            let est = largest.saturating_mul(2).max(QUOTA_MIN_ESTIMATE);
            match bound {
                Some(d) => est.min(d.max(QUOTA_MIN_ESTIMATE)),
                None => est,
            }
        }
        None => disk_used.map_or(QUOTA_MIN_ESTIMATE, |d| d / 2),
    }
}

/// The retention rules (architecture section 9.7). Each count keeps the newest backup of each of
/// the most recent buckets that have one. **No rule counts backups**: a burst of backups (a
/// compromised caller running many `BackupRun`s) fills one bucket only (ipc.md section 36,
/// decision 26). Buckets are aligned to the UTC epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// The newest backup of each of the latest N windows of `window_secs` seconds.
    pub windows: usize,
    /// The length of a window of the `windows` rule.
    pub window_secs: u64,
    /// One per UTC day for N days.
    pub daily: usize,
    /// One per ISO week (Monday first) for N weeks.
    pub weekly: usize,
    /// One per UTC month for N months.
    pub monthly: usize,
}

impl Retention {
    /// A backup every 12 h: the latest 14, 4 weekly and 6 monthly.
    pub const EVERY_12H: Self = Self {
        windows: 14,
        window_secs: 43_200,
        daily: 0,
        weekly: 4,
        monthly: 6,
    };
    /// A backup every 24 h: 7 daily, 4 weekly and 6 monthly.
    pub const EVERY_24H: Self = Self {
        windows: 0,
        window_secs: 86_400,
        daily: 7,
        weekly: 4,
        monthly: 6,
    };
}

/// The backups that are always kept: the two newest recorded ones (architecture section 9.7).
pub const FLOOR: usize = 2;

/// Which recorded backups to forget: every recorded entry kept by neither the floor of the two
/// newest nor any retention rule, oldest first. **Only recorded entries are ever returned.**
pub fn forget_list(record: &CompletedRecord, retention: &Retention) -> Vec<[u8; ID_LEN]> {
    // Newest first; the order they were added breaks ties between equal times.
    let mut order: Vec<usize> = (0..record.backups.len()).collect();
    order.sort_by(|a, b| {
        record.backups[*b]
            .time_unix
            .cmp(&record.backups[*a].time_unix)
            .then(b.cmp(a))
    });
    let mut keep = vec![false; record.backups.len()];
    for i in order.iter().take(FLOOR) {
        keep[*i] = true;
    }
    let secs = retention.window_secs.max(1);
    let window_key = move |t: u64| t / secs;
    let buckets: [(usize, &dyn Fn(u64) -> u64); 4] = [
        (retention.windows, &window_key),
        (retention.daily, &|t| t / 86_400),
        (retention.weekly, &|t| (t / 86_400 + 3) / 7),
        (retention.monthly, &|t| {
            let (y, m, ..) = civil(t);
            u64::try_from(y).unwrap_or(0) * 12 + u64::from(m)
        }),
    ];
    for (n, key_of) in buckets {
        let mut seen: Vec<u64> = Vec::new();
        for i in &order {
            if seen.len() >= n {
                break;
            }
            let key = key_of(record.backups[*i].time_unix);
            if !seen.contains(&key) {
                seen.push(key);
                keep[*i] = true;
            }
        }
    }
    order
        .iter()
        .rev()
        .filter(|i| !keep[**i])
        .filter_map(|i| record.backups[*i].id())
        .collect()
}

/// The most ids one `FORGET_PRUNE` names, so that its `Job` fits the 64 KiB frame (ipc.md
/// section 26): the oldest go first and a later prune takes the rest.
pub const MAX_FORGET_PER_JOB: usize = 1_800;

/// The `FORGET_PRUNE` spec of ipc.md section 28, with `forget` taken from the record only.
pub fn forget_prune_spec(record: &CompletedRecord, retention: &Retention) -> pb::ForgetPruneSpec {
    pb::ForgetPruneSpec {
        forget: forget_list(record, retention)
            .into_iter()
            .take(MAX_FORGET_PER_JOB)
            .map(|id| Bytes::copy_from_slice(&id))
            .collect(),
        instant: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    // 2026-11-02 00:00:00 UTC, a Monday.
    const MONDAY: u64 = 1_793_577_600;

    fn id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn entry(n: u8, t: u64) -> CompletedBackup {
        CompletedBackup {
            snapshot_id: hex(&id(n)),
            job_id: "0".repeat(32),
            time_unix: t,
            files_new: 1,
            files_changed: 2,
            files_unmodified: 3,
            bytes_processed: 4,
            bytes_added: 5,
            warnings: 0,
        }
    }

    fn record(entries: &[(u8, u64)]) -> CompletedRecord {
        let mut r = CompletedRecord::default();
        for (n, t) in entries {
            r.add(entry(*n, *t));
        }
        r
    }

    #[test]
    fn the_floor_keeps_the_two_newest_whatever_the_rules_say() {
        let none = Retention {
            windows: 0,
            window_secs: 43_200,
            daily: 0,
            weekly: 0,
            monthly: 0,
        };
        let r = record(&[(1, 100), (2, 200), (3, 300), (4, 400)]);
        assert_eq!(forget_list(&r, &none), [id(1), id(2)]);
        let r = record(&[(1, 100), (2, 200)]);
        assert!(forget_list(&r, &none).is_empty());
        assert!(forget_list(&CompletedRecord::default(), &none).is_empty());
    }

    #[test]
    fn keep_last_and_the_buckets_keep_the_newest_of_each() {
        // Two backups a day for 10 days: ids 1..=20, oldest first.
        let r = record(
            &(0..20)
                .map(|i| (i as u8 + 1, MONDAY + (i / 2) * DAY + (i % 2) * 43_200))
                .collect::<Vec<_>>(),
        );
        let forget = forget_list(
            &r,
            &Retention {
                windows: 0,
                window_secs: 43_200,
                daily: 3,
                weekly: 0,
                monthly: 0,
            },
        );
        // Kept: the newest of each of the last 3 days (ids 20, 18, 16) and the floor (20, 19).
        let kept: Vec<u8> = (1..=20).filter(|n| !forget.contains(&id(*n))).collect();
        assert_eq!(kept, [16, 18, 19, 20]);
    }

    #[test]
    fn weekly_buckets_start_on_monday_and_monthly_buckets_are_utc_months() {
        // Sunday 1 Nov 2026 (week of 26 Oct), Monday 2 Nov, Tuesday 3 Nov, and 31 Oct (Saturday).
        let sun = MONDAY - DAY;
        let sat = MONDAY - 2 * DAY;
        let r = record(&[(1, sat), (2, sun), (3, MONDAY), (4, MONDAY + DAY)]);
        let weekly = Retention {
            windows: 0,
            window_secs: 43_200,
            daily: 0,
            weekly: 2,
            monthly: 0,
        };
        // Weeks: [Sat, Sun] (Oct 26 to Nov 1) and [Mon, Tue]. Newest of each: 2 and 4. Floor: 4, 3.
        let kept: Vec<u8> = (1..=4)
            .filter(|n| !forget_list(&r, &weekly).contains(&id(*n)))
            .collect();
        assert_eq!(kept, [2, 3, 4]);
        let monthly = Retention {
            windows: 0,
            window_secs: 43_200,
            daily: 0,
            weekly: 0,
            monthly: 2,
        };
        // Months: October (newest: 2, the Sunday 1 Nov is November!). Sat 31 Oct is October, Sun 1
        // Nov is November, so the newest of November is 4 and of October is 1.
        let kept: Vec<u8> = (1..=4)
            .filter(|n| !forget_list(&r, &monthly).contains(&id(*n)))
            .collect();
        assert_eq!(kept, [1, 3, 4]);
    }

    #[test]
    fn only_recorded_ids_are_ever_returned() {
        // The repository may hold forged snapshots dated in the future. privd never recorded them:
        // they are not in the record, so they cannot displace anything and cannot be named.
        let forged = id(0xee);
        let r = record(&[(1, 100), (2, 200), (3, 300), (4, 400), (5, 500)]);
        let spec = forget_prune_spec(&r, &Retention::EVERY_24H);
        assert!(spec.instant);
        assert!(spec.forget.iter().all(|f| f.as_ref() != forged));
        assert!(
            spec.forget
                .iter()
                .all(|f| r.contains(&f.as_ref().try_into().unwrap()))
        );
        // With 5 recorded backups all inside the daily rule's reach nothing is forgotten, and with
        // a tight rule only recorded ones are.
        let tight = Retention {
            windows: 0,
            window_secs: 43_200,
            daily: 0,
            weekly: 0,
            monthly: 0,
        };
        let spec = forget_prune_spec(&r, &tight);
        assert_eq!(spec.forget.len(), 3);
        assert!(
            spec.forget
                .iter()
                .all(|f| r.contains(&f.as_ref().try_into().unwrap()))
        );
        // A lost record forgets nothing.
        assert!(
            forget_prune_spec(&CompletedRecord::default(), &tight)
                .forget
                .is_empty()
        );
    }

    #[test]
    fn the_record_round_trips_rejects_corruption_and_caps_its_size() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("completed.json");
        assert_eq!(
            CompletedRecord::load(&p).unwrap(),
            CompletedRecord::default()
        );
        let r = record(&[(1, 100), (2, 200)]);
        r.store(&p).unwrap();
        assert_eq!(CompletedRecord::load(&p).unwrap(), r);
        std::fs::write(&p, "{").unwrap();
        assert!(CompletedRecord::load(&p).is_err());
        let mut bad = r.clone();
        bad.backups[0].snapshot_id = "xyz".into();
        std::fs::write(&p, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(CompletedRecord::load(&p).is_err());
        // The cap drops the oldest record only.
        let mut big = CompletedRecord::default();
        for i in 0..(MAX_FORGET + 5) {
            let mut e = entry(1, i as u64);
            e.snapshot_id = hex(&[
                (i % 256) as u8,
                (i / 256) as u8,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                1,
            ]);
            big.add(e);
        }
        assert_eq!(big.backups.len(), MAX_FORGET);
        assert_eq!(big.backups[0].time_unix, 5);
    }

    /// Three weeks of backups at 03:00 and 15:00 (ids 1..=42, oldest first), then a burst of 14
    /// backups in two hours on the last day (ids 100..=113): what a compromised caller can do.
    fn burst_record() -> (CompletedRecord, u64) {
        let mut entries: Vec<(u8, u64)> = (0..42u64)
            .map(|i| {
                (
                    i as u8 + 1,
                    MONDAY + (i / 2) * DAY + 3 * 3600 + (i % 2) * 12 * 3600,
                )
            })
            .collect();
        let burst_day = MONDAY + 21 * DAY;
        for k in 0..14u64 {
            entries.push((100 + k as u8, burst_day + 16 * 3600 + k * 480));
        }
        (record(&entries), burst_day)
    }

    fn regular_kept_days(r: &CompletedRecord, rule: &Retention, burst_day: u64) -> Vec<u64> {
        let forget = forget_list(r, rule);
        // The days (0 = MONDAY) before the burst day on which a regular backup survives.
        (0..21u64)
            .filter(|d| {
                r.backups.iter().any(|b| {
                    b.time_unix / DAY == MONDAY / DAY + d && !forget.contains(&b.id().unwrap())
                })
            })
            .filter(|d| MONDAY + d * DAY < burst_day)
            .collect()
    }

    #[test]
    fn a_burst_of_backups_fills_one_window_and_forgets_nothing_good_every_12h() {
        // S1: with "the latest 14 backups" the 14 burst backups used every kept slot and the
        // three weeks before were forgotten at once.
        let (r, burst_day) = burst_record();
        let days = regular_kept_days(&r, &Retention::EVERY_12H, burst_day);
        // The burst's day has no regular backup, so the other 13 windows are the 13 most recent
        // occupied ones: they reach the afternoon of day 14 (6.5 days back). Older days survive
        // only through the weekly and monthly buckets (here days 6 and 13).
        assert!(days.contains(&14), "{days:?}");
        assert_eq!(days, [6, 13, 14, 15, 16, 17, 18, 19, 20]);
        // The burst window and the 12-hour window before it, then 12 windows back: the six
        // days before the burst day all keep a backup.
        for d in 15..21 {
            assert!(days.contains(&d), "day {d} lost its backups: kept {days:?}");
        }
        // The burst itself kept only what the windows and the floor allow: one newest backup of
        // its window and the floor's second, not 14.
        let forget = forget_list(&r, &Retention::EVERY_12H);
        let burst_kept = (100..=113u8).filter(|n| !forget.contains(&id(*n))).count();
        assert!(burst_kept <= 2, "{burst_kept} of the burst were kept");
        // Never more forgotten than there are old windows' worth: the recent week is intact.
        let kept_regular = (1..=42u8).filter(|n| !forget.contains(&id(*n))).count();
        assert!(kept_regular >= 12, "{kept_regular}");
    }

    #[test]
    fn a_burst_of_backups_forgets_no_recent_day_every_24h() {
        let (r, burst_day) = burst_record();
        let days = regular_kept_days(&r, &Retention::EVERY_24H, burst_day);
        // 7 daily buckets: the burst's day and the 6 before it; day 14 is the eighth.
        assert!(!days.contains(&14), "{days:?}");
        for d in 15..21 {
            assert!(days.contains(&d), "day {d} lost its backups: kept {days:?}");
        }
        let forget = forget_list(&r, &Retention::EVERY_24H);
        let burst_kept = (100..=113u8).filter(|n| !forget.contains(&id(*n))).count();
        assert!(burst_kept <= 2, "{burst_kept} of the burst were kept");
    }

    #[test]
    fn windows_are_aligned_to_the_utc_epoch_and_hold_one_backup_each() {
        // 00:30, 11:59 (same window), 12:00 (next), and the day after.
        let r = record(&[
            (1, MONDAY + 1800),
            (2, MONDAY + 43_199),
            (3, MONDAY + 43_200),
            (4, MONDAY + DAY),
            (5, MONDAY + DAY + 100),
        ]);
        let rule = Retention {
            windows: 14,
            window_secs: 43_200,
            daily: 0,
            weekly: 0,
            monthly: 0,
        };
        let kept: Vec<u8> = (1..=5)
            .filter(|n| !forget_list(&r, &rule).contains(&id(*n)))
            .collect();
        // Newest of window 1 (ids 1,2) is 2; of window 2 is 3; of the third (4,5) is 5; the
        // floor keeps 5 and 4.
        assert_eq!(kept, [2, 3, 4, 5]);
    }

    #[test]
    fn the_time_of_an_entry_is_the_one_the_caller_gives_never_the_workers() {
        // The worker's `JobResult` has no time; privd's clock is the only source.
        let r = pb::JobResult {
            ok: true,
            snapshot_id: Bytes::copy_from_slice(&id(7)),
            ..Default::default()
        };
        assert_eq!(
            entry_from_result(&"a".repeat(32), 1234, &r)
                .unwrap()
                .time_unix,
            1234
        );
    }

    #[test]
    fn add_says_whether_it_added_and_a_malformed_job_id_is_an_unreadable_record() {
        let mut r = CompletedRecord::default();
        assert!(r.add(entry(1, 100)));
        assert!(!r.add(entry(1, 200)), "a duplicate is not added");
        assert_eq!(r.backups.len(), 1);
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("completed.json");
        let mut bad = entry(2, 100);
        bad.job_id = "not hex".into();
        let rec = CompletedRecord {
            backups: vec![bad],
            ..CompletedRecord::default()
        };
        rec.store(&p).unwrap();
        assert!(matches!(
            CompletedRecord::load(&p),
            Err(RecordError::Corrupt(_))
        ));
    }

    #[test]
    fn removing_forgotten_ids_and_duplicate_additions() {
        let mut r = record(&[(1, 100), (2, 200), (3, 300)]);
        r.add(entry(2, 999));
        assert_eq!(r.backups.len(), 3);
        r.remove(&[id(1), id(9)]);
        assert!(!r.contains(&id(1)));
        assert!(r.contains(&id(2)));
    }

    #[test]
    fn the_entry_carries_the_counts_and_the_warning() {
        let r = pb::JobResult {
            ok: true,
            snapshot_id: Bytes::copy_from_slice(&id(7)),
            files_new: 9,
            entries_unreadable: 4,
            ..Default::default()
        };
        let e = entry_from_result(&"a".repeat(32), 55, &r).unwrap();
        assert_eq!((e.files_new, e.warnings, e.time_unix), (9, 4, 55));
        assert_eq!(e.id(), Some(id(7)));
        assert!(entry_from_result("x", 1, &pb::JobResult::default()).is_none());
    }
}
