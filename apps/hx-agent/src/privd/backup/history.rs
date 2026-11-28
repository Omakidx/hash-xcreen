//! `history.json`: what `BackupStatus` shows of finished jobs (ipc.md section 35, "History and
//! uplink").
//!
//! The newest finished job of **each kind**, and the last successful check. It is a **new file**
//! and no existing record changes its format, so an older privd after `RollbackUpdate` ignores
//! it. It is informational: nothing in privd's behaviour depends on it, so a file that cannot be
//! read is ignored (the caller audits it once) and is replaced when the next job finishes.

use std::path::Path;

use hx_ipc::repo::pb::{ErrorClass, JobKind, WorkerError};
use serde::{Deserialize, Serialize};

use super::slot::{RecordError, hex, kind_name, parse_hex16, parse_hex32, parse_kind};
use super::{Failure, JobOutcome};
use crate::privd::state::write_atomic;

/// What `history.json` keeps of one finished job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEntry {
    /// The `JobKind` name (`BACKUP`, `CHECK`, ...).
    pub kind: String,
    /// The job, 32 hex digits.
    pub job_id: String,
    /// When the job was admitted, Unix seconds.
    pub started_unix: u64,
    /// When the outcome was set, Unix seconds.
    pub finished_unix: u64,
    /// Whether the job succeeded.
    pub ok: bool,
    /// The name of the failure (ipc.md section 26), `None` when `ok`.
    pub failure: Option<String>,
    /// The `ErrorClass` name (without its prefix) when the failure is `REPO`.
    pub repo_class: Option<String>,
    /// The `WorkerError` name (without its prefix) when the failure is `WORKER_FAILED`.
    pub worker_error: Option<String>,
    /// The snapshot a successful `BACKUP` made, or the one a `RESTORE` restored: 64 hex digits.
    pub snapshot_id: Option<String>,
    /// Whether privd added the backup to `completed.json`.
    pub recorded: bool,
    /// `files_new` of a successful `BACKUP`.
    pub files_new: u64,
    /// `files_changed`.
    pub files_changed: u64,
    /// `files_unmodified`.
    pub files_unmodified: u64,
    /// `bytes_processed`.
    pub bytes_processed: u64,
    /// `bytes_added`.
    pub bytes_added: u64,
    /// `entries_unreadable`.
    pub warnings: u64,
    /// Object bytes relayed in the job.
    pub transfer_bytes: u64,
    /// A `RESTORE` left its target kept.
    pub target_kept: bool,
}

/// The last successful `CHECK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verified {
    /// When the check finished, Unix seconds.
    pub time_unix: u64,
    /// The share of the data it read, 0 to 100.
    pub read_data_percent: u32,
}

/// `history.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    /// Always [`HISTORY_FORMAT`].
    pub format: u32,
    /// The newest finished job of each kind.
    pub last: Vec<HistoryEntry>,
    /// The last successful check.
    pub verified: Option<Verified>,
}

/// The format of `history.json`: its own number, because the file is a separate record that
/// moves on its own (ipc.md section 35).
pub const HISTORY_FORMAT: u32 = 1;

impl Default for History {
    fn default() -> Self {
        Self {
            format: HISTORY_FORMAT,
            last: Vec::new(),
            verified: None,
        }
    }
}

fn strip<'a>(name: &'a str, prefix: &str) -> &'a str {
    name.strip_prefix(prefix).unwrap_or(name)
}

impl HistoryEntry {
    /// The entry for a job that finished with `outcome`.
    pub fn from_outcome(outcome: &JobOutcome, started_unix: u64) -> Self {
        let mut e = Self {
            kind: kind_name(outcome.kind).to_string(),
            job_id: outcome.job_id.clone(),
            started_unix,
            finished_unix: outcome.finished_unix,
            ok: outcome.result.is_ok(),
            failure: None,
            repo_class: None,
            worker_error: None,
            snapshot_id: outcome.restore_snapshot.as_ref().map(|s| hex(s)),
            recorded: outcome.recorded,
            files_new: 0,
            files_changed: 0,
            files_unmodified: 0,
            bytes_processed: 0,
            bytes_added: 0,
            warnings: 0,
            transfer_bytes: outcome.transfer_bytes,
            target_kept: outcome.target_kept,
        };
        match &outcome.result {
            Ok(s) => {
                let r = &s.result;
                if outcome.kind == JobKind::Backup && r.snapshot_id.len() == 32 {
                    e.snapshot_id = Some(hex(&r.snapshot_id));
                }
                e.files_new = r.files_new;
                e.files_changed = r.files_changed;
                e.files_unmodified = r.files_unmodified;
                e.bytes_processed = r.bytes_processed;
                e.bytes_added = r.bytes_added;
                e.warnings = r.entries_unreadable;
            }
            Err(f) => {
                e.failure = Some(f.name().to_string());
                match f {
                    Failure::Repo(c) => {
                        e.repo_class = Some(strip(c.as_str_name(), "ERROR_CLASS_").to_string());
                    }
                    Failure::WorkerFailed(w) => {
                        e.worker_error = Some(strip(w.as_str_name(), "WORKER_ERROR_").to_string());
                    }
                    _ => {}
                }
            }
        }
        e
    }

    /// The kind, if the entry names a known one.
    pub fn job_kind(&self) -> Option<JobKind> {
        parse_kind(&self.kind)
    }

    /// The `ErrorClass` of a failure of class `REPO`.
    pub fn error_class(&self) -> Option<ErrorClass> {
        let n = self.repo_class.as_ref()?;
        ErrorClass::from_str_name(&format!("ERROR_CLASS_{n}"))
    }

    /// The `WorkerError` of a `WORKER_FAILED` failure.
    pub fn worker_error_value(&self) -> Option<WorkerError> {
        let n = self.worker_error.as_ref()?;
        WorkerError::from_str_name(&format!("WORKER_ERROR_{n}"))
    }

    /// The snapshot id as bytes.
    pub fn snapshot(&self) -> Option<[u8; 32]> {
        parse_hex32(self.snapshot_id.as_deref()?)
    }

    /// The job id as bytes.
    pub fn job_bytes(&self) -> Option<[u8; 16]> {
        parse_hex16(&self.job_id)
    }

    fn well_formed(&self) -> bool {
        self.job_kind().is_some()
            && self.job_bytes().is_some()
            && self
                .snapshot_id
                .as_ref()
                .is_none_or(|s| parse_hex32(s).is_some())
    }
}

impl History {
    /// Reads `history.json`; none yet is an empty history. A file that does not parse, has an
    /// entry that is not well formed, or is not this format is [`RecordError::Corrupt`].
    pub fn load(path: &Path) -> Result<Self, RecordError> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(RecordError::Io {
                    what: "history.json",
                    source,
                });
            }
        };
        let h: Self =
            serde_json::from_slice(&bytes).map_err(|_| RecordError::Corrupt("history.json"))?;
        if h.format != HISTORY_FORMAT
            || h.last.len() > 8
            || !h.last.iter().all(HistoryEntry::well_formed)
        {
            return Err(RecordError::Corrupt("history.json"));
        }
        Ok(h)
    }

    /// Writes it atomically (0600).
    pub fn store(&self, path: &Path) -> Result<(), RecordError> {
        let bytes = serde_json::to_vec(self).map_err(|_| RecordError::Corrupt("history.json"))?;
        write_atomic(path, &bytes, 0o600).map_err(|source| RecordError::Io {
            what: "history.json",
            source,
        })
    }

    /// Records a finished job: the entry replaces the earlier one of its kind, and a successful
    /// `CHECK` updates `verified` (`read_data_percent` is the request's).
    pub fn record(&mut self, entry: HistoryEntry, read_data_percent: Option<u32>) {
        if entry.ok
            && entry.job_kind() == Some(JobKind::Check)
            && let Some(p) = read_data_percent
        {
            self.verified = Some(Verified {
                time_unix: entry.finished_unix,
                read_data_percent: p.min(100),
            });
        }
        self.last.retain(|e| e.kind != entry.kind);
        self.last.push(entry);
        self.last.sort_by(|a, b| {
            b.finished_unix
                .cmp(&a.finished_unix)
                .then(b.job_id.cmp(&a.job_id))
        });
        self.last.truncate(8);
    }

    /// The last finished job of `kind`.
    pub fn of_kind(&self, kind: JobKind) -> Option<&HistoryEntry> {
        let n = kind_name(kind);
        self.last.iter().find(|e| e.kind == n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hx_ipc::repo::pb;

    use crate::privd::backup::JobSuccess;

    fn outcome(kind: JobKind, result: Result<JobSuccess, Failure>, t: u64) -> JobOutcome {
        JobOutcome {
            job_id: "ab".repeat(16),
            kind,
            desktop_id: "main".into(),
            result,
            permission_answers: 0,
            peak_ctl_bytes: 0,
            transfer_bytes: 77,
            phases: vec![],
            finished_unix: t,
            recorded: true,
            restore_snapshot: None,
            target_kept: false,
        }
    }

    fn ok_backup(t: u64) -> JobOutcome {
        outcome(
            JobKind::Backup,
            Ok(JobSuccess {
                result: pb::JobResult {
                    ok: true,
                    snapshot_id: vec![7; 32].into(),
                    files_new: 1,
                    files_changed: 2,
                    files_unmodified: 3,
                    bytes_processed: 4,
                    bytes_added: 5,
                    entries_unreadable: 6,
                    ..Default::default()
                },
                restore_target: None,
            }),
            t,
        )
    }

    #[test]
    fn an_entry_keeps_the_counters_the_snapshot_and_the_failure_names() {
        let e = HistoryEntry::from_outcome(&ok_backup(1_800_000_600), 1_800_000_000);
        assert!(e.ok && e.recorded && e.failure.is_none());
        assert_eq!(e.snapshot(), Some([7; 32]));
        assert_eq!(
            (e.files_new, e.files_changed, e.files_unmodified, e.warnings),
            (1, 2, 3, 6)
        );
        assert_eq!(
            (e.bytes_processed, e.bytes_added, e.transfer_bytes),
            (4, 5, 77)
        );

        let f = HistoryEntry::from_outcome(
            &outcome(
                JobKind::Check,
                Err(Failure::Repo(ErrorClass::AuthRevoked)),
                9,
            ),
            1,
        );
        assert!(!f.ok);
        assert_eq!(f.failure.as_deref(), Some("REPO"));
        assert_eq!(f.repo_class.as_deref(), Some("AUTH_REVOKED"));
        assert_eq!(f.error_class(), Some(ErrorClass::AuthRevoked));
        let w = HistoryEntry::from_outcome(
            &outcome(
                JobKind::ForgetPrune,
                Err(Failure::WorkerFailed(WorkerError::Integrity)),
                9,
            ),
            1,
        );
        assert_eq!(w.worker_error_value(), Some(WorkerError::Integrity));
        let c =
            HistoryEntry::from_outcome(&outcome(JobKind::Backup, Err(Failure::Cancelled), 9), 1);
        assert_eq!(c.failure.as_deref(), Some("CANCELLED"));
        assert!(c.repo_class.is_none() && c.worker_error.is_none() && c.snapshot().is_none());
    }

    #[test]
    fn a_newer_job_replaces_the_older_of_its_kind_and_a_check_sets_verified() {
        let mut h = History::default();
        h.record(HistoryEntry::from_outcome(&ok_backup(100), 90), None);
        let mut second = ok_backup(200);
        second.job_id = "cd".repeat(16);
        h.record(HistoryEntry::from_outcome(&second, 190), None);
        assert_eq!(h.last.len(), 1);
        assert_eq!(h.last[0].job_id, "cd".repeat(16));
        // A failed check does not set `verified`; a successful one does, and caps the percent.
        let failed = outcome(JobKind::Check, Err(Failure::Cancelled), 300);
        h.record(HistoryEntry::from_outcome(&failed, 290), Some(5));
        assert!(h.verified.is_none());
        let good = outcome(
            JobKind::Check,
            Ok(JobSuccess {
                result: pb::JobResult {
                    ok: true,
                    ..Default::default()
                },
                restore_target: None,
            }),
            400,
        );
        h.record(HistoryEntry::from_outcome(&good, 390), Some(5));
        assert_eq!(
            h.verified,
            Some(Verified {
                time_unix: 400,
                read_data_percent: 5
            })
        );
        // Newest first.
        let kinds: Vec<_> = h.last.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, ["CHECK", "BACKUP"]);
    }

    #[test]
    fn the_file_round_trips_is_private_and_refuses_what_it_does_not_know() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("history.json");
        // None yet: an empty history.
        assert_eq!(History::load(&p).unwrap(), History::default());
        let mut h = History::default();
        h.record(HistoryEntry::from_outcome(&ok_backup(100), 90), None);
        h.store(&p).unwrap();
        assert_eq!(History::load(&p).unwrap(), h);
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Unknown fields, another format and a malformed entry are corrupt, and the file is
        // left as it is.
        for bad in [
            r#"{"format":1,"last":[],"verified":null,"extra":1}"#,
            r#"{"format":2,"last":[],"verified":null}"#,
            "not json",
        ] {
            std::fs::write(&p, bad).unwrap();
            assert!(
                matches!(History::load(&p), Err(RecordError::Corrupt(_))),
                "{bad}"
            );
            assert_eq!(std::fs::read_to_string(&p).unwrap(), bad);
        }
        let mut e = HistoryEntry::from_outcome(&ok_backup(1), 0);
        e.kind = "NOT_A_KIND".into();
        let bad = History {
            last: vec![e],
            ..History::default()
        };
        std::fs::write(&p, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(History::load(&p).is_err());
    }
}
