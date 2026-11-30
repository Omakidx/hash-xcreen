//! The job runner: admission, the job task and the internal API (ipc.md sections 26 and 35).
//!
//! ```text
//! start(JobRequest)
//!   admission (no slot, no record, nothing in Incus until all of it passes)
//!   take the slot, write job.json
//!   task:  Drive session -> snapshot -> helper -> worker link -> relay -> cleanup -> outcome
//! ```
//!
//! The runner is generic over [`BackupHost`] (Incus and systemd) and [`BackupEnv`] (the daemon's
//! audit, flags, registry and desktop lock), so the whole path is tested with fakes; the daemon
//! holds a `JobRunner<IncusHost<T>, DaemonEnv<T>>`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hx_backup::manifest::Manifest;
use hx_ipc::repo::pb::{self, ErrorClass, JobKind, WorkerError};
use hx_provision::incus::JobId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use zeroize::Zeroizing;

use super::completed::{
    CompletedRecord, MAX_FORGET_PER_JOB, entry_from_result, forget_list, quota_estimate,
};
use super::creds::{
    CredError, backup_key_present, drive_token_present, old_path, read_backup_key,
    remove_old_drive_token,
};
use super::drive_link::{self, OpenParams};
use super::history::{History, HistoryEntry};
use super::host::{BackupHost, HelperPlan, HostKind};
use super::keys::{KeysRecord, KeysStore};
use super::progress::{JobProgress, cleanup_index};
use super::recovery::{Recovery, RecoveryReport, check_run_dir};
use super::relay::{QuotaReply, Reporter, RunEnd, Session};
use super::slot::{
    Backoff, BackoffReason, BackupDirs, JobRecord, RecordError, ResumeRecord, SlotGuard, SlotTable,
    hex, kind_name, parse_hex32, remove_record,
};
use super::spec::{BuildCtx, JobSecrets, JobSpec, SpecError, build_job};
use super::upload::UploadPolicy;
use super::worker_link;
use super::{
    Alert, AlertKind, BackupConfig, BackupEnv, Failure, JOB_FRAME_SLOTS, JobOutcome, JobState,
    JobStatus, JobSuccess, RELAY_FRAME_SLOTS,
};
use crate::privd::cancel::{CancelReason, CancelToken};
use crate::privd::progress::ProgressSender;
use crate::privd::state::Flag;

const GIB: u64 = 1 << 30;

/// An admission for a blocked desktop retries its cleanup at most this often (ipc.md section 26).
const BLOCKED_RETRY_MIN_MS: u64 = 10_000;

/// Where the repository password (slot 0) comes from.
pub enum RepoPassword {
    /// The host's backup key (`$CREDENTIALS_DIRECTORY/backup-key`, ipc.md section 34).
    HostBackupKey,
    /// A secret the caller holds (the recovery key on a new server).
    Provided(Zeroizing<Vec<u8>>),
}

/// What a job's completion hook sees (W5c-4, ipc.md decision 54).
pub struct Finish<'a> {
    /// The kind of the job.
    pub kind: JobKind,
    /// The desktop.
    pub desktop: &'a str,
    /// The job id, 32 hex digits.
    pub job_id: &'a str,
    /// privd's verdict: the worker's accepted success, or why the job failed.
    pub result: Result<&'a pb::JobResult, &'a Failure>,
    /// The worker's own `JobResult` as the link accepted it, also when privd classified the job
    /// as failed: a failed `KEYS` job reports the keys it had added and removed.
    pub worker: Option<&'a pb::JobResult>,
}

/// Runs inside the job's slot, after the job is classified and before cleanup and the release of
/// the slot (so a second job cannot start between the end of this one and the update of what the
/// hook records). `Some(failure)` turns a success into that failure.
pub type FinishHook = Box<dyn FnOnce(&Finish<'_>) -> Option<Failure> + Send>;

/// What the caller asks the runner to do.
pub struct JobRequest {
    /// The desktop whose repository the job works on.
    pub desktop_id: String,
    /// The job.
    pub spec: JobSpec,
    /// Slot 0.
    pub repo_password: RepoPassword,
    /// Slot 1 (`INIT`: the recovery key; `KEYS` with `add`: the new key).
    pub new_key_password: Option<Zeroizing<Vec<u8>>>,
    /// Take the Drive lease over (the restore onto a new server, the re-claim).
    pub takeover: bool,
    /// The repository folder in Drive; `None` is privd's constant for this server and desktop
    /// (`hx-<first 8 hex digits of the server id>-<desktop id>`).
    pub folder: Option<String>,
    /// Where the §4 `Progress` frames of the job go.
    pub progress: Option<ProgressSender>,
    /// A `RESTORE` only: the snapshot must be an entry of `completed.json`, else the job is
    /// refused (`UnknownSnapshot`), and a fresh target must fit in the pool. `RestoreStart` sets
    /// it; the restore onto a new server (2C), which has no record yet, will not.
    pub require_recorded_snapshot: bool,
    /// Refuse the job unless `keys.json` records a delivered recovery key and no missing
    /// repository (ipc.md section 6.14, "The precheck"): `BackupRun`, `VerifyBackup`,
    /// `PruneBackups` and `RestoreStart` set it. Only the `INIT` and `KEYS` jobs of
    /// `GenerateRecoveryKey` do not.
    pub recovery_gate: bool,
    /// Name the host key's id (from `keys.json`) in the `Job` as `repo_key_id` when slot 0 is the
    /// host key (decision 55). Not for `INIT`, which has no key yet, nor for an adoption.
    pub key_hint: bool,
    /// Runs when the job has ended, inside the slot ([`FinishHook`]).
    pub on_finish: Option<FinishHook>,
    /// `GenerateRecoveryKey` only: the `keys.json` the request was planned from (`None` for a
    /// request that does not depend on it). Admission re-reads the record under the slot and
    /// refuses with [`StartError::RecordChanged`] when it is not the same, so that `INIT`,
    /// `KEYS` and adoption are decided from the record the job really runs on (decision 65).
    pub keys_assumed: Option<Option<KeysRecord>>,
}

/// Why a job was not admitted. Nothing was created.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    /// Crash recovery has not finished.
    #[error("crash recovery has not finished")]
    Recovering,
    /// An uninstall has begun.
    #[error("an uninstall has begun")]
    Uninstalling,
    /// privd does not manage this desktop.
    #[error("unknown desktop")]
    UnknownDesktop,
    /// The desktop's slot is held.
    #[error("a job is already running for this desktop")]
    Busy,
    /// A back-off refuses writing jobs until then (Unix seconds).
    #[error("writing jobs are refused until {until_unix}")]
    Backoff {
        /// When it ends.
        until_unix: u64,
    },
    /// `needs_attention=BACKUP_TAKEN_OVER` is set.
    #[error("this backup is used by another server")]
    TakenOver,
    /// The Drive token credential is missing; `DRIVE_RECONNECT` was set.
    #[error("the Drive token is missing; reconnect Google Drive")]
    DriveReconnect,
    /// The pool has too little free space for a snapshot or for a fresh restore target.
    #[error("the storage pool has too little free space for this job")]
    DiskFull,
    /// As [`StartError::DiskFull`], and a kept restore target of another snapshot still holds
    /// space: `DiscardRestore` it first (a refused job changes nothing, so the runner does not
    /// delete it to make room).
    #[error("the storage pool has too little free space; discard the kept restore target first")]
    DiskFullDiscard,
    /// The relay budget is used by other desktops' jobs.
    #[error("the backup relay is busy with other jobs")]
    RelayBusy,
    /// `require_recorded_snapshot` was set and the snapshot is not one privd recorded.
    #[error("the snapshot is not one of the backups privd recorded")]
    UnknownSnapshot,
    /// The backup key cannot be used.
    #[error(transparent)]
    BackupKey(#[from] CredError),
    /// `keys.json` changed between the request's planning and its admission: plan again.
    #[error("the record of keys changed")]
    RecordChanged,
    /// No recovery key has been delivered for the desktop (`keys.json` is absent or no live key
    /// was read): `BACKUP_NOT_CONFIGURED`.
    #[error("no recovery key has been delivered")]
    NoRecoveryKey,
    /// `keys.json` says that the repository is gone: `NO_REPOSITORY`.
    #[error("the repository is missing")]
    NoRepository,
    /// The spec or the secrets are not valid (the rule's name).
    #[error("invalid job: {0}")]
    Invalid(String),
    /// This desktop's own crash recovery failed and is being repeated; the other desktops run.
    #[error("this desktop's crash recovery has not finished: {0}")]
    DesktopBlocked(String),
    /// A restore target is kept (`resume.json`): resume it with a `resumable` restore, or tear
    /// it down first; it is never overwritten.
    #[error("a restore target is kept; resume it or remove it first")]
    ResumePending,
    /// A record cannot be read or written, or recovery of a leftover failed.
    #[error("{0}")]
    Record(String),
    /// A host call failed before the slot was taken.
    #[error("{0}")]
    Host(String),
    /// The Drive helper may hold the previous token and could not be stopped (ipc.md 2.2,
    /// decision 52): no job is served by it.
    #[error("the Drive helper may hold a previous token and could not be stopped")]
    HelperStale,
    /// A bug.
    #[error("{0}")]
    Internal(String),
}

/// A started job.
#[derive(Clone)]
pub struct JobHandle {
    /// The job id, 32 hex digits.
    pub job_id: String,
    /// The job id, the 16 raw bytes (the `Hello.job_id` of the repository link).
    pub job_raw: [u8; 16],
    /// The desktop.
    pub desktop_id: String,
    /// A `RESTORE` resumed the kept target of the same snapshot.
    pub resumed: bool,
    /// A `RESTORE` deleted the kept target of another snapshot at the end of admission.
    pub discarded_previous: bool,
    /// A `FORGET_PRUNE`: how many ids the job names (at most 1 800).
    pub forget_count: u32,
    /// A `FORGET_PRUNE`: how many more ids a later prune will name.
    pub forget_remaining: u32,
    status: watch::Receiver<JobStatus>,
    cancel: CancelToken,
}

impl JobHandle {
    /// The latest status.
    pub fn status(&self) -> JobStatus {
        self.status.borrow().clone()
    }

    /// The latest progress frame privd emitted.
    pub fn progress(&self) -> Option<JobProgress> {
        self.status.borrow().progress
    }

    /// A receiver that changes whenever the state, the progress or the outcome does.
    pub fn watch(&self) -> watch::Receiver<JobStatus> {
        self.status.clone()
    }

    /// Asks the job to stop (ipc.md section 32). Returns at once; `finished` waits for the end.
    pub fn cancel(&self) {
        self.cancel.cancel(CancelReason::Cancelled);
    }

    /// Waits for the outcome.
    pub async fn finished(&self) -> Arc<JobOutcome> {
        let mut rx = self.status.clone();
        loop {
            if let Some(o) = rx.borrow_and_update().outcome.clone() {
                return o;
            }
            if rx.changed().await.is_err() {
                // The task ended without a final status: only a panic does that.
                return Arc::new(JobOutcome {
                    job_id: self.job_id.clone(),
                    kind: JobKind::Unspecified,
                    desktop_id: self.desktop_id.clone(),
                    result: Err(Failure::Internal("the job task ended".into())),
                    permission_answers: 0,
                    peak_ctl_bytes: 0,
                    transfer_bytes: 0,
                    phases: Vec::new(),
                    finished_unix: 0,
                    recorded: false,
                    restore_snapshot: None,
                    target_kept: false,
                });
            }
        }
    }
}

struct Active {
    job_id: String,
    kind: JobKind,
    cancel: CancelToken,
    status: watch::Receiver<JobStatus>,
}

struct Inner<H: BackupHost, E: BackupEnv> {
    cfg: BackupConfig,
    host: H,
    env: Arc<E>,
    mono: Arc<dyn super::clock::Monotonic>,
    dirs: BackupDirs,
    slots: SlotTable,
    /// The Drive helper may still hold the previous token (a failed stop after a replacement, or
    /// privd started with `drive-token.cred.old` present). Admission retries the stop and refuses
    /// the job while it fails; `.old` and `DRIVE_RECONNECT` are untouched while it is set.
    helper_stale: AtomicBool,
    /// Serialises the stale check and the stop at admission, so that admissions arriving together
    /// stop the helper once and the others see the flag cleared (decision 52).
    helper_gate: tokio::sync::Mutex<()>,
    budget: Arc<Semaphore>,
    active: Mutex<HashMap<String, Active>>,
    last: Mutex<HashMap<String, JobStatus>>,
    /// `history.json` of each desktop, loaded on first use and written through (ipc.md
    /// section 35).
    history: Mutex<HashMap<String, History>>,
    /// Serialises the writes of `history.json` (the cache lock is not held across the fsync).
    history_io: Mutex<()>,
    /// Bumped by a teardown: a job that started before it must not write the history of a
    /// desktop that was destroyed (per desktop, and for an uninstall of every desktop).
    generations: Mutex<(u64, HashMap<String, u64>)>,
    /// The single source of truth for admission and for `recovery_state()`.
    recovery: Mutex<RecoveryState>,
    /// When each blocked desktop's cleanup last ran at an admission (monotonic ms).
    retried_at: Mutex<HashMap<String, u64>>,
    /// One recovery run at a time.
    recovery_run: tokio::sync::Mutex<()>,
    /// Client presence per desktop and the uplink estimate (ipc.md section 29).
    upload: Arc<UploadPolicy>,
    /// The last quota privd read for each desktop's `BACKUP` check (in memory; `BackupStatus`).
    quotas: Mutex<HashMap<String, QuotaInfo>>,
    /// `keys.json` of every desktop and the in-memory facts about it (W5c-4).
    keys: KeysStore,
}

/// The runner. Cloning shares it.
pub struct JobRunner<H: BackupHost, E: BackupEnv> {
    inner: Arc<Inner<H, E>>,
}

impl<H: BackupHost, E: BackupEnv> Clone for JobRunner<H, E> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where crash recovery stands (ipc.md section 35): what `BackupStatus` shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryState {
    /// The host-wide steps have all looked at everything.
    pub done: bool,
    /// Desktops whose own cleanup failed, with the reason; their jobs are refused.
    pub blocked: std::collections::BTreeMap<String, String>,
    /// Runs so far.
    pub attempts: u32,
    /// The failures of the last run.
    pub failures: std::collections::BTreeSet<String>,
    /// How many runs in a row had these same failures.
    pub repeats: u32,
    /// Whether the last run changed the set of failures (the back-off starts again).
    pub changed: bool,
}

/// What the quota check of a `BACKUP` read from Drive (`BackupStatus.quota`). The three figures
/// are the Drive helper's, untrusted: they are shown as they came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaInfo {
    /// The quota in bytes, 0 = unlimited.
    pub limit: u64,
    /// What is used, the trash included.
    pub usage: u64,
    /// Of which in the trash.
    pub usage_in_trash: u64,
    /// When privd read it, Unix seconds.
    pub checked_unix: u64,
    /// The estimate of the new data that the check compared against.
    pub estimate: u64,
}

/// The upload cap of a desktop as `BackupStatus` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadStatus {
    /// A client holds the desktop (as of now).
    pub client_active: bool,
    /// The cap applied to the desktop's Drive session, bytes a second (0 = unlimited).
    pub cap_bps: u64,
    /// The uplink estimate, bytes a second (0 = none yet).
    pub uplink_estimate_bps: u64,
}

/// What [`JobRunner::cancel_job`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The desktop has no active job.
    NoJob,
    /// The active job was asked to stop (the answer does not wait for its cleanup).
    Cancelled {
        /// The job, 32 hex digits.
        job_id: String,
        /// Its kind.
        kind: JobKind,
    },
    /// The active job is a key job and the caller may not cancel one.
    KeyJob,
    /// A job id was given and the active job has another.
    Mismatch,
    /// The active job is already cleaning up or finished: nothing to cancel.
    Ending {
        /// The job, 32 hex digits.
        job_id: String,
        /// Its kind.
        kind: JobKind,
    },
}

/// Which failures end in which state of privd (ipc.md section 31, "Effects"); separated from the
/// task so that it is tested on its own.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// Set `DRIVE_RECONNECT` (host-wide).
    pub drive_reconnect: bool,
    /// Set `BACKUP_TAKEN_OVER` for the desktop.
    pub taken_over: bool,
    /// A back-off for writing jobs, and why.
    pub backoff: Option<BackoffReason>,
    /// Raise the owner alert `INTEGRITY`.
    pub alert_integrity: bool,
    /// Raise the owner alert `DRIVE_FULL`.
    pub alert_drive_full: bool,
}

/// The effects of a failure.
pub fn effects_of(f: &Failure) -> Effects {
    let mut e = Effects::default();
    match f {
        Failure::Repo(ErrorClass::AuthRevoked) => e.drive_reconnect = true,
        Failure::Repo(ErrorClass::LeaseHeld) => e.taken_over = true,
        Failure::Repo(ErrorClass::DailyLimit) => e.backoff = Some(BackoffReason::DailyLimit),
        Failure::Repo(ErrorClass::PolicyDenied) | Failure::PolicyDenied => {
            e.backoff = Some(BackoffReason::PolicyDenied);
        }
        Failure::Repo(ErrorClass::Integrity) | Failure::Integrity => {
            e.backoff = Some(BackoffReason::Integrity);
            e.alert_integrity = true;
        }
        Failure::WorkerFailed(WorkerError::Integrity) => {
            e.backoff = Some(BackoffReason::Integrity);
            e.alert_integrity = true;
        }
        Failure::Repo(ErrorClass::TooLarge) | Failure::TooLarge => {
            e.backoff = Some(BackoffReason::TooLarge);
        }
        // No back-off: the scheduler reschedules, and nothing was uploaded.
        Failure::QuotaShort => e.alert_drive_full = true,
        _ => {}
    }
    e
}

/// What the job loop and the setup left, turned into the outcome (ipc.md section 31: privd
/// classifies by what it relayed itself, never by the worker's claim; a success that was already
/// on its way beats a cancel or a deadline).
pub fn classify(setup: Option<Failure>, end: Option<RunEnd>) -> Result<pb::JobResult, Failure> {
    if let Some(f) = setup {
        return Err(f);
    }
    let Some(end) = end else {
        return Err(Failure::Internal("no result".into()));
    };
    // An accepted successful result wins over anything that follows it (a lost link, silence, a
    // violation after the result) as it wins over a cancel and a deadline: the backup exists and
    // is recorded, and the outcome says so.
    if let Some(r) = &end.result
        && r.ok
    {
        return Ok(r.clone());
    }
    if let Some(f) = end.forced {
        return Err(f);
    }
    match end.result {
        Some(r) if r.ok => Ok(r),
        Some(r) => {
            if let Some(d) = end.drain {
                return Err(d);
            }
            if let Some(c) = end.first_err {
                return Err(Failure::Repo(c));
            }
            Err(
                match WorkerError::try_from(r.error).unwrap_or(WorkerError::Engine) {
                    WorkerError::Repo | WorkerError::Unspecified => {
                        Failure::Repo(ErrorClass::Internal)
                    }
                    WorkerError::Cancelled => Failure::Cancelled,
                    e => Failure::WorkerFailed(e),
                },
            )
        }
        None => Err(end
            .drain
            .unwrap_or_else(|| Failure::HelperFailed("the worker ended without a result".into()))),
    }
}

impl<H: BackupHost, E: BackupEnv> JobRunner<H, E> {
    /// A runner. Crash recovery has not run: call [`JobRunner::recover`] first.
    pub fn new(
        cfg: BackupConfig,
        host: H,
        env: Arc<E>,
        mono: Arc<dyn super::clock::Monotonic>,
    ) -> Self {
        let dirs = BackupDirs::new(&cfg.state_dir);
        let dirs_for_keys = dirs.clone();
        let mono_for_keys = mono.clone();
        let upload = Arc::new(UploadPolicy::load(dirs.clone(), mono.clone(), env.as_ref()));
        // A leftover `.old` means a replacement happened and no OpenRepo has proven it since:
        // privd may have crashed between the write and the stop of the helper.
        let stale = old_path(&cfg.drive_cred).exists();
        Self {
            inner: Arc::new(Inner {
                cfg,
                host,
                env,
                mono,
                dirs,
                slots: SlotTable::default(),
                helper_stale: AtomicBool::new(stale),
                helper_gate: tokio::sync::Mutex::new(()),
                budget: Arc::new(Semaphore::new(RELAY_FRAME_SLOTS)),
                active: Mutex::new(HashMap::new()),
                last: Mutex::new(HashMap::new()),
                history: Mutex::new(HashMap::new()),
                history_io: Mutex::new(()),
                generations: Mutex::new((0, HashMap::new())),
                recovery: Mutex::new(RecoveryState::default()),
                retried_at: Mutex::new(HashMap::new()),
                recovery_run: tokio::sync::Mutex::new(()),
                upload,
                quotas: Mutex::new(HashMap::new()),
                keys: KeysStore::new(dirs_for_keys, mono_for_keys),
            }),
        }
    }

    /// `keys.json` of the desktops (ipc.md section 2.3).
    pub fn keys(&self) -> &KeysStore {
        &self.inner.keys
    }

    /// The last Drive quota the `BACKUP` check of `desktop` read, with the estimate it used.
    pub fn quota(&self, desktop: &str) -> Option<QuotaInfo> {
        lock(&self.inner.quotas).get(desktop).copied()
    }

    /// The upload cap's policy: presence per desktop and the uplink estimate.
    pub fn upload(&self) -> &Arc<UploadPolicy> {
        &self.inner.upload
    }

    /// `SetClientPresence`: whether a client holds `desktop`. Returns the cap now applied to the
    /// desktop's Drive session, bytes a second (0 = unlimited). The caller checked that privd
    /// manages the desktop.
    pub fn set_client_presence(&self, desktop: &str, active: bool) -> u64 {
        self.inner
            .upload
            .set_presence(self.inner.env.as_ref(), desktop, active)
    }

    /// What `BackupStatus.upload` shows for `desktop`.
    pub fn upload_status(&self, desktop: &str) -> UploadStatus {
        let p = &self.inner.upload;
        UploadStatus {
            client_active: p.client_active(desktop),
            cap_bps: p.wanted(desktop),
            uplink_estimate_bps: p.estimate().unwrap_or(0),
        }
    }

    /// Relay frame slots not in use (16 when no job holds one; ipc.md section 25).
    pub fn relay_slots_free(&self) -> usize {
        self.inner.budget.available_permits()
    }

    /// Whether crash recovery has completed.
    pub fn is_recovered(&self) -> bool {
        lock(&self.inner.recovery).done
    }

    /// Where crash recovery stands.
    pub fn recovery_state(&self) -> RecoveryState {
        lock(&self.inner.recovery).clone()
    }

    /// Crash recovery (ipc.md section 35). **Host-wide** only while no job is admitted: the first
    /// run, and again as long as a host-wide step failed (admission is closed for everyone until
    /// one completes). Once it has completed it never runs again: a later call retries the
    /// blocked desktops, one by one under their slots, and touches nothing of the others. The
    /// audit log gets a line when the failures change and a count when they repeat, never one
    /// line per retry.
    pub async fn recover(&self) -> RecoveryReport {
        let i = &self.inner;
        let _run = i.recovery_run.lock().await;
        let done = lock(&i.recovery).done;
        if done {
            return self.retry_blocked().await;
        }
        let rep = Recovery {
            host: &i.host,
            env: i.env.as_ref(),
            cfg: &i.cfg,
            dirs: &i.dirs,
            audit_failures: false,
        }
        .recover_all()
        .await;
        self.note_interrupted(&rep, None);
        let failures: std::collections::BTreeSet<String> = rep.failures.iter().cloned().collect();
        let summary = format!(
            "{} helper(s), {} socket(s), {} snapshot(s), {} target(s) deleted, {} kept, {} record(s) cleared",
            rep.helpers_deleted.len(),
            rep.sockets_removed.len(),
            rep.snapshots_deleted.len(),
            rep.targets_deleted.len(),
            rep.targets_kept.len(),
            rep.records_cleared.len()
        );
        {
            let mut st = lock(&i.recovery);
            st.done = rep.complete;
            st.blocked = rep.blocked.clone();
            self.settle(&mut st, failures, &summary);
        }
        rep
    }

    /// Records a recovery run in `st` (the caller holds the lock and has updated `done` and
    /// `blocked`): the counters, and the audit lines (a line per change of the failures, a count
    /// per repeat).
    fn settle(
        &self,
        st: &mut RecoveryState,
        failures: std::collections::BTreeSet<String>,
        summary: &str,
    ) {
        let i = &self.inner;
        st.attempts += 1;
        st.changed = failures != st.failures;
        if st.changed {
            for f in &failures {
                i.env.audit(&format!("backup recovery: {f}"));
            }
            st.repeats = 0;
        } else if !failures.is_empty() {
            st.repeats += 1;
            if st.repeats.is_power_of_two() {
                i.env.audit(&format!(
                    "backup recovery: still failing after {} attempts ({} failure(s))",
                    st.attempts,
                    failures.len()
                ));
            }
        }
        if failures.is_empty() {
            i.env.audit(&format!(
                "backup recovery: done after {} attempt(s): {summary}",
                st.attempts
            ));
        }
        st.failures = failures;
    }

    /// The cleanup of one blocked desktop, the caller holding its slot: `None` when it is clean
    /// now, else why it is still blocked.
    async fn retry_one(&self, desktop: &str) -> Result<RecoveryReport, String> {
        let i = &self.inner;
        let rep = Recovery {
            host: &i.host,
            env: i.env.as_ref(),
            cfg: &i.cfg,
            dirs: &i.dirs,
            audit_failures: false,
        }
        .recover_blocked(desktop)
        .await;
        self.note_interrupted(&rep, None);
        match rep.blocked.get(desktop) {
            Some(why) => Err(why.clone()),
            None => Ok(rep),
        }
    }

    /// Applies the results of retries (`Ok` clears the desktop, `Err` keeps it blocked with the
    /// new reason) to the state. Each result is applied to **its own desktop's key, under the
    /// one lock guard that also settles the counters**: a loop retry and an admission retry of
    /// different desktops run concurrently, and a read, release and whole-map write-back would
    /// let one overwrite the other's result.
    fn apply_retries(&self, results: Vec<(String, Result<RecoveryReport, String>)>, summary: &str) {
        let i = &self.inner;
        let mut st = lock(&i.recovery);
        for (d, r) in results {
            match r {
                Ok(_) => {
                    st.blocked.remove(&d);
                    lock(&i.retried_at).remove(&d);
                }
                Err(why) => {
                    st.blocked.insert(d, why);
                }
            }
        }
        let failures = st.blocked.values().cloned().collect();
        self.settle(&mut st, failures, summary);
    }

    /// The later retries of crash recovery: every blocked desktop whose slot is free, one at a
    /// time, under its own slot. Nothing else is touched.
    async fn retry_blocked(&self) -> RecoveryReport {
        let i = &self.inner;
        let blocked: Vec<String> = lock(&i.recovery).blocked.keys().cloned().collect();
        let mut results = Vec::new();
        for d in blocked {
            let Some(_slot) = i.slots.take(&d) else {
                continue;
            };
            let r = self.retry_one(&d).await;
            results.push((d, r));
        }
        if !results.is_empty() {
            self.apply_retries(results, "the blocked desktops are clean");
        }
        let st = lock(&i.recovery).clone();
        RecoveryReport {
            complete: st.done,
            failures: st.failures.iter().cloned().collect(),
            blocked: st.blocked,
            ..RecoveryReport::default()
        }
    }

    /// Deletes the restore target kept for `desktop` (marker and job checks as in ipc.md
    /// section 24) and then its `resume.json`, audited. `Ok(false)` when nothing was kept.
    /// Refused (`Busy`) while the desktop's slot is held. `DiscardRestore` exposes it.
    pub async fn discard_resume(&self, desktop: &str) -> Result<bool, StartError> {
        let i = &self.inner;
        if !i.env.desktop_known(desktop) || !crate::privd::is_safe_desktop_id(desktop) {
            return Err(StartError::UnknownDesktop);
        }
        // Crash recovery owns a kept target until it has looked at everything (ipc.md 6.14).
        {
            let st = lock(&i.recovery);
            if !st.done {
                return Err(StartError::Recovering);
            }
            if let Some(why) = st.blocked.get(desktop) {
                return Err(StartError::DesktopBlocked(why.clone()));
            }
        }
        let _slot = i.slots.take(desktop).ok_or(StartError::Busy)?;
        let path = i
            .dirs
            .resume_path(desktop)
            .map_err(|e| StartError::Record(e.to_string()))?;
        let Some(kept) =
            ResumeRecord::load(&path).map_err(|e| StartError::Record(e.to_string()))?
        else {
            return Ok(false);
        };
        discard_kept(i, desktop, &kept).await?;
        Ok(true)
    }

    /// The cleanup for `DestroyDesktop` (`all` false: the scope is `desktops`) and `Uninstall`
    /// (`all` true: the host). Cancels and waits for the active jobs of the scope (at most
    /// 60 s), then removes the helpers, restore targets (resumable or not) and sockets of the
    /// scope and the job and resume records of `desktops` (ipc.md section 35).
    pub async fn teardown_cleanup(&self, desktops: &[String], all: bool) -> RecoveryReport {
        self.teardown_cleanup_with(desktops, all, true).await
    }

    /// [`JobRunner::teardown_cleanup`] with a choice for the history: `remove_history` false (an
    /// uninstall that keeps the desktops) leaves `history.json` of every desktop alone. When it
    /// is true the history of a desktop is removed only if the teardown completed, so a failed
    /// teardown (the desktop stays) keeps it.
    pub async fn teardown_cleanup_with(
        &self,
        desktops: &[String],
        all: bool,
        remove_history: bool,
    ) -> RecoveryReport {
        let i = &self.inner;
        {
            // Under the history write lock: a write that already passed its generation check
            // finishes first, and nothing can recreate the file after it is removed here.
            let _io = lock(&i.history_io);
            {
                let mut g = lock(&i.generations);
                if all {
                    g.0 += 1;
                }
                for d in desktops {
                    *g.1.entry(d.clone()).or_insert(0) += 1;
                }
            }
        }
        let mut jobs = Vec::new();
        let mut scoped = Vec::new();
        for (d, a) in lock(&i.active).iter() {
            if all || desktops.contains(d) {
                a.cancel.cancel(CancelReason::Cancelled);
                jobs.push(a.job_id.clone());
                scoped.push(d.clone());
            }
        }
        let started = i.mono.now_ms();
        let wait = u64::try_from(i.cfg.timing.teardown_wait.as_millis()).unwrap_or(0);
        while {
            let a = lock(&i.active);
            scoped.iter().any(|d| a.contains_key(d))
        } && i.mono.now_ms().saturating_sub(started) < wait
        {
            tokio::time::sleep(i.cfg.timing.tick).await;
        }
        let rep = Recovery {
            host: &i.host,
            env: i.env.as_ref(),
            cfg: &i.cfg,
            dirs: &i.dirs,
            audit_failures: true,
        }
        .teardown(desktops, all, &jobs)
        .await;
        // The desktops are gone (or going): a failure of their predecessor must not refuse a
        // desktop created again under the same id.
        {
            let mut st = lock(&i.recovery);
            if all {
                st.blocked.clear();
            } else {
                for d in desktops {
                    st.blocked.remove(d);
                }
            }
            st.failures = st.blocked.values().cloned().collect();
        }
        {
            let mut r = lock(&i.retried_at);
            if all {
                r.clear();
            } else {
                for d in desktops {
                    r.remove(d);
                }
            }
        }
        // The desktops are gone: so is their history, the file and the cache, under the history
        // write lock (late jobs are blocked by the generation bumped above). A teardown that
        // did not complete, or one that keeps the desktops, leaves the history alone.
        if remove_history && rep.complete {
            let _io = lock(&i.history_io);
            for d in desktops {
                if let Ok(p) = i.dirs.history_path(d) {
                    let _ = remove_record(&p);
                }
                lock(&i.history).remove(d);
                lock(&i.last).remove(d);
                i.upload.forget(d);
                lock(&i.quotas).remove(d);
            }
        }
        rep
    }

    /// The status of the latest job of `desktop`: the running one, else the last that ended
    /// (in memory only).
    pub fn status(&self, desktop: &str) -> Option<JobStatus> {
        let i = &self.inner;
        if let Some(a) = lock(&i.active).get(desktop) {
            return Some(a.status.borrow().clone());
        }
        lock(&i.last).get(desktop).cloned()
    }

    /// Cancels the active job of `desktop`; `false` when there is none.
    pub fn cancel(&self, desktop: &str) -> bool {
        match lock(&self.inner.active).get(desktop) {
            Some(a) => {
                a.cancel.cancel(CancelReason::Cancelled);
                true
            }
            None => false,
        }
    }

    /// Cancels the active job of `desktop`, of any kind, when it is `job` (32 hex digits) or
    /// when no id is given (ipc.md section 6.14). Returns at once.
    pub fn cancel_job(&self, desktop: &str, job: Option<&str>) -> CancelOutcome {
        self.cancel_job_as(desktop, job, true)
    }

    /// [`JobRunner::cancel_job`] for a caller that may not cancel a key job (`INIT`, `KEYS`:
    /// Gateway, ipc.md 6.14, decision 47). The kind is checked under the one lock that finds the
    /// active job, so a key job cannot start between the check and the cancel.
    pub fn cancel_job_as(
        &self,
        desktop: &str,
        job: Option<&str>,
        may_cancel_key_jobs: bool,
    ) -> CancelOutcome {
        match lock(&self.inner.active).get(desktop) {
            None => CancelOutcome::NoJob,
            Some(a) if !may_cancel_key_jobs && matches!(a.kind, JobKind::Init | JobKind::Keys) => {
                CancelOutcome::KeyJob
            }
            Some(a) if job.is_some_and(|j| j != a.job_id) => CancelOutcome::Mismatch,
            Some(a)
                if {
                    let s = a.status.borrow();
                    s.state == JobState::CleaningUp
                        || s.state == JobState::Finished
                        || s.outcome.is_some()
                } =>
            {
                CancelOutcome::Ending {
                    job_id: a.job_id.clone(),
                    kind: a.kind,
                }
            }
            Some(a) => {
                a.cancel.cancel(CancelReason::Cancelled);
                CancelOutcome::Cancelled {
                    job_id: a.job_id.clone(),
                    kind: a.kind,
                }
            }
        }
    }

    /// The status of the active job of `desktop`, if there is one.
    pub fn current(&self, desktop: &str) -> Option<JobStatus> {
        lock(&self.inner.active)
            .get(desktop)
            .map(|a| a.status.borrow().clone())
    }

    /// Subscribes to the active job of `desktop`: its id (32 hex digits), its kind and a receiver
    /// that changes whenever the state, the progress or the outcome does.
    pub fn watch(&self, desktop: &str) -> Option<(String, JobKind, watch::Receiver<JobStatus>)> {
        lock(&self.inner.active)
            .get(desktop)
            .map(|a| (a.job_id.clone(), a.kind, a.status.clone()))
    }

    /// What `history.json` says of the finished jobs of `desktop` (loaded on first use; a file
    /// that cannot be read is ignored and audited once).
    pub fn history(&self, desktop: &str) -> History {
        let i = &self.inner;
        let mut map = lock(&i.history);
        map.entry(desktop.to_string())
            .or_insert_with(|| self.load_history(desktop))
            .clone()
    }

    fn load_history(&self, desktop: &str) -> History {
        let i = &self.inner;
        let loaded = i
            .dirs
            .history_path(desktop)
            .map_err(|e| e.to_string())
            .and_then(|p| History::load(&p).map_err(|e| e.to_string()));
        match loaded {
            Ok(h) => h,
            Err(e) => {
                i.env.audit(&format!(
                    "backup: the history of {desktop} cannot be read and is ignored: {e}"
                ));
                History::default()
            }
        }
    }

    /// The teardown generation of `desktop` (captured when a job starts).
    fn generation(&self, desktop: &str) -> (u64, u64) {
        let g = lock(&self.inner.generations);
        (g.0, g.1.get(desktop).copied().unwrap_or(0))
    }

    /// Stages an entry: the new history is worked out from the cache and **written to disk**
    /// (outside the cache lock, in order through `history_io`), and returned; the cache does not
    /// change until [`JobRunner::publish_history`]. Nothing is staged for a desktop torn down
    /// since `generation` was taken.
    fn stage_history(
        &self,
        desktop: &str,
        generation: (u64, u64),
        entry: HistoryEntry,
        read_data_percent: Option<u32>,
    ) -> Option<History> {
        let i = &self.inner;
        let _io = lock(&i.history_io);
        if self.generation(desktop) != generation {
            return None;
        }
        let cached = lock(&i.history).get(desktop).cloned();
        let mut h = match cached {
            Some(h) => h,
            None => {
                // Cached at once, so an unreadable file is audited once, not at each write.
                let loaded = self.load_history(desktop);
                lock(&i.history)
                    .entry(desktop.to_string())
                    .or_insert_with(|| loaded.clone());
                loaded
            }
        };
        h.record(entry, read_data_percent);
        match i.dirs.history_path(desktop) {
            Ok(p) => {
                if let Err(e) = h.store(&p) {
                    i.env.audit(&format!(
                        "backup: cannot write the history of {desktop}: {e}"
                    ));
                }
            }
            Err(e) => i.env.audit(&format!(
                "backup: cannot write the history of {desktop}: {e}"
            )),
        }
        Some(h)
    }

    /// Makes a staged history visible (a quick step, so that the slow write is done before the
    /// job leaves the runner and the slot is released right after).
    fn publish_history(&self, desktop: &str, generation: (u64, u64), h: History) {
        if self.generation(desktop) == generation {
            lock(&self.inner.history).insert(desktop.to_string(), h);
        }
    }

    fn write_history(
        &self,
        desktop: &str,
        generation: (u64, u64),
        entry: HistoryEntry,
        read_data_percent: Option<u32>,
    ) {
        if let Some(h) = self.stage_history(desktop, generation, entry, read_data_percent) {
            self.publish_history(desktop, generation, h);
        }
    }

    /// Jobs that a restart of privd killed (their `job.json` was found by crash recovery) get a
    /// failed history entry, so that `BackupStatus` can report them (ipc.md section 35).
    fn note_interrupted(&self, rep: &RecoveryReport, generation: Option<(u64, u64)>) {
        let i = &self.inner;
        for (desktop, r, kept) in &rep.interrupted {
            let Some(kind) = super::slot::parse_kind(&r.kind) else {
                continue;
            };
            // A `job.json` is also left by a job that finished and whose cleanup failed: it
            // has its real entry already, which must not be overwritten.
            if self
                .history(desktop)
                .last
                .iter()
                .any(|e| e.job_id == r.job_id)
            {
                continue;
            }
            let entry = HistoryEntry {
                kind: kind_name(kind).to_string(),
                job_id: r.job_id.clone(),
                started_unix: r.started_unix,
                finished_unix: i.env.now_unix(),
                ok: false,
                failure: Some("INTERNAL".to_string()),
                repo_class: None,
                worker_error: None,
                snapshot_id: r.snapshot_id.clone(),
                recorded: false,
                files_new: 0,
                files_changed: 0,
                files_unmodified: 0,
                bytes_processed: 0,
                bytes_added: 0,
                warnings: 0,
                transfer_bytes: 0,
                target_kept: *kept,
            };
            let g = generation.unwrap_or_else(|| self.generation(desktop));
            self.write_history(desktop, g, entry, None);
            i.env.audit(&format!(
                "backup recovery: {desktop}: the {} job {} was interrupted by a restart",
                r.kind, r.job_id
            ));
        }
    }

    /// The daemon's side of the runner (audit, clock, flags), for the commands.
    pub fn env(&self) -> &Arc<E> {
        &self.inner.env
    }

    /// Whether privd manages a desktop with this id.
    pub fn desktop_known(&self, desktop: &str) -> bool {
        self.inner.env.desktop_known(desktop) && crate::privd::is_safe_desktop_id(desktop)
    }

    /// Takes **every** desktop's job slot (`SetBackupCredentials`, ipc.md 6.14 step 2): a running
    /// job holds the Drive token open, and a credential replaced under it would leave the job half
    /// on the old one. Either all slots come back or none: when one is held, the ones already taken
    /// are released and `Err` names that desktop (a job or an admission is in progress there).
    /// The guards release their slots when dropped.
    pub fn take_all_slots(&self) -> Result<Vec<SlotGuard>, String> {
        let mut ids = self.inner.env.desktops();
        ids.sort();
        let mut guards = Vec::with_capacity(ids.len());
        for id in ids {
            match self.inner.slots.take(&id) {
                Some(g) => guards.push(g),
                None => return Err(id),
            }
        }
        Ok(guards)
    }

    /// Stops the Drive helper (`systemctl stop hx-drive.service`) so that its cached token is never
    /// used again: the next job's socket activation starts it with the credential then on disk.
    /// The error text is for the journal.
    pub async fn stop_drive_helper(&self) -> Result<(), String> {
        let r = self
            .inner
            .host
            .stop_drive_service()
            .await
            .map_err(|e| e.to_string());
        // A failed stop leaves a helper that may hold the previous token; a successful one ends it.
        self.inner.helper_stale.store(r.is_err(), Ordering::SeqCst);
        r
    }

    /// Whether the Drive helper may still hold a previous token (tests).
    pub fn helper_may_be_stale(&self) -> bool {
        self.inner.helper_stale.load(Ordering::SeqCst)
    }

    /// The back-off of `desktop` while it runs (`backoff.json`); `None` when there is none or
    /// it has passed or cannot be read.
    pub fn backoff(&self, desktop: &str) -> Option<Backoff> {
        let p = self.inner.dirs.backoff_path(desktop).ok()?;
        Backoff::load(&p)
            .ok()
            .flatten()
            .filter(|b| b.until_unix > self.inner.env.now_unix())
    }

    /// The completed-backups record of `desktop` (ipc.md section 35).
    pub fn completed(&self, desktop: &str) -> Result<CompletedRecord, RecordError> {
        let p = self
            .inner
            .dirs
            .completed_path(desktop)
            .map_err(|source| RecordError::Io {
                what: "completed.json",
                source,
            })?;
        CompletedRecord::load(&p)
    }

    /// The restore target kept for `desktop`, if any (`resume.json`).
    pub fn resume_point(&self, desktop: &str) -> Result<Option<ResumeRecord>, RecordError> {
        let p = self
            .inner
            .dirs
            .resume_path(desktop)
            .map_err(|source| RecordError::Io {
                what: "resume.json",
                source,
            })?;
        ResumeRecord::load(&p)
    }

    /// Admits a job and starts it in the background (ipc.md section 26, "Admission").
    pub async fn start(&self, mut req: JobRequest) -> Result<JobHandle, StartError> {
        let i = &self.inner;
        let desktop = req.desktop_id.clone();
        // Before anything of the admission: a teardown from here on stops this job (and the
        // history of its admission-time recovery) from writing the desktop's history.
        let generation = self.generation(&desktop);
        if !lock(&i.recovery).done {
            return Err(StartError::Recovering);
        }
        if i.env.uninstalling() {
            return Err(StartError::Uninstalling);
        }
        if !i.env.desktop_known(&desktop) || !crate::privd::is_safe_desktop_id(&desktop) {
            return Err(StartError::UnknownDesktop);
        }
        let rec_err = |e: RecordError| StartError::Record(e.to_string());
        // The slot first, and the relay slots of the job: everything below is checked while
        // holding them, so that two admissions cannot clean and start at once.
        let guard = i.slots.take(&desktop).ok_or(StartError::Busy)?;
        let reserved = i
            .budget
            .clone()
            .try_acquire_many_owned(JOB_FRAME_SLOTS as u32)
            .map_err(|_| StartError::RelayBusy)?;
        // A desktop that crash recovery blocked: its cleanup is retried now, under the slot, at
        // most once every 10 s; the job is refused only if it still fails.
        let blocked = lock(&i.recovery).blocked.get(&desktop).cloned();
        if let Some(why) = blocked {
            let now_ms = i.mono.now_ms();
            let due = {
                let mut r = lock(&i.retried_at);
                match r.get(&desktop) {
                    Some(t) if now_ms.saturating_sub(*t) < BLOCKED_RETRY_MIN_MS => false,
                    _ => {
                        r.insert(desktop.clone(), now_ms);
                        true
                    }
                }
            };
            if !due {
                return Err(StartError::DesktopBlocked(why));
            }
            let r = self.retry_one(&desktop).await;
            let still = r.as_ref().err().cloned();
            self.apply_retries(vec![(desktop.clone(), r)], "the blocked desktops are clean");
            if let Some(why) = still {
                return Err(StartError::DesktopBlocked(why));
            }
        }
        // A leftover record of a job whose cleanup failed: clean it before anything else.
        let jp = i
            .dirs
            .job_path(&desktop)
            .map_err(|e| StartError::Record(e.to_string()))?;
        if jp.exists() {
            let rep = Recovery {
                host: &i.host,
                env: i.env.as_ref(),
                cfg: &i.cfg,
                dirs: &i.dirs,
                audit_failures: true,
            }
            .recover_desktop(&desktop)
            .await;
            self.note_interrupted(&rep, Some(generation));
            if !rep.complete {
                return Err(StartError::Record(
                    "a job of this desktop left objects that cannot be removed yet".into(),
                ));
            }
        }
        let kind = req.spec.kind();
        let now = i.env.now_unix();
        if req.spec.writes()
            && let Some(b) = Backoff::load(
                &i.dirs
                    .backoff_path(&desktop)
                    .map_err(|e| StartError::Record(e.to_string()))?,
            )
            .map_err(rec_err)?
            && b.until_unix > now
        {
            return Err(StartError::Backoff {
                until_unix: b.until_unix,
            });
        }
        if kind == JobKind::Backup && i.env.flags_for(&desktop).contains(&Flag::BackupTakenOver) {
            return Err(StartError::TakenOver);
        }
        // The backup key before the Drive token (ipc.md section 26, decision 20): a host that never
        // set backups up answers BACKUP_NOT_CONFIGURED and must not be told to reconnect Drive.
        if matches!(req.repo_password, RepoPassword::HostBackupKey)
            && !backup_key_present(i.cfg.credentials_dir.as_deref())
        {
            return Err(StartError::BackupKey(CredError::Missing));
        }
        // The recovery key before the token, too (ipc.md section 6.14, "The precheck"): no backup is
        // ever taken into a repository whose recovery key has not been issued and read, and a
        // repository that is gone is not found again by a job.
        if let Some(assumed) = &req.keys_assumed
            && i.keys.load(&desktop).map_err(rec_err)? != *assumed
        {
            return Err(StartError::RecordChanged);
        }
        if req.recovery_gate {
            match i.keys.load(&desktop).map_err(rec_err)? {
                None => return Err(StartError::NoRecoveryKey),
                Some(k) if k.repository_missing => return Err(StartError::NoRepository),
                Some(k) if !k.has_delivered() => return Err(StartError::NoRecoveryKey),
                Some(_) => {}
            }
        }
        if !drive_token_present(&i.cfg.drive_cred) {
            i.env.set_flag(None, Flag::DriveReconnect, true);
            i.env
                .audit("needs_attention=DRIVE_RECONNECT (the Drive token credential is missing)");
            return Err(StartError::DriveReconnect);
        }
        // A helper that may hold the previous token is stopped first; if it cannot be, the job is
        // refused rather than served on a token that `SetBackupCredentials` replaced.
        if i.helper_stale.load(Ordering::SeqCst) {
            // One admission at a time stops it; the flag is read again once the gate is ours.
            let _gate = i.helper_gate.lock().await;
            if i.helper_stale.load(Ordering::SeqCst) && self.stop_drive_helper().await.is_err() {
                return Err(StartError::HelperStale);
            }
        }
        if kind == JobKind::Backup {
            match i.host.pool_space() {
                Some((total, free))
                    if free >= 2 * GIB && free.saturating_mul(100) >= total.saturating_mul(15) => {}
                _ => return Err(StartError::DiskFull),
            }
        }
        // A restore for a caller that asked for the check: the snapshot must be one privd recorded
        // (ipc.md section 7 rule 16), under the slot.
        let recorded_bytes: Option<u64> = match &req.spec {
            JobSpec::Restore { snapshot_id, .. } if req.require_recorded_snapshot => {
                let rec = CompletedRecord::load(
                    &i.dirs
                        .completed_path(&desktop)
                        .map_err(|e| StartError::Record(e.to_string()))?,
                )
                .map_err(rec_err)?;
                Some(
                    rec.backups
                        .iter()
                        .find(|b| b.id().as_ref() == Some(snapshot_id))
                        .ok_or(StartError::UnknownSnapshot)?
                        .bytes_processed,
                )
            }
            _ => None,
        };
        // The key hint (decision 55): the host key's id, when slot 0 is the host key.
        let repo_key_id =
            if req.key_hint && matches!(req.repo_password, RepoPassword::HostBackupKey) {
                i.keys
                    .load(&desktop)
                    .map_err(rec_err)?
                    .and_then(|k| k.host_key())
            } else {
                None
            };
        // The secrets, read now and moved into the job.
        let slot0 = match std::mem::replace(&mut req.repo_password, RepoPassword::HostBackupKey) {
            RepoPassword::HostBackupKey => {
                read_backup_key(i.cfg.credentials_dir.as_deref(), i.cfg.expected_owner)?
            }
            RepoPassword::Provided(s) => s,
        };
        if req.spec.needs_new_key() && req.new_key_password.is_none() {
            return Err(StartError::Invalid("the job needs a second secret".into()));
        }
        let new_key = req.new_key_password.take();
        // Everything that is not the caller's to choose, chosen now.
        let mut raw = [0u8; 16];
        loop {
            getrandom::fill(&mut raw).map_err(|_| StartError::Internal("no randomness".into()))?;
            if raw != [0u8; 16] {
                break;
            }
        }
        let job = JobId::from_bytes(raw).map_err(|e| StartError::Internal(e.to_string()))?;
        let snapshot = (kind == JobKind::Backup).then(|| {
            let mut tail = [0u8; 2];
            let _ = getrandom::fill(&mut tail);
            format!(
                "hx-backup-{}-{:02x}{:02x}",
                crate::privd::timefmt::snapshot_stamp(now),
                tail[0],
                tail[1]
            )
        });
        // A kept restore target is resumed by a resumable restore for the **same snapshot** (the
        // helper is built on it and the worker verifies what is there). For another snapshot a
        // resume would mix two (a restore never removes files), so the kept target is discarded
        // first and the restore starts fresh. A restore that is not resumable is refused while a
        // target is kept: `resume.json` is never silently overwritten.
        let mut spec = req.spec.clone();
        let snapshot_hex = match &spec {
            JobSpec::Restore { snapshot_id, .. } => Some(hex(snapshot_id)),
            _ => None,
        };
        // The deletion of a kept target of another snapshot waits for the end of admission.
        let mut discard_after: Option<ResumeRecord> = None;
        let (target, reuse_target, target_job) = if kind == JobKind::Restore {
            let kept = ResumeRecord::load(
                &i.dirs
                    .resume_path(&desktop)
                    .map_err(|e| StartError::Record(e.to_string()))?,
            )
            .map_err(rec_err)?;
            let fresh = |job: JobId| (Some(format!("hx-restore-{}", job.hex())), false, Some(job));
            match kept {
                None => fresh(job),
                Some(k) => {
                    let JobSpec::Restore {
                        resumable,
                        verify_existing,
                        ..
                    } = &mut spec
                    else {
                        unreachable!("a restore kind has a restore spec")
                    };
                    if !*resumable {
                        return Err(StartError::ResumePending);
                    }
                    if Some(&k.snapshot_id) == snapshot_hex.as_ref() {
                        *verify_existing = true;
                        (
                            Some(k.target.clone()),
                            true,
                            JobId::from_hex(&k.job_id).ok(),
                        )
                    } else {
                        discard_after = Some(k);
                        fresh(job)
                    }
                }
            }
        } else {
            (None, false, None)
        };
        let instance = format!("{}{desktop}", i.cfg.instance_prefix);
        // A fresh target needs room for what it will hold and the pool's reserve (the larger of
        // 2 GiB and 15%); a resumed target already has its space. What it will hold is the larger
        // of the worker's own `bytes_processed` (untrusted: a compromised worker can report 0) and
        // the desktop's current disk use, which privd reads from Incus (ipc.md section 36,
        // accepted risks). An unreadable figure leaves the worker's.
        if kind == JobKind::Restore
            && !reuse_target
            && let Some(recorded) = recorded_bytes
        {
            let disk_used = i
                .host
                .desktop_facts(&instance)
                .await
                .ok()
                .flatten()
                .and_then(|f| f.disk_used_bytes)
                .unwrap_or(0);
            let bytes = recorded.max(disk_used);
            match i.host.pool_space() {
                Some((total, free))
                    if free
                        >= bytes.saturating_add((2 * GIB).max(total.saturating_mul(15) / 100)) => {}
                _ if discard_after.is_some() => return Err(StartError::DiskFullDiscard),
                _ => return Err(StartError::DiskFull),
            }
        }
        let facts = if kind == JobKind::Backup {
            Some(
                i.host
                    .desktop_facts(&instance)
                    .await
                    .map_err(|e| StartError::Host(e.to_string()))?
                    .ok_or(StartError::UnknownDesktop)?,
            )
        } else {
            None
        };
        // Only a prune needs the record, so a corrupt one does not stop a backup.
        let completed = if matches!(spec, JobSpec::ForgetPrune { .. }) {
            CompletedRecord::load(
                &i.dirs
                    .completed_path(&desktop)
                    .map_err(|e| StartError::Record(e.to_string()))?,
            )
            .map_err(rec_err)?
        } else {
            CompletedRecord::default()
        };
        let (forget_count, forget_remaining) = match &spec {
            JobSpec::ForgetPrune { retention } => {
                let all = forget_list(&completed, retention).len();
                let n = all.min(MAX_FORGET_PER_JOB);
                (
                    u32::try_from(n).unwrap_or(u32::MAX),
                    u32::try_from(all - n).unwrap_or(u32::MAX),
                )
            }
            _ => (0, 0),
        };
        let job_msg = build_job(
            &spec,
            &BuildCtx {
                job_id: raw,
                facts: facts.as_ref(),
                snapshot: snapshot.as_deref(),
                completed: &completed,
                agent_version: &i.cfg.agent_version,
                slot0_len: slot0.len(),
                slot1_len: new_key.as_ref().map(|k| k.len()),
                repo_key_id,
            },
        )
        .map_err(|e| match e {
            SpecError::Invalid(r) => StartError::Invalid(r),
            SpecError::NoFacts => StartError::UnknownDesktop,
        })?;
        // The encoded `Job` must fit its frame: refused here, before a snapshot or a helper.
        hx_ipc::repo::encode_message(
            &pb::RepoFrame {
                frame: Some(pb::repo_frame::Frame::Job(job_msg.clone())),
            },
            hx_ipc::repo::Endpoint::Worker,
        )
        .map_err(|_| StartError::Invalid("the job does not fit its frame".into()))?;
        check_run_dir(&i.cfg.run_dir, i.cfg.expected_owner).map_err(StartError::Host)?;
        let server_id = i
            .dirs
            .server_id()
            .map_err(|e| StartError::Record(e.to_string()))?;
        // The record.
        i.dirs
            .ensure_desktop_dir(&desktop)
            .map_err(|e| StartError::Record(e.to_string()))?;
        let record = JobRecord {
            format: super::slot::FORMAT,
            job_id: job.hex(),
            kind: kind_name(kind).to_string(),
            desktop_id: desktop.clone(),
            started_unix: now,
            helper: job.helper_name().to_string(),
            snapshot: snapshot.clone(),
            snapshot_id: snapshot_hex.clone(),
            target: target.clone(),
            target_job: target_job.map(|j| j.hex()),
            resumable: matches!(
                spec,
                JobSpec::Restore {
                    resumable: true,
                    ..
                }
            ),
        };
        record.store(&jp).map_err(rec_err)?;
        // Last: nothing above can refuse the job any more, so a refused job has changed nothing.
        if let Some(k) = &discard_after
            && let Err(e) = discard_kept(i, &desktop, k).await
        {
            let _ = remove_record(&jp);
            return Err(e);
        }
        let deadline = hx_ipc::repo::job_deadline(kind).unwrap_or(Duration::from_secs(600));
        let cancel = CancelToken::new();
        let initial = JobStatus {
            job_id: job.hex(),
            kind,
            desktop_id: desktop.clone(),
            started_unix: now,
            state: JobState::Starting,
            progress: None,
            paused_until_ms: None,
            outcome: None,
        };
        let (tx, rx) = watch::channel(initial);
        lock(&i.active).insert(
            desktop.clone(),
            Active {
                job_id: job.hex(),
                kind,
                cancel: cancel.clone(),
                status: rx.clone(),
            },
        );
        let folder = req
            .folder
            .clone()
            .unwrap_or_else(|| format!("hx-{}-{desktop}", &hex(&server_id)[..8]));
        let task = JobTask {
            inner: self.inner.clone(),
            job,
            raw,
            spec,
            desktop: desktop.clone(),
            instance,
            snapshot,
            target,
            reuse_target,
            target_job,
            snapshot_hex,
            job_msg,
            secrets: JobSecrets {
                slot0,
                slot1: new_key,
            },
            open: OpenParams {
                folder,
                create: kind == JobKind::Init,
                server_id,
                takeover: req.takeover,
            },
            deadline,
            cancel: cancel.clone(),
            tx,
            progress: req.progress.take(),
            guard,
            reserved,
            resumable: record.resumable,
            generation,
            disk_used: facts.as_ref().and_then(|f| f.disk_used_bytes),
            root_size: facts.as_ref().and_then(|f| f.root_size_bytes()),
            on_finish: req.on_finish.take(),
        };
        let handle = JobHandle {
            job_id: job.hex(),
            job_raw: raw,
            desktop_id: desktop,
            resumed: reuse_target,
            discarded_previous: discard_after.is_some(),
            forget_count,
            forget_remaining,
            status: rx,
            cancel,
        };
        tokio::spawn(task.run());
        Ok(handle)
    }
}

/// Deletes a kept restore target (it must still be the one the record names: the host checks the
/// marker and the creating job) and then the record.
async fn discard_kept<H: BackupHost, E: BackupEnv>(
    i: &Inner<H, E>,
    desktop: &str,
    kept: &ResumeRecord,
) -> Result<(), StartError> {
    let name = hx_provision::incus::RestoreTargetName::new(&kept.target)
        .map_err(|e| StartError::Record(e.to_string()))?;
    i.host
        .delete_restore_target(&name, JobId::from_hex(&kept.job_id).ok())
        .await
        .map_err(|e| StartError::Host(e.to_string()))?;
    let path = i
        .dirs
        .resume_path(desktop)
        .map_err(|e| StartError::Record(e.to_string()))?;
    remove_record(&path).map_err(|e| StartError::Record(e.to_string()))?;
    i.env.audit(&format!(
        "backup: the kept restore target of {desktop} was discarded"
    ));
    Ok(())
}

struct JobTask<H: BackupHost, E: BackupEnv> {
    inner: Arc<Inner<H, E>>,
    job: JobId,
    raw: [u8; 16],
    spec: JobSpec,
    desktop: String,
    instance: String,
    snapshot: Option<String>,
    target: Option<String>,
    reuse_target: bool,
    target_job: Option<JobId>,
    snapshot_hex: Option<String>,
    job_msg: pb::Job,
    secrets: JobSecrets,
    open: OpenParams,
    deadline: Duration,
    cancel: CancelToken,
    tx: watch::Sender<JobStatus>,
    progress: Option<ProgressSender>,
    guard: SlotGuard,
    reserved: OwnedSemaphorePermit,
    resumable: bool,
    generation: (u64, u64),
    /// The desktop's disk use when the job was admitted (a `BACKUP`): the quota check's
    /// first-backup estimate and the bound of the others.
    disk_used: Option<u64>,
    /// The root disk size of the desktop's configuration, when it has one.
    root_size: Option<u64>,
    /// The completion hook of the caller (W5c-4).
    on_finish: Option<FinishHook>,
}

/// What the task made, so that cleanup knows what to remove.
#[derive(Default)]
struct Made {
    snapshot: bool,
    helper_attempted: bool,
    target_attempted: bool,
    reuse_target: bool,
    helper_started_ms: Option<u64>,
}

impl<H: BackupHost, E: BackupEnv> JobTask<H, E> {
    async fn run(self) {
        let i = self.inner.clone();
        let kind = self.spec.kind();
        let job_hex = self.job.hex();
        let desktop = self.desktop.clone();
        let tx = self.tx.clone();
        i.env.audit(&format!(
            "backup job started: job={job_hex} kind={} desktop={desktop}",
            kind_name(kind)
        ));
        let outcome = self.execute().await;
        i.env.audit(&match &outcome.result {
            Ok(_) => format!(
                "backup job finished: job={job_hex} kind={} ok",
                kind_name(kind)
            ),
            Err(f) => format!(
                "backup job failed: job={job_hex} kind={} failure={}{}",
                kind_name(kind),
                f.name(),
                detail_of(f)
            ),
        });
        if outcome.permission_answers > 1 {
            i.env.audit(&format!(
                "backup job {job_hex}: the Drive helper answered PERMISSION {} times in all",
                outcome.permission_answers
            ));
        }
        // The history and the `last` status were written, the `active` entry removed and the slot
        // released inside `execute`, all before this: a watcher woken by `FINISHED` finds the job
        // in `last`.
        tx.send_modify(|s| {
            s.state = JobState::Finished;
            s.outcome = Some(outcome.clone());
        });
    }

    async fn execute(self) -> Arc<JobOutcome> {
        let Self {
            inner: i,
            job,
            raw,
            spec,
            desktop,
            instance,
            snapshot,
            target,
            job_msg,
            secrets,
            open,
            deadline,
            cancel,
            tx,
            progress,
            guard,
            reserved,
            reuse_target,
            target_job,
            snapshot_hex,
            resumable,
            generation,
            disk_used,
            root_size,
            on_finish,
        } = self;
        let kind = spec.kind();
        let job_hex = job.hex();
        let reporter = Reporter {
            status: tx.clone(),
            progress,
        };
        let mut s = Session::new(
            i.env.clone(),
            i.mono.clone(),
            i.cfg.timing,
            Arc::new(Semaphore::new(JOB_FRAME_SLOTS)),
            job_hex.clone(),
            kind,
            cancel.clone(),
            deadline,
            reporter,
        );
        s.set_upload(i.upload.clone(), desktop.clone());
        let recorded = Arc::new(AtomicBool::new(false));
        if kind == JobKind::Backup {
            let dirs = i.dirs.clone();
            let env = i.env.clone();
            let (d2, j2) = (desktop.clone(), job_hex.clone());
            let recorded = recorded.clone();
            s.set_backup_hook(Box::new(move |r, existed, relayed| {
                // Before cleanup, with fsync (ipc.md section 35).
                let Ok(path) = dirs.completed_path(&d2) else {
                    return;
                };
                if existed {
                    env.audit(&format!(
                        "backup job {j2}: the snapshot was listed or read before the job wrote it; it is not recorded"
                    ));
                    return;
                }
                // A record that cannot be read is never rewritten from nothing.
                let mut rec = match CompletedRecord::load(&path) {
                    Ok(rec) => rec,
                    Err(e) => {
                        env.audit(&format!("backup job {j2}: cannot record the backup: {e}"));
                        return;
                    }
                };
                if let Some(mut e) = entry_from_result(&j2, env.now_unix(), r) {
                    // The worker's `bytes_added` is its own report: a backup cannot have added
                    // more than the uploads the helper committed (ipc.md section 29; downloads
                    // do not count), so a forged figure cannot stay in the quota estimate.
                    e.bytes_added = e.bytes_added.min(relayed);
                    // `recorded` says that privd added the backup, not that the call ran.
                    let added = rec.add(e);
                    match rec.store(&path) {
                        Ok(()) => recorded.store(added, Ordering::SeqCst),
                        Err(e) => {
                            env.audit(&format!("backup job {j2}: cannot record the backup: {e}"));
                        }
                    }
                }
            }));
        }
        let mut made = Made {
            reuse_target,
            ..Made::default()
        };
        let mut setup: Option<Failure> = None;
        let mut end: Option<RunEnd> = None;

        s.enter_phase(1);
        // Step 2: the Drive session.
        match drive_link::open(&mut s, &i.cfg.drive_socket, &open, raw).await {
            Err(f) => setup = Some(f),
            Ok(()) => {
                // The session may now send requests of its own, the cap first.
                s.open_done();
                // The Drive helper has just used the token: it works, so the host no longer needs
                // the user to reconnect Drive (ipc.md section 26, decision 20). Only privd can
                // prove it, which is why gatewayd cannot clear the flag.
                // While the helper may hold a previous token (decision 52) the answer proves
                // nothing about the stored one: neither the flag nor `.old` is touched.
                let proven = !i.helper_stale.load(Ordering::SeqCst);
                if proven && i.env.flags_for(&desktop).contains(&Flag::DriveReconnect) {
                    i.env.set_flag(None, Flag::DriveReconnect, false);
                    i.env.audit(
                        "needs_attention=DRIVE_RECONNECT cleared (the Drive helper opened the repository)",
                    );
                }
                // The same answer proves the token that `SetBackupCredentials` stored, so the
                // credential it replaced is no longer needed for a rollback (ipc.md 2.2, 26).
                if proven {
                    match remove_old_drive_token(&i.cfg.drive_cred) {
                        Ok(true) => i.env.audit(
                            "the previous drive token credential was removed (the Drive helper opened the repository)",
                        ),
                        Ok(false) => {}
                        Err(e) => crate::privd::log::warn(&format!(
                            "cannot remove the previous drive token credential: {e}"
                        )),
                    }
                }
                if open.takeover {
                    // The new owner starts no write job for 2 minutes (ipc.md section 29).
                    if let Ok(p) = i.dirs.backoff_path(&desktop) {
                        let until =
                            i.env.now_unix() + hx_ipc::repo::TAKEOVER_QUIET_PERIOD.as_secs();
                        let _ = Backoff::extend(&p, until, BackoffReason::Takeover);
                    }
                }
            }
        }
        if setup.is_none() {
            setup = s.abort_reason();
        }

        // The quota check of a `BACKUP`, before anything is snapshotted or uploaded.
        if setup.is_none() && kind == JobKind::Backup {
            setup = quota_check(&i, &mut s, &desktop, &job_hex, disk_used, root_size).await;
            if setup.is_none() {
                setup = s.abort_reason();
            }
        }

        // Step 3: the snapshot.
        if setup.is_none()
            && let Some(name) = &snapshot
        {
            let locked = s.service(i.env.lock_desktop(&desktop, &cancel)).await;
            // A cancel or a deadline that arrived while the lock was awaited is the job's fate,
            // not a failure of the snapshot.
            match locked {
                Ok(lockg) if s.abort_reason().is_none() => {
                    let r = s.service(i.host.create_snapshot(&instance, name)).await;
                    drop(lockg);
                    made.snapshot = true;
                    if let Err(e) = r {
                        setup = Some(Failure::SnapshotFailed(e.to_string()));
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    // The lock future may end because of the cancel that the loop has not
                    // looked at yet: the cancel is the job's fate.
                    let fate = s.abort_reason().or(cancel.reason().map(|r| match r {
                        CancelReason::Deadline => Failure::Deadline,
                        _ => Failure::Cancelled,
                    }));
                    setup = Some(fate.unwrap_or(Failure::SnapshotFailed(e)));
                }
            }
            if setup.is_none() {
                setup = s.abort_reason();
            }
        }

        // Step 4: the helper.
        if setup.is_none() {
            s.enter_phase(if kind == JobKind::Backup { 2 } else { 1 });
            match std::fs::read(&i.cfg.worker_binary) {
                Ok(bytes) if !bytes.is_empty() => {
                    let plan = HelperPlan {
                        job,
                        kind: spec.host_kind(),
                        desktop_instance: instance.clone(),
                        snapshot: snapshot.clone(),
                        target: target.clone(),
                        reuse_target,
                        worker: Arc::new(bytes),
                    };
                    made.helper_attempted = true;
                    made.target_attempted = plan.kind == HostKind::Restore;
                    match s.service(i.host.create_helper(&plan)).await {
                        Ok(()) => {
                            made.helper_started_ms = Some(s.mono.now_ms());
                            if let Err(e) = s.service(i.host.start_helper(job)).await {
                                setup = Some(Failure::HelperFailed(e.to_string()));
                            }
                        }
                        Err(super::host::HostError::Precondition(p)) => {
                            setup = Some(Failure::Precondition(p));
                        }
                        Err(e) => setup = Some(Failure::HelperFailed(e.to_string())),
                    }
                }
                _ => {
                    setup = Some(Failure::Precondition(
                        "the worker binary cannot be read".into(),
                    ))
                }
            }
            if setup.is_none() {
                setup = s.abort_reason();
            }
        }

        // Steps 5 and 6: the worker link and the relay.
        if setup.is_none() {
            let started = made.helper_started_ms.unwrap_or_else(|| s.mono.now_ms());
            let sock = i.cfg.run_dir.join(format!("{job_hex}.sock"));
            match worker_link::open(&mut s, &sock, started, job_msg.clone(), secrets).await {
                Ok(()) => end = Some(s.relay().await),
                Err(f) => setup = Some(f),
            }
        }
        // What the uplink meter holds is folded into the estimate (ipc.md section 29).
        s.finish_uplink();
        // A helper whose worker ended in order (a result of any kind, no failure without grace)
        // is waited for; any other is stopped by force.
        let graceful = end
            .as_ref()
            .is_some_and(|e| e.result.is_some() && e.forced.is_none());
        let forced_failure = end.as_ref().is_some_and(|e| e.forced.is_some());
        let forced_name = end
            .as_ref()
            .and_then(|e| e.forced.as_ref().map(|f| f.name()));
        let first_err = end.as_ref().and_then(|e| e.first_err);
        let permission_answers = end.as_ref().map_or(0, |e| e.permission_answers);
        let worker_result = end.as_ref().and_then(|e| e.result.clone());
        let mut result = classify(setup, end);

        if result.is_ok()
            && let Some(n) = forced_name
        {
            i.env.audit(&format!(
                "backup job {job_hex}: a failure after the accepted result was ignored: {n}"
            ));
        }

        // The manifest of a `RESTORE_PLAN` is untrusted input.
        if let (Ok(r), JobSpec::RestorePlan { snapshot_id }) = (&result, &spec) {
            let ok = Manifest::from_slice(&r.manifest).ok().is_some_and(|m| {
                m.rustic_snapshot_id.as_deref() == Some(hex(snapshot_id).as_str())
            });
            if !ok {
                i.env.audit(&format!(
                    "backup job {job_hex}: the manifest of the plan is not valid"
                ));
                result = Err(Failure::WorkerFailed(WorkerError::Engine));
            }
        }

        // A repository that is not there (decision 56) and one that was found.
        match &result {
            Err(Failure::WorkerFailed(WorkerError::NoRepository)) if kind != JobKind::Init => {
                note_no_repository(&i, &desktop, &job_hex);
            }
            // A job that found the repository, an `INIT` that made one included.
            Ok(_) => i.keys.clear_suspect(&desktop),
            _ => {}
        }
        // The caller's completion hook, inside the slot (decision 54).
        if let Some(hook) = on_finish {
            let verdict = Finish {
                kind,
                desktop: &desktop,
                job_id: &job_hex,
                result: result.as_ref(),
                worker: worker_result.as_ref(),
            };
            if let Some(f) = hook(&verdict)
                && result.is_ok()
            {
                result = Err(f);
            }
        }

        // The effects on privd's state.
        if let Err(f) = &result {
            apply_effects(&i, &desktop, &job_hex, f);
            // What the repository said counts whatever ended the job: a cancel or a deadline
            // that came while an `AUTH_REVOKED` was already relayed does not undo it.
            if let Some(c) = first_err
                && *f != Failure::Repo(c)
            {
                apply_effects(&i, &desktop, &job_hex, &Failure::Repo(c));
            }
        }
        // A failed check raises its own alert and sets no back-off (a check only reads); a
        // check that was cancelled did not fail.
        if let Err(f) = &result
            && kind == JobKind::Check
            && check_found_damage(f)
        {
            i.env.alert(&Alert {
                kind: AlertKind::CheckFailed,
                desktop_id: desktop.clone(),
                job_id: job_hex.clone(),
            });
        }
        if let (Ok(r), JobSpec::ForgetPrune { .. }) = (&result, &spec) {
            let _ = r;
            if let Some(pb::job::Spec::ForgetPrune(fp)) = &job_msg.spec {
                let ids: Vec<[u8; 32]> = fp
                    .forget
                    .iter()
                    .filter_map(|b| <[u8; 32]>::try_from(b.as_ref()).ok())
                    .collect();
                if let Ok(path) = i.dirs.completed_path(&desktop) {
                    match CompletedRecord::load(&path) {
                        Ok(mut rec) => {
                            rec.remove(&ids);
                            let _ = rec.store(&path);
                        }
                        Err(e) => i.env.audit(&format!(
                            "backup job {job_hex}: cannot update the record: {e}"
                        )),
                    }
                }
            }
        }
        s.finish_progress(result.is_ok());

        // Step 7: cleanup, whatever happened.
        tx.send_modify(|st| st.state = JobState::CleaningUp);
        if let Some(n) = cleanup_index(kind) {
            s.enter_phase(n);
        }
        let kept_target = cleanup(
            &i,
            &mut s,
            &made,
            job,
            &desktop,
            &instance,
            snapshot.as_deref(),
            target.as_deref(),
            resumable,
            graceful,
            forced_failure,
            target_job,
            snapshot_hex.as_deref(),
        )
        .await;
        let peak_ctl_bytes = s.peak_ctl_bytes();
        let transfer_bytes = s.transfer_bytes();
        let phases = s.phase_history();
        let outcome = Arc::new(JobOutcome {
            job_id: job_hex.clone(),
            kind,
            desktop_id: desktop.clone(),
            result: result.map(|r| JobSuccess {
                result: r,
                restore_target: kept_target.clone(),
            }),
            permission_answers,
            peak_ctl_bytes,
            transfer_bytes,
            phases,
            finished_unix: i.env.now_unix(),
            recorded: recorded.load(Ordering::SeqCst),
            restore_snapshot: snapshot_hex.as_deref().and_then(parse_hex32),
            target_kept: kept_target.is_some(),
        });
        // What `BackupStatus` shows is written before the job leaves `active` (a poller sees the
        // job in one place or the other) and before its status reports `FINISHED`.
        let started_unix = tx.borrow().started_unix;
        let read_data_percent = match &spec {
            JobSpec::Check { read_data_percent } => Some(*read_data_percent),
            _ => None,
        };
        let runner = JobRunner { inner: i.clone() };
        // The slow part (the write and its fsync) is done first. What follows (publish, `last`,
        // removing `active`, releasing the slot) is a few separate quick steps, not one atomic
        // one: this narrows, and does not close, the window in which a caller that sees the job
        // in `last` still finds the slot held (JOB_RUNNING).
        let staged = runner.stage_history(
            &desktop,
            generation,
            HistoryEntry::from_outcome(&outcome, started_unix),
            read_data_percent,
        );
        let mut final_status = tx.borrow().clone();
        final_status.state = JobState::Finished;
        final_status.outcome = Some(outcome.clone());
        if let Some(h) = staged {
            runner.publish_history(&desktop, generation, h);
        }
        if self_generation(&i, &desktop) == generation {
            lock(&i.last).insert(desktop.clone(), final_status);
        }
        // The `active` entry goes before the slot is released, and only if it is this job's: a
        // waiter that starts the next job the moment the slot is free must find its own entry.
        {
            let mut a = lock(&i.active);
            if a.get(&desktop).is_some_and(|x| x.job_id == job_hex) {
                a.remove(&desktop);
            }
        }
        drop(guard);
        drop(reserved);
        outcome
    }
}

/// The first report of a job that the repository is not there is remembered; the report of a later
/// job sets `repository_missing` in `keys.json` (ipc.md decision 56).
fn note_no_repository<H: BackupHost, E: BackupEnv>(i: &Inner<H, E>, desktop: &str, job_hex: &str) {
    let Ok(Some(rec)) = i.keys.load(desktop) else {
        return;
    };
    if rec.repository_missing {
        return;
    }
    if !i.keys.note_no_repository(desktop) {
        i.env.audit(&format!(
            "backup job {job_hex}: the repository was not found (repository not found or config absent); one more report sets it missing"
        ));
        return;
    }
    i.keys.clear_suspect(desktop);
    match i.keys.update(desktop, |r| {
        if let Some(r) = r {
            r.repository_missing = true;
        }
    }) {
        Ok(()) => i.env.audit(&format!(
            "backup job {job_hex}: the repository is missing (repository not found or config absent); job commands answer NO_REPOSITORY until an Administrator runs hx-agent backup recovery-key (use --new-repository only if the repository is really gone)"
        )),
        Err(e) => i.env.audit(&format!(
            "backup job {job_hex}: cannot record that the repository is missing: {e}"
        )),
    }
}

/// Whether a failed `CHECK` found the repository damaged or unverifiable (ipc.md section 31):
/// the worker ran and said so (`ENGINE` with no repository class, or `INTEGRITY`). A cancel, a
/// revoked token, a lease held elsewhere, an unreachable Drive, a deadline or a lost link did
/// not find damage.
pub fn check_found_damage(f: &Failure) -> bool {
    matches!(
        f,
        Failure::WorkerFailed(WorkerError::Engine | WorkerError::Integrity)
            // A data read that met a missing or bad pack ends the session with that class.
            | Failure::Repo(ErrorClass::NotFound | ErrorClass::Integrity)
    )
}

fn self_generation<H: BackupHost, E: BackupEnv>(i: &Inner<H, E>, desktop: &str) -> (u64, u64) {
    let g = lock(&i.generations);
    (g.0, g.1.get(desktop).copied().unwrap_or(0))
}

fn detail_of(f: &Failure) -> String {
    match f {
        Failure::Precondition(t)
        | Failure::SnapshotFailed(t)
        | Failure::HelperFailed(t)
        | Failure::WorkerProtocol(t)
        | Failure::DriveProtocol(t)
        | Failure::Internal(t) => format!(" detail=\"{}\"", t.replace('"', "'")),
        Failure::Repo(c) => format!(" class={c:?}"),
        Failure::WorkerFailed(e) => format!(" worker_error={e:?}"),
        Failure::Silent(l) => format!(" link={l:?}"),
        _ => String::new(),
    }
}

fn apply_effects<H: BackupHost, E: BackupEnv>(
    i: &Inner<H, E>,
    desktop: &str,
    job_hex: &str,
    f: &Failure,
) {
    let e = effects_of(f);
    if e.drive_reconnect {
        i.env.set_flag(None, Flag::DriveReconnect, true);
        i.env
            .audit("needs_attention=DRIVE_RECONNECT (the Drive token is revoked)");
    }
    if e.taken_over {
        i.env.set_flag(Some(desktop), Flag::BackupTakenOver, true);
        i.env
            .audit("needs_attention=BACKUP_TAKEN_OVER (another server owns the repository)");
    }
    if let Some(reason) = e.backoff
        && let Ok(p) = i.dirs.backoff_path(desktop)
    {
        let until = i.env.now_unix() + i.cfg.timing.backoff.as_secs();
        if let Err(err) = Backoff::extend(&p, until, reason) {
            i.env.audit(&format!(
                "backup job {job_hex}: cannot record the back-off: {err}"
            ));
        }
    }
    if e.alert_integrity {
        i.env.alert(&Alert {
            kind: AlertKind::Integrity,
            desktop_id: desktop.to_string(),
            job_id: job_hex.to_string(),
        });
    }
    if e.alert_drive_full {
        i.env.alert(&Alert {
            kind: AlertKind::DriveFull,
            desktop_id: desktop.to_string(),
            job_id: job_hex.to_string(),
        });
    }
}

/// The quota check of a `BACKUP` (ipc.md section 29, "The quota check"): after `OpenRepo` and
/// before the snapshot, so a refusal costs nothing. Returns the failure that ends the job, if any.
///
/// * `free = limit - usage` with saturating arithmetic; `limit` 0 is unlimited; `usage` above
///   `limit` leaves nothing free. The figures are the Drive helper's and untrusted.
/// * Short of the estimate: `QUOTA_SHORT` (effects: the owner alert `DRIVE_FULL`, no back-off).
/// * `Quota` failed with `AUTH_REVOKED` or `LEASE_HELD`: the job fails with that class and the
///   usual effects of section 31 follow.
/// * Any other class, no answer in 60 s or a link that cannot take the request: the check is
///   skipped and the skip is audited.
async fn quota_check<H: BackupHost, E: BackupEnv>(
    i: &Inner<H, E>,
    s: &mut Session<E>,
    desktop: &str,
    job_hex: &str,
    disk_used: Option<u64>,
    root_size: Option<u64>,
) -> Option<Failure> {
    let rec = match i
        .dirs
        .completed_path(desktop)
        .map_err(|e| e.to_string())
        .and_then(|p| CompletedRecord::load(&p).map_err(|e| e.to_string()))
    {
        Ok(r) => Some(r),
        Err(e) => {
            i.env.audit(&format!(
                "backup job {job_hex}: the record of completed backups cannot be read ({e}); the quota check uses the estimate of a first backup"
            ));
            None
        }
    };
    let estimate = quota_estimate(rec.as_ref(), disk_used, root_size);
    match s.query_quota().await {
        QuotaReply::Answer {
            limit,
            usage,
            usage_in_trash,
        } => {
            lock(&i.quotas).insert(
                desktop.to_string(),
                QuotaInfo {
                    limit,
                    usage,
                    usage_in_trash,
                    checked_unix: i.env.now_unix(),
                    estimate,
                },
            );
            // 0 is unlimited; a usage above the limit leaves nothing.
            if limit != 0 {
                let free = limit.saturating_sub(usage);
                if free < estimate {
                    i.env.audit(&format!(
                        "backup job {job_hex}: the Drive has {free} bytes free and the backup may need {estimate} (QUOTA_SHORT)"
                    ));
                    return Some(Failure::QuotaShort);
                }
            }
            None
        }
        QuotaReply::Error(c @ (ErrorClass::AuthRevoked | ErrorClass::LeaseHeld)) => {
            s.note_repo_error(c);
            Some(Failure::Repo(c))
        }
        QuotaReply::Error(c) => {
            i.env.audit(&format!(
                "backup job {job_hex}: the quota check was skipped (the Drive helper answered {c:?})"
            ));
            None
        }
        QuotaReply::TimedOut => {
            // A cancel or a deadline that ended the wait is the job's fate, not a skipped check.
            if s.abort_reason().is_none() {
                i.env.audit(&format!(
                    "backup job {job_hex}: the quota check was skipped (no answer within 60 s)"
                ));
            }
            None
        }
        QuotaReply::NotSent => {
            i.env.audit(&format!(
                "backup job {job_hex}: the quota check was skipped (the Drive link cannot take the request)"
            ));
            None
        }
    }
}

/// Step 7 of ipc.md section 26. Returns the name of a restore target that was kept.
#[allow(clippy::too_many_arguments)]
async fn cleanup<H: BackupHost, E: BackupEnv>(
    i: &Inner<H, E>,
    s: &mut Session<E>,
    made: &Made,
    job: JobId,
    desktop: &str,
    instance: &str,
    snapshot: Option<&str>,
    target: Option<&str>,
    resumable: bool,
    graceful: bool,
    forced_failure: bool,
    target_job: Option<JobId>,
    snapshot_hex: Option<&str>,
) -> Option<String> {
    let job_hex = job.hex();
    let mut leftovers = false;
    let note = |what: String| {
        i.env
            .audit(&format!("backup job {job_hex}: cleanup: {what}"));
    };
    // (a) the links
    let drive_ok = s.drive_lost_class().is_none();
    if let Some(l) = s.worker.as_mut() {
        l.close(false);
    }
    // `Bye` whenever the Drive session is healthy (a cancelled or failed job included), and
    // not after a failure without grace.
    if let Some(l) = s.drive.as_mut() {
        l.close(drive_ok && !forced_failure);
    }
    // (b) the helper
    if made.helper_attempted {
        let r = if graceful {
            s.service(i.host.finish_helper(job, i.cfg.timing.helper_finish))
                .await
                .map(|_| ())
        } else {
            s.service(i.host.force_delete_helper(job)).await.map(|_| ())
        };
        if let Err(e) = r {
            leftovers = true;
            note(format!("the helper could not be deleted: {e}"));
        }
    }
    // (c) the socket
    match crate::privd::cmd::uninstall::unlink_beneath(
        &i.cfg.run_dir.join(format!("{job_hex}.sock")),
    ) {
        Ok(_) => {}
        Err(e) => {
            leftovers = true;
            note(format!("the socket could not be removed: {e}"));
        }
    }
    // (d) the snapshot
    if made.snapshot
        && let Some(name) = snapshot
        && let Err(e) = s.service(i.host.delete_snapshot(instance, name)).await
    {
        leftovers = true;
        note(format!("the snapshot could not be deleted: {e}"));
    }
    // (e) the restore target
    let mut kept = None;
    // Only a target that exists is kept or deleted: a precondition that failed before the
    // target was created leaves nothing to record.
    let target_exists = match target {
        Some(t) if made.target_attempted => i.host.restore_target_exists(t).await.unwrap_or(true),
        _ => false,
    };
    if !target_exists
        && made.reuse_target
        && let Ok(p) = i.dirs.resume_path(desktop)
    {
        // The kept target has vanished (deleted outside privd): the job fails once, and the
        // record is cleared so that the next restore can start.
        let _ = remove_record(&p);
        note("the kept restore target is gone; resume.json was cleared".to_string());
    }
    if target_exists
        && let Some(t) = target
        && let Ok(name) = hx_provision::incus::RestoreTargetName::new(t)
    {
        if resumable {
            match i.dirs.resume_path(desktop) {
                Ok(p) => match ResumeRecord::new(
                    target_job.unwrap_or(job),
                    &name,
                    snapshot_hex.unwrap_or_default(),
                )
                .store(&p)
                {
                    Ok(()) => kept = Some(t.to_string()),
                    Err(e) => {
                        leftovers = true;
                        note(format!("resume.json: {e}"));
                    }
                },
                Err(e) => {
                    leftovers = true;
                    note(format!("resume.json: {e}"));
                }
            }
        } else if let Err(e) = i.host.delete_restore_target(&name, Some(job)).await {
            leftovers = true;
            note(format!("the restore target could not be deleted: {e}"));
        }
    }
    // (f) the record
    if !leftovers
        && let Ok(p) = i.dirs.job_path(desktop)
        && let Err(e) = remove_record(&p)
    {
        note(format!("job.json could not be removed: {e}"));
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(ok: bool, err: WorkerError) -> pb::JobResult {
        pb::JobResult {
            ok,
            error: if ok { 0 } else { err as i32 },
            ..Default::default()
        }
    }

    fn end(result: Option<pb::JobResult>) -> RunEnd {
        RunEnd {
            result,
            ..RunEnd::default()
        }
    }

    #[test]
    fn privd_classifies_by_what_it_relayed_not_by_the_workers_claim() {
        // The worker says ENGINE; privd relayed AUTH_REVOKED.
        let mut e = end(Some(res(false, WorkerError::Engine)));
        e.first_err = Some(ErrorClass::AuthRevoked);
        assert_eq!(
            classify(None, Some(e)),
            Err(Failure::Repo(ErrorClass::AuthRevoked))
        );
        // No relayed error: the worker's own error stands, REPO without a record is INTERNAL.
        assert_eq!(
            classify(
                None,
                Some(end(Some(res(false, WorkerError::WrongPassword))))
            ),
            Err(Failure::WorkerFailed(WorkerError::WrongPassword))
        );
        assert_eq!(
            classify(None, Some(end(Some(res(false, WorkerError::Repo))))),
            Err(Failure::Repo(ErrorClass::Internal))
        );
    }

    #[test]
    fn a_success_that_was_on_its_way_beats_a_cancel_and_a_deadline() {
        for reason in [Failure::Cancelled, Failure::Deadline] {
            let mut e = end(Some(res(true, WorkerError::Unspecified)));
            e.drain = Some(reason.clone());
            assert!(classify(None, Some(e)).is_ok());
            let mut e = end(Some(res(false, WorkerError::Cancelled)));
            e.drain = Some(reason.clone());
            assert_eq!(classify(None, Some(e)), Err(reason));
        }
    }

    #[test]
    fn forced_failures_and_setup_failures_win_and_no_result_is_a_helper_failure() {
        // A failure without grace that follows an accepted success does not undo it (L2).
        let mut e = end(Some(res(true, WorkerError::Unspecified)));
        e.forced = Some(Failure::Silent(crate::privd::backup::LinkName::Drive));
        assert!(classify(None, Some(e)).is_ok());
        let mut e = end(Some(res(false, WorkerError::Engine)));
        e.forced = Some(Failure::Integrity);
        assert_eq!(classify(None, Some(e)), Err(Failure::Integrity));
        assert_eq!(
            classify(Some(Failure::Unavailable), None),
            Err(Failure::Unavailable)
        );
        let mut e = end(None);
        e.worker_gone = true;
        assert!(matches!(
            classify(None, Some(e)),
            Err(Failure::HelperFailed(_))
        ));
        let mut e = end(None);
        e.drain = Some(Failure::Repo(ErrorClass::AuthRevoked));
        assert_eq!(
            classify(None, Some(e)),
            Err(Failure::Repo(ErrorClass::AuthRevoked))
        );
    }

    #[test]
    fn the_effects_of_each_class_are_the_table_of_section_31() {
        let e = effects_of(&Failure::Repo(ErrorClass::AuthRevoked));
        assert!(e.drive_reconnect && !e.taken_over && e.backoff.is_none());
        let e = effects_of(&Failure::Repo(ErrorClass::LeaseHeld));
        assert!(e.taken_over && !e.drive_reconnect);
        assert_eq!(
            effects_of(&Failure::Repo(ErrorClass::DailyLimit)).backoff,
            Some(BackoffReason::DailyLimit)
        );
        for f in [Failure::PolicyDenied, Failure::TooLarge] {
            assert!(effects_of(&f).backoff.is_some());
            assert!(!effects_of(&f).alert_integrity);
        }
        for f in [
            Failure::Integrity,
            Failure::WorkerFailed(WorkerError::Integrity),
        ] {
            let e = effects_of(&f);
            assert!(
                e.alert_integrity && e.backoff == Some(BackoffReason::Integrity),
                "{f:?}"
            );
        }
        // A short Drive raises its alert and nothing else: no back-off, no attention flag.
        assert_eq!(
            effects_of(&Failure::QuotaShort),
            Effects {
                alert_drive_full: true,
                ..Effects::default()
            }
        );
        for f in [
            Failure::Repo(ErrorClass::Transient),
            Failure::Repo(ErrorClass::RateLimited),
            Failure::Repo(ErrorClass::QuotaExceeded),
            Failure::Repo(ErrorClass::Permission),
            Failure::Unavailable,
            Failure::Cancelled,
            Failure::Deadline,
        ] {
            assert_eq!(effects_of(&f), Effects::default(), "{f:?}");
        }
    }
}
