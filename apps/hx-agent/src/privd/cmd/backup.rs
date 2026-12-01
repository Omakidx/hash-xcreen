//! The backup and restore commands (ipc.md section 6.14): `BackupRun`, `BackupCancel`,
//! `BackupStatus`, `ListBackups`, `VerifyBackup`, `PruneBackups`, `RestoreStart`, `RestoreStatus`
//! and `DiscardRestore` (W5b-1), and `SetClientPresence` (W5b-2), thin over the job runner of
//! [`crate::privd::backup`].
//!
//! The functions are generic over the runner's host and env, so the daemon calls them with its
//! own runner and the tests with a runner over fakes.
//!
//! * **No request takes a path, a snapshot name, a repository location or a secret.** The one
//!   repository identifier a caller supplies is a snapshot id that privd recorded
//!   (`RestoreStart`, checked by the runner under the job slot).
//! * **Jobs are detached.** A request that is cancelled, past its deadline or closed never
//!   cancels a job: the check for a cancel happens before admission begins, and once the runner
//!   has been asked the command waits for its answer whatever happens to the request.
//! * **What Gateway sees is numbers, enums and hashes.** `BackupRecovery.reason` and
//!   `RestorePoint.target` are filled for Admin only.

use bytes::Bytes;
use hx_ipc::privd::pb::{self, ErrorDetail, Role, response};
use hx_ipc::privd::{DEFAULT_LIST_BACKUPS, MAX_BACKUP_TEXT_LEN, MAX_LAST_JOBS};
use hx_ipc::repo::pb::JobKind;
use hx_ipc::text::sanitize_text;

use crate::privd::audit::role_name;
use crate::privd::backup::completed::Retention;
use crate::privd::backup::history::{History, HistoryEntry};
use crate::privd::backup::progress::JobProgress;
use crate::privd::backup::runner::{
    CancelOutcome, JobHandle, JobRequest, JobRunner, RepoPassword, StartError,
};
use crate::privd::backup::slot::{BackoffReason, hex, kind_name, parse_hex16, parse_hex32};
use crate::privd::backup::spec::{BackupParams, JobSpec};
use crate::privd::backup::{BackupEnv, JobState, JobStatus, host::BackupHost};
use crate::privd::daemon::{Ctx, Reply};
use crate::privd::error::CmdError;
use crate::privd::log;

// ----- errors --------------------------------------------------------------------------------

/// The answer for a job that was not admitted (the table of ipc.md section 6.14). The texts are
/// privd's own; Incus text and recovery reasons go to the journal only.
pub fn start_error<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    desktop: &str,
    e: StartError,
) -> CmdError {
    let retry = |mut c: CmdError, ms: u32| {
        c.retryable = true;
        c.retry_after_ms = ms;
        c
    };
    match e {
        StartError::Recovering => retry(
            CmdError::unavailable("backup crash recovery has not finished")
                .with_detail(ErrorDetail::BackupRecovering),
            5_000,
        ),
        StartError::DesktopBlocked(why) => {
            log::warn(&format!(
                "backup recovery of {desktop} is still blocked: {why}"
            ));
            retry(
                CmdError::precondition(
                    ErrorDetail::BackupRecovering,
                    "this desktop's backup cleanup is being repeated; try again shortly",
                ),
                10_000,
            )
        }
        StartError::Uninstalling => {
            CmdError::precondition(ErrorDetail::Uninstalling, "an uninstall has begun")
        }
        StartError::UnknownDesktop => CmdError::not_found("unknown desktop"),
        StartError::RelayBusy => retry(
            CmdError::exhausted("the backup relay is busy with other desktops' jobs", 0)
                .with_detail(ErrorDetail::JobRunning),
            0,
        ),
        StartError::DiskFullDiscard => CmdError::exhausted(
            "the storage pool has too little free space; discard the kept restore target first (DiscardRestore)",
            0,
        )
        .with_detail(ErrorDetail::Pool),
        StartError::Busy => {
            let msg = match runner.current(desktop) {
                Some(s) => format!(
                    "a {} job is already running for this desktop",
                    kind_name(s.kind)
                ),
                None => "an admission or a discard of this desktop is in progress".to_string(),
            };
            retry(
                CmdError::exhausted(msg, 0).with_detail(ErrorDetail::JobRunning),
                0,
            )
        }
        StartError::Backoff { until_unix } => {
            let ms = until_unix
                .saturating_sub(runner.env().now_unix())
                .saturating_mul(1000);
            retry(
                CmdError::precondition(
                    ErrorDetail::BackupBackoff,
                    "writing backup jobs are refused for now",
                ),
                u32::try_from(ms).unwrap_or(u32::MAX),
            )
        }
        StartError::TakenOver => CmdError::precondition(
            ErrorDetail::NeedsAttention,
            "this backup is now used by another server",
        ),
        StartError::DriveReconnect => CmdError::precondition(
            ErrorDetail::NeedsAttention,
            "Google Drive must be connected again",
        ),
        StartError::DiskFull => {
            CmdError::exhausted("the storage pool has too little free space for this job", 0)
                .with_detail(ErrorDetail::Pool)
        }
        StartError::BackupKey(_) => CmdError::precondition(
            ErrorDetail::BackupNotConfigured,
            "backups are not set up on this server",
        ),
        // `GenerateRecoveryKey` plans again; any other command never sets `keys_assumed`.
        StartError::RecordChanged => retry(
            CmdError::unavailable("the record of keys changed; try again"),
            0,
        ),
        StartError::NoRecoveryKey => CmdError::precondition(
            ErrorDetail::BackupNotConfigured,
            "no recovery key has been issued and read for this desktop yet (GenerateRecoveryKey)",
        ),
        StartError::NoRepository => CmdError::precondition(
            ErrorDetail::NoRepository,
            "the repository is marked missing; an Administrator runs hx-agent backup recovery-key first (use --new-repository only if the repository is really gone)",
        ),
        StartError::ResumePending => CmdError::precondition(
            ErrorDetail::RestorePending,
            "a restore target is kept; discard it first",
        ),
        StartError::UnknownSnapshot => {
            CmdError::not_found("that snapshot is not one of the recorded backups")
        }
        StartError::Record(m) => {
            log::warn(&format!("backup record of {desktop}: {m}"));
            CmdError::precondition(
                ErrorDetail::BackupRecord,
                "a backup record of this desktop cannot be read or written",
            )
        }
        StartError::Invalid(r) => CmdError::invalid(r),
        StartError::HelperStale => retry(
            CmdError::unavailable(
                "the Drive helper still holds the previous token and could not be stopped; try again shortly",
            ),
            5_000,
        ),
        StartError::Host(m) => {
            log::error(&format!("backup admission for {desktop}: {m}"));
            CmdError::unavailable("the host could not start the job; see the journal")
        }
        StartError::Internal(m) => {
            log::error(&format!("backup admission for {desktop}: {m}"));
            CmdError::internal("the job could not be started; see the journal")
        }
    }
}

// ----- mapping -------------------------------------------------------------------------------

fn kind_pb(k: JobKind) -> pb::BackupJobKind {
    // `BackupJobKind` mirrors `hx.repo.v1.JobKind` value for value (a test checks it).
    pb::BackupJobKind::try_from(k as i32).unwrap_or(pb::BackupJobKind::Unspecified)
}

fn state_pb(s: JobState) -> pb::BackupJobState {
    match s {
        JobState::Starting => pb::BackupJobState::Starting,
        JobState::Running => pb::BackupJobState::Running,
        JobState::Cancelling => pb::BackupJobState::Cancelling,
        JobState::CleaningUp => pb::BackupJobState::CleaningUp,
        JobState::Finished => pb::BackupJobState::Finished,
    }
}

/// The wire value of a failure name (ipc.md section 26).
pub fn failure_pb(name: &str) -> pb::BackupFailure {
    use pb::BackupFailure as F;
    match name {
        "PRECONDITION" => F::Precondition,
        "SNAPSHOT_FAILED" => F::SnapshotFailed,
        "HELPER_FAILED" => F::HelperFailed,
        "WORKER_PROTOCOL" => F::WorkerProtocol,
        "DRIVE_PROTOCOL" => F::DriveProtocol,
        "WORKER_FAILED" => F::WorkerFailed,
        "REPO" => F::Repo,
        "CANCELLED" => F::Cancelled,
        "DEADLINE" => F::Deadline,
        "SILENT" => F::Silent,
        "GUARD" => F::Guard,
        "POLICY_DENIED" => F::PolicyDenied,
        "INTEGRITY" => F::Integrity,
        "TOO_LARGE" => F::TooLarge,
        "UNAVAILABLE" => F::Unavailable,
        "INTERNAL" => F::Internal,
        "QUOTA_SHORT" => F::QuotaShort,
        _ => F::Unspecified,
    }
}

fn backoff_pb(r: BackoffReason) -> pb::BackoffReason {
    match r {
        BackoffReason::DailyLimit => pb::BackoffReason::DailyLimit,
        BackoffReason::PolicyDenied => pb::BackoffReason::PolicyDenied,
        BackoffReason::Integrity => pb::BackoffReason::Integrity,
        BackoffReason::TooLarge => pb::BackoffReason::TooLarge,
        BackoffReason::Takeover => pb::BackoffReason::Takeover,
    }
}

fn bytes16(hex_id: &str) -> Bytes {
    parse_hex16(hex_id)
        .map(|b| Bytes::copy_from_slice(&b))
        .unwrap_or_default()
}

/// A running job (`current`).
fn job_of_status(s: &JobStatus) -> pb::BackupJob {
    pb::BackupJob {
        job_id: bytes16(&s.job_id),
        kind: kind_pb(s.kind) as i32,
        state: state_pb(s.state) as i32,
        started_unix: s.started_unix,
        progress: s.progress.map(|p: JobProgress| p.to_pb(0)),
        paused_until_ms: s.paused_until_ms.unwrap_or(0),
        outcome: None,
    }
}

/// A finished job (`last`), from `history.json`.
fn job_of_entry(e: &HistoryEntry) -> pb::BackupJob {
    pb::BackupJob {
        job_id: bytes16(&e.job_id),
        kind: e.job_kind().map_or(0, |k| kind_pb(k) as i32),
        state: pb::BackupJobState::Finished as i32,
        started_unix: e.started_unix,
        progress: None,
        paused_until_ms: 0,
        outcome: Some(outcome_of_entry(e)),
    }
}

fn outcome_of_entry(e: &HistoryEntry) -> pb::BackupOutcome {
    let counted = e.ok && e.job_kind() == Some(JobKind::Backup);
    pb::BackupOutcome {
        ok: e.ok,
        failure: e
            .failure
            .as_deref()
            .map_or(pb::BackupFailure::Unspecified, failure_pb) as i32,
        // `BackupErrorClass` and `BackupWorkerError` mirror the repository link's enums.
        repo_class: e.error_class().map_or(0, |c| c as i32),
        worker_error: e.worker_error_value().map_or(0, |w| w as i32),
        snapshot_id: e
            .snapshot()
            .map(|s| Bytes::copy_from_slice(&s))
            .unwrap_or_default(),
        recorded: e.recorded,
        counters: counted.then_some(pb::BackupCounters {
            files_new: e.files_new,
            files_changed: e.files_changed,
            files_unmodified: e.files_unmodified,
            bytes_processed: e.bytes_processed,
            bytes_added: e.bytes_added,
            warnings: e.warnings,
        }),
        transfer_bytes: e.transfer_bytes,
        target_kept: e.target_kept,
        finished_unix: e.finished_unix,
    }
}

fn recovery_of<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    role: Role,
    desktop: &str,
) -> pb::BackupRecovery {
    let st = runner.recovery_state();
    let blocked = st.blocked.get(desktop);
    // The reason can embed Incus text: Admin only.
    let reason = (role == Role::Admin)
        .then(|| {
            blocked
                .cloned()
                .or_else(|| st.failures.iter().next().cloned())
        })
        .flatten()
        .map(|r| sanitize_text(&r, MAX_BACKUP_TEXT_LEN));
    pb::BackupRecovery {
        done: st.done,
        desktop_blocked: blocked.is_some(),
        attempts: st.attempts,
        reason,
    }
}

fn arr16(b: &[u8]) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(b).ok()
}

/// The 32-hex form of a request's `job_id`, `None` when it is empty.
fn job_filter(job_id: &[u8]) -> Result<Option<String>, CmdError> {
    if job_id.is_empty() {
        return Ok(None);
    }
    arr16(job_id)
        .map(|b| Some(hex(&b)))
        .ok_or_else(|| CmdError::invalid("job_id: 16 bytes"))
}

fn known<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    desktop: &str,
) -> Result<(), CmdError> {
    if runner.desktop_known(desktop) {
        Ok(())
    } else {
        Err(CmdError::not_found("unknown desktop"))
    }
}

// ----- starting jobs -------------------------------------------------------------------------

/// Admits a job and audits the request. A cancel that arrived before this point is `CANCELLED`
/// and starts nothing; once the runner is asked, the job is admitted whatever the request does.
async fn start_job<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &Ctx,
    command: &str,
    desktop: &str,
    spec: JobSpec,
    require_recorded_snapshot: bool,
) -> Result<JobHandle, CmdError> {
    ctx.check_cancelled()?;
    let handle = runner
        .start(JobRequest {
            desktop_id: desktop.to_string(),
            spec,
            repo_password: RepoPassword::HostBackupKey,
            new_key_password: None,
            takeover: false,
            folder: None,
            progress: None,
            require_recorded_snapshot,
            // The precheck of ipc.md 6.14: no job of these commands runs while no recovery key is
            // delivered; the hint names the host key's id (decision 55).
            recovery_gate: true,
            key_hint: true,
            on_finish: None,
            keys_assumed: None,
        })
        .await
        .map_err(|e| start_error(runner, desktop, e))?;
    runner.env().audit(&format!(
        "backup job {} requested: {command} by {} desktop={desktop}",
        handle.job_id,
        role_name(ctx.role)
    ));
    Ok(handle)
}

/// `BackupRun` (class A): a `BACKUP` with privd's own spec (no excludes, `COMPLETE`, tag
/// `manual`, the host's backup key).
pub async fn backup_run<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::BackupRunRequest,
) -> Result<Reply, CmdError> {
    let h = start_job(
        runner,
        ctx,
        "BackupRun",
        &r.desktop_id,
        JobSpec::Backup(BackupParams::default()),
        false,
    )
    .await?;
    Ok(response::Result::BackupRun(pb::BackupRunResult {
        job_id: Bytes::copy_from_slice(&h.job_raw),
    }))
}

/// `VerifyBackup` (class A): a `CHECK`. It reads only, so a back-off does not refuse it.
pub async fn verify_backup<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::VerifyBackupRequest,
) -> Result<Reply, CmdError> {
    if r.read_data_percent > 100 {
        return Err(CmdError::invalid("read_data_percent: 0 to 100"));
    }
    let h = start_job(
        runner,
        ctx,
        "VerifyBackup",
        &r.desktop_id,
        JobSpec::Check {
            read_data_percent: r.read_data_percent,
        },
        false,
    )
    .await?;
    Ok(response::Result::VerifyBackup(pb::VerifyBackupResult {
        job_id: Bytes::copy_from_slice(&h.job_raw),
    }))
}

/// `PruneBackups` (class A): a `FORGET_PRUNE` whose `forget` list comes from privd's record.
pub async fn prune_backups<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::PruneBackupsRequest,
) -> Result<Reply, CmdError> {
    let retention = match pb::RetentionPreset::try_from(r.retention) {
        Ok(pb::RetentionPreset::Every12h) => Retention::EVERY_12H,
        Ok(pb::RetentionPreset::Every24h) => Retention::EVERY_24H,
        _ => return Err(CmdError::invalid("retention: EVERY_12H or EVERY_24H")),
    };
    let h = start_job(
        runner,
        ctx,
        "PruneBackups",
        &r.desktop_id,
        JobSpec::ForgetPrune { retention },
        false,
    )
    .await?;
    Ok(response::Result::PruneBackups(pb::PruneBackupsResult {
        job_id: Bytes::copy_from_slice(&h.job_raw),
        forget_count: h.forget_count,
        forget_remaining: h.forget_remaining,
    }))
}

/// `RestoreStart` (class A): a `RESTORE` of a snapshot privd recorded, into a temporary target.
/// A drill is not resumable (its target is deleted afterwards); anything else is.
pub async fn restore_start<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::RestoreStartRequest,
) -> Result<Reply, CmdError> {
    let snapshot_id = <[u8; 32]>::try_from(r.snapshot_id.as_ref())
        .map_err(|_| CmdError::invalid("snapshot_id: 32 bytes"))?;
    let h = start_job(
        runner,
        ctx,
        "RestoreStart",
        &r.desktop_id,
        JobSpec::Restore {
            snapshot_id,
            verify_existing: false,
            resumable: !r.drill,
        },
        true,
    )
    .await?;
    Ok(response::Result::RestoreStart(pb::RestoreStartResult {
        job_id: Bytes::copy_from_slice(&h.job_raw),
        resumed: h.resumed,
        discarded_previous: h.discarded_previous,
    }))
}

// ----- cancel and discard --------------------------------------------------------------------

/// `BackupCancel` (class A): cancels the active job of any kind and returns at once.
pub async fn backup_cancel<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::BackupCancelRequest,
) -> Result<Reply, CmdError> {
    known(runner, &r.desktop_id)?;
    let want = job_filter(&r.job_id)?;
    // A key job (only `GenerateRecoveryKey` starts one) cannot be cancelled by Gateway: a
    // compromised gatewayd could cancel it after the worker added a key and repeat (ipc.md 6.14,
    // decision 47). Whichever job the request names; the runner decides under its lock.
    let outcome = runner.cancel_job_as(&r.desktop_id, want.as_deref(), ctx.role != Role::Gateway);
    cancel_answer(runner, ctx, outcome)
}

fn cancel_answer<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &Ctx,
    outcome: CancelOutcome,
) -> Result<Reply, CmdError> {
    match outcome {
        CancelOutcome::KeyJob => Err(CmdError::precondition(
            ErrorDetail::KeyJob,
            "a recovery key job is running and only an Administrator can cancel it",
        )),
        CancelOutcome::NoJob => Ok(response::Result::BackupCancel(pb::BackupCancelResult {
            cancelled: false,
            job_id: Bytes::new(),
            kind: pb::BackupJobKind::Unspecified as i32,
        })),
        CancelOutcome::Mismatch => Err(CmdError::not_found("the active job is not that job")),
        // Already cleaning up: it is ending anyway, nothing was cancelled and nothing is audited.
        CancelOutcome::Ending { job_id, kind } => {
            Ok(response::Result::BackupCancel(pb::BackupCancelResult {
                cancelled: false,
                job_id: bytes16(&job_id),
                kind: kind_pb(kind) as i32,
            }))
        }
        CancelOutcome::Cancelled { job_id, kind } => {
            runner.env().audit(&format!(
                "backup job {job_id} cancel requested by {}",
                role_name(ctx.role)
            ));
            Ok(response::Result::BackupCancel(pb::BackupCancelResult {
                cancelled: true,
                job_id: bytes16(&job_id),
                kind: kind_pb(kind) as i32,
            }))
        }
    }
}

/// `DiscardRestore` (class A): deletes the kept restore target and its record. It converges and
/// runs to its end once started.
pub async fn discard_restore<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::DiscardRestoreRequest,
) -> Result<Reply, CmdError> {
    known(runner, &r.desktop_id)?;
    ctx.check_cancelled()?;
    let discarded = runner
        .discard_resume(&r.desktop_id)
        .await
        .map_err(|e| start_error(runner, &r.desktop_id, e))?;
    Ok(response::Result::DiscardRestore(pb::DiscardRestoreResult {
        discarded,
    }))
}

/// `SetClientPresence` (class A): gatewayd says whether a client holds the desktop's session.
/// It can only make privd slow the desktop's uploads to the cap or lift it (never pause them or
/// set another rate), and it expires on its own after 15 minutes. The answer is the cap now
/// applied, bytes a second (0 = unlimited). An unknown desktop is `NOT_FOUND`. The runner audits
/// the changes of the cap, once each.
pub async fn set_client_presence<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    _ctx: &mut Ctx,
    r: pb::SetClientPresenceRequest,
) -> Result<Reply, CmdError> {
    known(runner, &r.desktop_id)?;
    let cap = runner.set_client_presence(&r.desktop_id, r.active);
    Ok(response::Result::SetClientPresence(
        pb::SetClientPresenceResult {
            upload_cap_bps: cap,
        },
    ))
}

// ----- reading -------------------------------------------------------------------------------

/// `ListBackups` (class R): the backups privd recorded, newest first. The repository is never
/// listed.
pub async fn list_backups<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    _ctx: &mut Ctx,
    r: pb::ListBackupsRequest,
) -> Result<Reply, CmdError> {
    known(runner, &r.desktop_id)?;
    let limit = if r.limit == 0 {
        DEFAULT_LIST_BACKUPS
    } else {
        r.limit.min(hx_ipc::privd::MAX_LIST_BACKUPS)
    } as usize;
    let rec = runner.completed(&r.desktop_id).map_err(|e| {
        log::warn(&format!("completed.json of {}: {e}", r.desktop_id));
        CmdError::precondition(
            ErrorDetail::BackupRecord,
            "the record of completed backups cannot be read",
        )
    })?;
    // Newest first; the order they were added breaks ties between equal times.
    let mut order: Vec<usize> = (0..rec.backups.len()).collect();
    order.sort_by(|a, b| {
        rec.backups[*b]
            .time_unix
            .cmp(&rec.backups[*a].time_unix)
            .then(b.cmp(a))
    });
    let page: Vec<usize> = order
        .into_iter()
        .filter(|i| r.before_unix == 0 || rec.backups[*i].time_unix < r.before_unix)
        .collect();
    let more = page.len() > limit;
    let entries = page
        .into_iter()
        .take(limit)
        .filter_map(|i| {
            let b = &rec.backups[i];
            Some(pb::BackupEntry {
                snapshot_id: Bytes::copy_from_slice(&b.id()?),
                time_unix: b.time_unix,
                counters: Some(pb::BackupCounters {
                    files_new: b.files_new,
                    files_changed: b.files_changed,
                    files_unmodified: b.files_unmodified,
                    bytes_processed: b.bytes_processed,
                    bytes_added: b.bytes_added,
                    warnings: b.warnings,
                }),
                job_id: bytes16(&b.job_id),
            })
        })
        .collect();
    Ok(response::Result::ListBackups(pb::ListBackupsResult {
        entries,
        total: u32::try_from(rec.backups.len()).unwrap_or(u32::MAX),
        more,
    }))
}

/// Follows the job that runs on `desktop` for up to `watch_s` seconds, sending its progress as
/// `Progress` frames of this request, until it finishes or the time is up. Returns whether the
/// time ended it. Nothing here touches the job: a cancel of the request, its deadline or a closed
/// connection end the watch only.
async fn watch<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &Ctx,
    desktop: &str,
    want: Option<&str>,
    only: Option<JobKind>,
    watch_s: u32,
) -> Result<bool, CmdError> {
    if watch_s == 0 {
        return Ok(false);
    }
    let Some((id, kind, mut rx)) = runner.watch(desktop) else {
        return Ok(false);
    };
    if only.is_some_and(|k| k != kind) || want.is_some_and(|w| w != id) {
        return Ok(false);
    }
    let sleep = tokio::time::sleep(std::time::Duration::from_secs(u64::from(
        watch_s.min(hx_ipc::privd::MAX_WATCH_S),
    )));
    tokio::pin!(sleep);
    let mut last: Option<JobProgress> = None;
    loop {
        let snap = rx.borrow_and_update().clone();
        if let Some(p) = snap.progress
            && last != Some(p)
        {
            ctx.progress.emit_job(&p);
            last = Some(p);
        }
        if snap.state == JobState::Finished || snap.outcome.is_some() {
            return Ok(false);
        }
        tokio::select! {
            reason = ctx.cancel.cancelled() => return Err(reason.error()),
            () = &mut sleep => return Ok(true),
            changed = rx.changed() => {
                if changed.is_err() {
                    // The job's task has gone: nothing more to follow.
                    return Ok(false);
                }
            }
        }
    }
}

/// The running job and the history, read in that order: a finishing job writes its history
/// entry before it leaves the runner, so reading the running job first means a job that is in
/// neither is not there at all. The running job is left out when it is already in the history
/// (it is finishing).
fn snapshot_of<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    desktop: &str,
) -> (Option<JobStatus>, History) {
    let current = runner.current(desktop);
    let history = runner.history(desktop);
    let current = current.filter(|s| !history.last.iter().any(|e| e.job_id == s.job_id));
    (current, history)
}

/// `BackupStatus` (class R), with the watch of ipc.md section 6.14.
pub async fn backup_status<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::BackupStatusRequest,
) -> Result<Reply, CmdError> {
    let desktop = r.desktop_id.as_str();
    known(runner, desktop)?;
    let want = job_filter(&r.job_id)?;
    if let Some(w) = &want {
        let (current, history) = snapshot_of(runner, desktop);
        let in_current = current.is_some_and(|s| &s.job_id == w);
        if !in_current && !history.last.iter().any(|e| &e.job_id == w) {
            return Err(CmdError::not_found("no such job"));
        }
    }
    let ended_by_time = watch(runner, ctx, desktop, want.as_deref(), None, r.watch_s).await?;
    let (current, history) = snapshot_of(runner, desktop);
    let (last_success_unix, backups_recorded) = match runner.completed(desktop) {
        Ok(rec) => (
            rec.backups.iter().map(|b| b.time_unix).max().unwrap_or(0),
            u32::try_from(rec.backups.len()).unwrap_or(u32::MAX),
        ),
        Err(_) => (0, 0),
    };
    let backoff = runner.backoff(desktop);
    let recovery_unconfirmed = recovery_unconfirmed(runner, desktop);
    Ok(response::Result::BackupStatus(pb::BackupStatusResult {
        current: current.as_ref().map(job_of_status),
        last: history
            .last
            .iter()
            .take(MAX_LAST_JOBS)
            .map(job_of_entry)
            .collect(),
        last_success_unix,
        backups_recorded,
        recovery: Some(recovery_of(runner, ctx.role, desktop)),
        backoff_until_unix: backoff.as_ref().map_or(0, |b| b.until_unix),
        backoff_reason: backoff
            .as_ref()
            .map_or(pb::BackoffReason::Unspecified, |b| backoff_pb(b.reason))
            as i32,
        quota: runner.quota(desktop).map(|q| pb::DriveQuota {
            limit: q.limit,
            usage: q.usage,
            usage_in_trash: q.usage_in_trash,
            checked_unix: q.checked_unix,
            estimate: q.estimate,
        }),
        upload: Some({
            let u = runner.upload_status(desktop);
            pb::UploadCap {
                client_active: u.client_active,
                bytes_per_s: u.cap_bps,
                uplink_estimate_bps: u.uplink_estimate_bps,
            }
        }),
        restore_kept: runner
            .resume_point(desktop)
            .map(|o| o.is_some())
            .unwrap_or(false),
        watch_ended_by_time: ended_by_time,
        last_verified_unix: history.verified.map_or(0, |v| v.time_unix),
        last_verified_read_data_percent: history.verified.map_or(0, |v| v.read_data_percent),
        recovery_unconfirmed,
    }))
}

/// Whether the desktop has a record of keys and no live recovery key the owner confirmed
/// (decision 57). The alert line is written by the call that finds it, at most once a day.
fn recovery_unconfirmed<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    desktop: &str,
) -> bool {
    let Ok(Some(rec)) = runner.keys().load(desktop) else {
        return false;
    };
    let unconfirmed = !rec.has_confirmed();
    if unconfirmed && runner.keys().unconfirmed_alert_due(desktop) {
        runner.env().audit(&format!(
            "alert: recovery key unconfirmed desktop={desktop}"
        ));
    }
    unconfirmed
}

/// `RestoreStatus` (class R), with the watch of ipc.md section 6.14 (it follows the active job
/// only when that is a `RESTORE`).
pub async fn restore_status<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    ctx: &mut Ctx,
    r: pb::RestoreStatusRequest,
) -> Result<Reply, CmdError> {
    let desktop = r.desktop_id.as_str();
    known(runner, desktop)?;
    let want = job_filter(&r.job_id)?;
    if let Some(w) = &want {
        let (current, history) = snapshot_of(runner, desktop);
        let running = current.is_some_and(|s| s.kind == JobKind::Restore && &s.job_id == w);
        let finished = history
            .of_kind(JobKind::Restore)
            .is_some_and(|e| &e.job_id == w);
        if !running && !finished {
            return Err(CmdError::not_found("no such restore job"));
        }
    }
    let ended_by_time = watch(
        runner,
        ctx,
        desktop,
        want.as_deref(),
        Some(JobKind::Restore),
        r.watch_s,
    )
    .await?;
    let (current, history) = snapshot_of(runner, desktop);
    let current = current.filter(|s| s.kind == JobKind::Restore);
    let kept = runner.resume_point(desktop).map_err(|e| {
        log::warn(&format!("resume.json of {desktop}: {e}"));
        CmdError::precondition(
            ErrorDetail::BackupRecord,
            "the record of the kept restore target cannot be read",
        )
    })?;
    let last = history.of_kind(JobKind::Restore);
    let state = if current.is_some() {
        pb::RestoreState::Running
    } else if kept.is_some() {
        pb::RestoreState::Kept
    } else {
        pb::RestoreState::None
    };
    let point = kept.map(|k| {
        let snapshot = parse_hex32(&k.snapshot_id);
        // Whether the last finished restore of this snapshot succeeded: known only when there
        // is one.
        // A restore that is running now has touched the target since: an earlier success no
        // longer says anything about it.
        let completed = if current.is_some() {
            None
        } else {
            last.filter(|e| e.snapshot() == snapshot).map(|e| e.ok)
        };
        pb::RestorePoint {
            snapshot_id: snapshot
                .map(|s| Bytes::copy_from_slice(&s))
                .unwrap_or_default(),
            job_id: bytes16(&k.job_id),
            completed,
            // An instance name: Admin only.
            target: (ctx.role == Role::Admin)
                .then(|| sanitize_text(&k.target, MAX_BACKUP_TEXT_LEN)),
        }
    });
    Ok(response::Result::RestoreStatus(pb::RestoreStatusResult {
        state: state as i32,
        current: current.as_ref().map(job_of_status),
        last: last.map(job_of_entry),
        kept: point,
        confirm_available: false,
        recovery: Some(recovery_of(runner, ctx.role, desktop)),
        watch_ended_by_time: ended_by_time,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mirrored_enums_have_the_numbers_of_the_repository_link() {
        use hx_ipc::repo::pb as rp;
        for v in 0..=8 {
            let k = rp::JobKind::try_from(v).unwrap();
            let m = pb::BackupJobKind::try_from(v).unwrap();
            assert_eq!(
                k.as_str_name().trim_start_matches("JOB_KIND_"),
                m.as_str_name().trim_start_matches("BACKUP_JOB_KIND_"),
                "{v}"
            );
        }
        for v in 0..=14 {
            let c = rp::ErrorClass::try_from(v).unwrap();
            let m = pb::BackupErrorClass::try_from(v).unwrap();
            assert_eq!(
                c.as_str_name().trim_start_matches("ERROR_CLASS_"),
                m.as_str_name().trim_start_matches("BACKUP_ERROR_CLASS_"),
                "{v}"
            );
        }
        for v in 0..=10 {
            let w = rp::WorkerError::try_from(v).unwrap();
            let m = pb::BackupWorkerError::try_from(v).unwrap();
            assert_eq!(
                w.as_str_name().trim_start_matches("WORKER_ERROR_"),
                m.as_str_name().trim_start_matches("BACKUP_WORKER_ERROR_"),
                "{v}"
            );
        }
        // And one past each end is not defined on either side.
        assert!(rp::JobKind::try_from(9).is_err() && pb::BackupJobKind::try_from(9).is_err());
        assert!(
            rp::ErrorClass::try_from(15).is_err() && pb::BackupErrorClass::try_from(15).is_err()
        );
        assert!(
            rp::WorkerError::try_from(11).is_err() && pb::BackupWorkerError::try_from(11).is_err()
        );
    }

    #[test]
    fn every_failure_name_of_the_runner_has_a_wire_value() {
        use crate::privd::backup::{Failure, LinkName};
        use hx_ipc::repo::pb::{ErrorClass, WorkerError};
        let all = [
            Failure::Precondition(String::new()),
            Failure::SnapshotFailed(String::new()),
            Failure::HelperFailed(String::new()),
            Failure::WorkerProtocol(String::new()),
            Failure::DriveProtocol(String::new()),
            Failure::WorkerFailed(WorkerError::Engine),
            Failure::Repo(ErrorClass::Internal),
            Failure::Cancelled,
            Failure::Deadline,
            Failure::Silent(LinkName::Worker),
            Failure::Guard,
            Failure::PolicyDenied,
            Failure::Integrity,
            Failure::TooLarge,
            Failure::Unavailable,
            Failure::Internal(String::new()),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for f in &all {
            let w = failure_pb(f.name());
            assert_ne!(w, pb::BackupFailure::Unspecified, "{}", f.name());
            assert!(seen.insert(w as i32), "{} is not unique", f.name());
        }
        assert_eq!(failure_pb("QUOTA_SHORT"), pb::BackupFailure::QuotaShort);
        assert_eq!(failure_pb("nonsense"), pb::BackupFailure::Unspecified);
    }
}
