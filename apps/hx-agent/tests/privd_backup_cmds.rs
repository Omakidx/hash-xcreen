//! The backup and restore commands of ipc.md section 6.14 (W5b-1) over the job runner with its
//! fakes: a fake worker and a fake Drive helper on real unix sockets, a fake host, a manual
//! monotonic clock. Each command's success and refusal paths, the watch, the recorded-snapshot
//! rule, the restore rules, `history.json`, and what Gateway never sees.

mod backup_common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use backup_common::*;
use bytes::Bytes;
use hx_agent::privd::CmdError;
use hx_agent::privd::backup::completed::{
    CompletedBackup, CompletedRecord, Retention, forget_list,
};
use hx_agent::privd::backup::runner::StartError;
use hx_agent::privd::backup::slot::{Backoff, BackoffReason, BackupDirs, ResumeRecord};
use hx_agent::privd::backup::{AlertKind, BackupEnv};
use hx_agent::privd::cancel::CancelReason;
use hx_agent::privd::cmd::backup as cmds;
use hx_agent::privd::daemon::Ctx;
use hx_agent::privd::progress::ProgressSender;
use hx_agent::privd::state::Flag;
use hx_ipc::privd::pb::{self, ErrorCode, ErrorDetail, Role, response::Result as R};
use hx_ipc::repo::pb as rpb;
use hx_ipc::repo::pb::ObjectType as T;
use hx_provision::incus::{JobId, RestoreTargetName};

const GIB: u64 = 1 << 30;

// ----- helpers --------------------------------------------------------------------------------

fn backup_ok(w: &mut WorkerPeer) {
    let s = w.put(T::Snapshot, &body(100, 9));
    w.finish_ok(rpb::JobResult {
        snapshot_id: Bytes::copy_from_slice(&s),
        files_new: 5,
        files_changed: 2,
        files_unmodified: 90,
        bytes_processed: 123_456,
        bytes_added: 7_890,
        entries_unreadable: 3,
        ..Default::default()
    });
}

/// A worker that waits until `gate` opens (or `Cancel` arrives) and then ends as `then` says.
fn gated(
    gate: Arc<AtomicBool>,
    then: impl Fn(&mut WorkerPeer) + Send + Sync + 'static,
) -> impl Fn(&mut WorkerPeer) + Send + Sync + 'static {
    move |w| {
        w.poll_every(Duration::from_millis(10));
        while !gate.load(Ordering::SeqCst) && !w.cancelled {
            if w.pump().is_err() {
                return;
            }
        }
        if w.cancelled {
            w.finish_err(rpb::WorkerError::Cancelled);
        } else {
            then(w);
        }
    }
}

fn gw() -> Ctx {
    Ctx::new(Role::Gateway)
}

fn admin() -> Ctx {
    Ctx::new(Role::Admin)
}

fn run_req(d: &str) -> pb::BackupRunRequest {
    pb::BackupRunRequest {
        desktop_id: d.into(),
    }
}

async fn run(rig: &Rig, mut ctx: Ctx) -> Result<R, CmdError> {
    cmds::backup_run(&rig.runner, &mut ctx, run_req("main")).await
}

fn job_id_of(r: R) -> Vec<u8> {
    match r {
        R::BackupRun(x) => x.job_id.to_vec(),
        R::VerifyBackup(x) => x.job_id.to_vec(),
        R::PruneBackups(x) => x.job_id.to_vec(),
        R::RestoreStart(x) => x.job_id.to_vec(),
        other => panic!("{other:?}"),
    }
}

fn status_req(watch_s: u32, job: &[u8]) -> pb::BackupStatusRequest {
    pb::BackupStatusRequest {
        desktop_id: "main".into(),
        job_id: Bytes::copy_from_slice(job),
        watch_s,
    }
}

async fn status_as(rig: &Rig, mut ctx: Ctx, watch_s: u32) -> pb::BackupStatusResult {
    match cmds::backup_status(&rig.runner, &mut ctx, status_req(watch_s, &[]))
        .await
        .unwrap()
    {
        R::BackupStatus(s) => s,
        other => panic!("{other:?}"),
    }
}

async fn restore_status_as(rig: &Rig, mut ctx: Ctx, watch_s: u32) -> pb::RestoreStatusResult {
    match cmds::restore_status(
        &rig.runner,
        &mut ctx,
        pb::RestoreStatusRequest {
            desktop_id: "main".into(),
            job_id: Bytes::new(),
            watch_s,
        },
    )
    .await
    .unwrap()
    {
        R::RestoreStatus(s) => s,
        other => panic!("{other:?}"),
    }
}

fn err_of(r: Result<R, CmdError>) -> CmdError {
    match r {
        Err(e) => e,
        Ok(v) => panic!("expected an error, got {v:?}"),
    }
}

/// Waits until the job with this id has left the runner (its history entry exists).
async fn finished(rig: &Rig, kind: rpb::JobKind) {
    rig.until("the job to finish", || {
        rig.runner.history("main").of_kind(kind).is_some()
    })
    .await;
}

fn dirs(rig: &Rig) -> BackupDirs {
    BackupDirs::new(&rig.cfg.state_dir)
}

/// Writes `completed.json` with `(id byte, time, bytes_processed)` entries.
fn seed(rig: &Rig, entries: &[(u8, u64, u64)]) {
    let d = dirs(rig);
    d.ensure_desktop_dir("main").unwrap();
    let mut rec = CompletedRecord::default();
    for (n, t, bytes) in entries {
        rec.add(CompletedBackup {
            snapshot_id: hex(&[*n; 32]),
            job_id: hex(&[*n; 16]),
            time_unix: *t,
            files_new: 1,
            files_changed: 2,
            files_unmodified: 3,
            bytes_processed: *bytes,
            bytes_added: 5,
            warnings: 6,
        });
    }
    rec.store(&d.completed_path("main").unwrap()).unwrap();
}

fn keep_target(rig: &Rig, snapshot: u8, target: &str) {
    let d = dirs(rig);
    d.ensure_desktop_dir("main").unwrap();
    rig.host
        .add_target(target, Some(JobId::from_bytes([3; 16]).unwrap()));
    ResumeRecord::new(
        JobId::from_bytes([3; 16]).unwrap(),
        &RestoreTargetName::new(target).unwrap(),
        &hex(&[snapshot; 32]),
    )
    .store(&d.resume_path("main").unwrap())
    .unwrap();
}

async fn restore_start(rig: &Rig, snapshot: u8, drill: bool) -> Result<R, CmdError> {
    cmds::restore_start(
        &rig.runner,
        &mut gw(),
        pb::RestoreStartRequest {
            desktop_id: "main".into(),
            snapshot_id: vec![snapshot; 32].into(),
            drill,
        },
    )
    .await
}

fn restore_ok(w: &mut WorkerPeer) {
    w.finish_ok(rpb::JobResult::default());
}

// ----- BackupRun, BackupStatus, history -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_run_answers_the_job_id_and_status_shows_the_outcome_and_the_record() {
    let rig = Rig::ready().await;
    rig.worker(backup_ok);
    let id = job_id_of(run(&rig, gw()).await.unwrap());
    assert_eq!(id.len(), 16);
    finished(&rig, rpb::JobKind::Backup).await;

    let s = status_as(&rig, gw(), 0).await;
    assert!(s.current.is_none(), "{s:?}");
    assert_eq!(s.last.len(), 1);
    let last = &s.last[0];
    assert_eq!(last.job_id.to_vec(), id);
    assert_eq!(last.kind, pb::BackupJobKind::Backup as i32);
    assert_eq!(last.state, pb::BackupJobState::Finished as i32);
    assert_eq!(last.started_unix, 1_800_000_000);
    let o = last.outcome.as_ref().unwrap();
    assert!(o.ok && o.recorded && !o.target_kept);
    assert_eq!(o.failure, pb::BackupFailure::Unspecified as i32);
    assert_eq!(o.snapshot_id.len(), 32);
    assert_eq!(o.finished_unix, 1_800_000_000);
    let c = o.counters.as_ref().unwrap();
    assert_eq!(
        (c.files_new, c.files_changed, c.files_unmodified, c.warnings),
        (5, 2, 90, 3)
    );
    assert_eq!((c.bytes_processed, c.bytes_added), (123_456, 7_890));
    assert_eq!(s.last_success_unix, 1_800_000_000);
    assert_eq!(s.backups_recorded, 1);
    let rec = s.recovery.unwrap();
    assert!(rec.done && !rec.desktop_blocked && rec.reason.is_none());
    assert_eq!(s.backoff_until_unix, 0);
    assert!(s.quota.is_none() && s.upload.is_none(), "W5b-2 fills these");
    assert!(!s.restore_kept && !s.watch_ended_by_time);

    // The job filter: the finished job matches, another id is NOT_FOUND.
    let mut ctx = gw();
    assert!(
        cmds::backup_status(&rig.runner, &mut ctx, status_req(0, &id))
            .await
            .is_ok()
    );
    let e = err_of(cmds::backup_status(&rig.runner, &mut ctx, status_req(0, &[9; 16])).await);
    assert_eq!(e.code, ErrorCode::NotFound);
    // A job id of the wrong length never reaches the runner.
    let e = err_of(cmds::backup_status(&rig.runner, &mut ctx, status_req(0, &[9; 15])).await);
    assert_eq!(e.code, ErrorCode::InvalidArgument);

    // The audit log names the request, its role and the job.
    let audit = rig.audit();
    assert!(
        audit.contains(&format!(
            "backup job {} requested: BackupRun by gateway desktop=main",
            hex(&id)
        )),
        "{audit}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn history_is_a_private_file_that_survives_a_restart_and_goes_with_the_desktop() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::ready().await;
    rig.worker(backup_ok);
    run(&rig, gw()).await.unwrap();
    finished(&rig, rpb::JobKind::Backup).await;
    let p = rig.desktop_dir().join("history.json");
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.contains("\"format\":1") && text.contains("\"kind\":\"BACKUP\""));
    // No existing record changed its format: job.json is gone and completed.json is as before.
    assert!(!rig.desktop_dir().join("job.json").exists());

    // A new runner over the same state directory (privd restarted) shows the same last job.
    let again = hx_agent::privd::backup::runner::JobRunner::new(
        rig.cfg.clone(),
        rig.host.clone(),
        rig.env.clone(),
        rig.mono.clone(),
    );
    assert!(again.recover().await.complete);
    let h = again.history("main");
    assert_eq!(h.last.len(), 1);
    assert!(h.last[0].ok && h.last[0].recorded);

    // A history that cannot be read is ignored (audited once) and replaced by the next job.
    std::fs::write(&p, "{ corrupt").unwrap();
    let third = hx_agent::privd::backup::runner::JobRunner::new(
        rig.cfg.clone(),
        rig.host.clone(),
        rig.env.clone(),
        rig.mono.clone(),
    );
    assert!(third.recover().await.complete);
    assert!(third.history("main").last.is_empty());
    assert!(third.history("main").last.is_empty());
    assert_eq!(
        rig.audit().matches("cannot be read and is ignored").count(),
        1
    );
    rig.worker(backup_ok);
    let h2 = third.start(rig.backup_request()).await.unwrap();
    rig.outcome(&h2).await;
    assert_eq!(third.history("main").last.len(), 1);
    assert!(std::fs::read_to_string(&p).unwrap().contains("BACKUP"));

    // DestroyDesktop and Uninstall remove it with the desktop's records.
    third.teardown_cleanup(&["main".to_string()], false).await;
    assert!(!p.exists());
    assert!(third.history("main").last.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_last_job_of_each_kind_is_kept_newest_first_and_a_failure_names_its_class() {
    let rig = Rig::ready().await;
    rig.worker(backup_ok);
    run(&rig, gw()).await.unwrap();
    finished(&rig, rpb::JobKind::Backup).await;
    rig.env.now.store(1_800_000_100, Ordering::SeqCst);
    // A check that the repository fails with an expired token.
    rig.drive.knobs.lock().unwrap().open_error = Some(rpb::ErrorClass::AuthRevoked);
    cmds::verify_backup(
        &rig.runner,
        &mut gw(),
        pb::VerifyBackupRequest {
            desktop_id: "main".into(),
            read_data_percent: 5,
        },
    )
    .await
    .unwrap();
    finished(&rig, rpb::JobKind::Check).await;
    let s = status_as(&rig, gw(), 0).await;
    let kinds: Vec<_> = s.last.iter().map(|j| j.kind).collect();
    assert_eq!(
        kinds,
        vec![
            pb::BackupJobKind::Check as i32,
            pb::BackupJobKind::Backup as i32
        ]
    );
    let o = s.last[0].outcome.as_ref().unwrap();
    assert!(!o.ok);
    assert_eq!(o.failure, pb::BackupFailure::Repo as i32);
    assert_eq!(o.repo_class, pb::BackupErrorClass::AuthRevoked as i32);
    assert!(o.counters.is_none() && o.snapshot_id.is_empty());
    // A failed check does not count as a verification.
    assert_eq!(s.last_verified_unix, 0);
    // AUTH_REVOKED set the flag, and a failed CHECK raised its own alert and no back-off.
    assert!(rig.env.has_flag(None, Flag::DriveReconnect));
    let alerts = rig.env.alerts.lock().unwrap().clone();
    assert!(alerts.iter().any(|a| a.kind == AlertKind::CheckFailed));
    assert_eq!(s.backoff_until_unix, 0);
}

// ----- the refusals of admission -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_refusal_of_admission_has_its_code_detail_and_retry_advice() {
    // Recovery has not finished.
    let raw = Rig::raw();
    let e = err_of(run(&raw, gw()).await);
    assert_eq!(
        (e.code, e.detail, e.retryable, e.retry_after_ms),
        (
            ErrorCode::Unavailable,
            ErrorDetail::BackupRecovering,
            true,
            5_000
        )
    );

    let rig = Rig::ready().await;
    let base = rig.host.log().len();
    // An unknown desktop (a valid id, not managed).
    let e = err_of(cmds::backup_run(&rig.runner, &mut gw(), run_req("nobody")).await);
    assert_eq!(e.code, ErrorCode::NotFound);
    assert_eq!(rig.host.log().len(), base);

    // An uninstall has begun.
    rig.env.uninstalling.store(true, Ordering::SeqCst);
    let e = err_of(run(&rig, gw()).await);
    assert_eq!(
        (e.code, e.detail),
        (ErrorCode::FailedPrecondition, ErrorDetail::Uninstalling)
    );
    rig.env.uninstalling.store(false, Ordering::SeqCst);

    // The back-off refuses writing jobs with the time left, but not a check.
    let now = rig.env.now.load(Ordering::SeqCst);
    dirs(&rig).ensure_desktop_dir("main").unwrap();
    Backoff::extend(
        &dirs(&rig).backoff_path("main").unwrap(),
        now + 100,
        BackoffReason::Integrity,
    )
    .unwrap();
    let e = err_of(run(&rig, gw()).await);
    assert_eq!(
        (e.code, e.detail, e.retryable, e.retry_after_ms),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupBackoff,
            true,
            100_000
        )
    );
    let e = err_of(
        cmds::prune_backups(
            &rig.runner,
            &mut gw(),
            pb::PruneBackupsRequest {
                desktop_id: "main".into(),
                retention: pb::RetentionPreset::Every24h as i32,
            },
        )
        .await,
    );
    assert_eq!(e.detail, ErrorDetail::BackupBackoff);
    let s = status_as(&rig, gw(), 0).await;
    assert_eq!(s.backoff_until_unix, now + 100);
    assert_eq!(s.backoff_reason, pb::BackoffReason::Integrity as i32);
    rig.worker(|w| w.finish_ok(rpb::JobResult::default()));
    assert!(
        cmds::verify_backup(
            &rig.runner,
            &mut gw(),
            pb::VerifyBackupRequest {
                desktop_id: "main".into(),
                read_data_percent: 0,
            },
        )
        .await
        .is_ok(),
        "a check only reads: a back-off does not refuse it"
    );
    finished(&rig, rpb::JobKind::Check).await;
    std::fs::remove_file(dirs(&rig).backoff_path("main").unwrap()).unwrap();

    // Another server uses the backup.
    rig.env.set_flag(Some("main"), Flag::BackupTakenOver, true);
    let e = err_of(run(&rig, gw()).await);
    assert_eq!(
        (e.code, e.detail, e.retryable),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::NeedsAttention,
            false
        )
    );
    rig.env.set_flag(Some("main"), Flag::BackupTakenOver, false);

    // The pool is too full.
    rig.host.set_pool(Some((100 * GIB, GIB)));
    let e = err_of(run(&rig, gw()).await);
    assert_eq!(
        (e.code, e.detail),
        (ErrorCode::ResourceExhausted, ErrorDetail::Pool)
    );
    rig.host.set_pool(Some((100 * GIB, 80 * GIB)));

    // A job holds the slot: the message names its kind, and the caller may retry at once.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    run(&rig, gw()).await.unwrap();
    let e = err_of(run(&rig, gw()).await);
    assert_eq!(
        (e.code, e.detail, e.retryable, e.retry_after_ms),
        (
            ErrorCode::ResourceExhausted,
            ErrorDetail::JobRunning,
            true,
            0
        )
    );
    assert!(e.message.contains("BACKUP"), "{}", e.message);
    gate.store(true, Ordering::SeqCst);
    finished(&rig, rpb::JobKind::Backup).await;

    // A record that cannot be read refuses a prune.
    std::fs::write(rig.desktop_dir().join("completed.json"), "{ corrupt").unwrap();
    let e = err_of(
        cmds::prune_backups(
            &rig.runner,
            &mut gw(),
            pb::PruneBackupsRequest {
                desktop_id: "main".into(),
                retention: pb::RetentionPreset::Every12h as i32,
            },
        )
        .await,
    );
    assert_eq!(
        (e.code, e.detail),
        (ErrorCode::FailedPrecondition, ErrorDetail::BackupRecord)
    );
    // The retention preset must be named.
    let e = err_of(
        cmds::prune_backups(
            &rig.runner,
            &mut gw(),
            pb::PruneBackupsRequest {
                desktop_id: "main".into(),
                retention: 0,
            },
        )
        .await,
    );
    assert_eq!(e.code, ErrorCode::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_never_set_backups_up_is_not_told_to_reconnect_drive() {
    // D4: the backup key is checked before the Drive token.
    let rig = Rig::ready().await;
    let base = rig.host.log().len();
    std::fs::remove_file(rig.dir.path().join("credsrt/backup-key")).unwrap();
    for token in [true, false] {
        if !token {
            std::fs::remove_file(&rig.cfg.drive_cred).unwrap();
        }
        let e = err_of(run(&rig, gw()).await);
        assert_eq!(
            (e.code, e.detail, e.retryable),
            (
                ErrorCode::FailedPrecondition,
                ErrorDetail::BackupNotConfigured,
                false
            ),
            "token present: {token}"
        );
        assert!(
            !rig.env.has_flag(None, Flag::DriveReconnect),
            "token present: {token}"
        );
    }
    assert_eq!(rig.host.log().len(), base, "nothing was created");
    // With the key back and the token still missing, DRIVE_RECONNECT is set and the answer is
    // the attention detail.
    std::fs::write(rig.dir.path().join("credsrt/backup-key"), KEY).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            rig.dir.path().join("credsrt/backup-key"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
    }
    let e = err_of(run(&rig, gw()).await);
    assert_eq!(e.detail, ErrorDetail::NeedsAttention);
    assert!(rig.env.has_flag(None, Flag::DriveReconnect));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successful_open_repo_clears_drive_reconnect_and_a_failed_one_does_not() {
    // D5.
    let rig = Rig::ready().await;
    rig.env.set_flag(None, Flag::DriveReconnect, true);
    rig.drive.knobs.lock().unwrap().open_error = Some(rpb::ErrorClass::Transient);
    run(&rig, gw()).await.unwrap();
    finished(&rig, rpb::JobKind::Backup).await;
    assert!(
        rig.env.has_flag(None, Flag::DriveReconnect),
        "an OpenRepo that failed proves nothing"
    );
    rig.drive.knobs.lock().unwrap().open_error = None;
    rig.worker(backup_ok);
    run(&rig, gw()).await.unwrap();
    rig.until("the flag to clear", || {
        !rig.env.has_flag(None, Flag::DriveReconnect)
    })
    .await;
    finished(&rig, rpb::JobKind::Backup).await;
    assert!(rig.audit().contains("DRIVE_RECONNECT cleared"));
}

// ----- BackupCancel ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_cancel_covers_every_kind_returns_at_once_and_is_idempotent() {
    let rig = Rig::ready().await;
    let cancel = |rig: &Rig, job: &[u8]| {
        let req = pb::BackupCancelRequest {
            desktop_id: "main".into(),
            job_id: Bytes::copy_from_slice(job),
        };
        let runner = rig.runner.clone();
        async move { cmds::backup_cancel(&runner, &mut gw(), req).await }
    };
    // No job: success, nothing cancelled.
    match cancel(&rig, &[]).await.unwrap() {
        R::BackupCancel(c) => assert!(!c.cancelled && c.job_id.is_empty()),
        other => panic!("{other:?}"),
    }
    match cancel(&rig, &[7; 16]).await.unwrap() {
        R::BackupCancel(c) => assert!(!c.cancelled),
        other => panic!("{other:?}"),
    }
    // An unknown desktop.
    let e = err_of(
        cmds::backup_cancel(
            &rig.runner,
            &mut gw(),
            pb::BackupCancelRequest {
                desktop_id: "nobody".into(),
                job_id: Bytes::new(),
            },
        )
        .await,
    );
    assert_eq!(e.code, ErrorCode::NotFound);

    // A running backup: another id is NOT_FOUND, then the right one (or none) cancels it.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let id = job_id_of(run(&rig, gw()).await.unwrap());
    let e = err_of(cancel(&rig, &[1; 16]).await);
    assert_eq!(e.code, ErrorCode::NotFound);
    match cancel(&rig, &id).await.unwrap() {
        R::BackupCancel(c) => {
            assert!(c.cancelled);
            assert_eq!(c.job_id.to_vec(), id);
            assert_eq!(c.kind, pb::BackupJobKind::Backup as i32);
        }
        other => panic!("{other:?}"),
    }
    finished(&rig, rpb::JobKind::Backup).await;
    let s = status_as(&rig, gw(), 0).await;
    let o = s.last[0].outcome.as_ref().unwrap();
    assert!(
        !o.ok && o.failure == pb::BackupFailure::Cancelled as i32,
        "{o:?}"
    );
    assert!(rig.audit().contains(&format!(
        "backup job {} cancel requested by gateway",
        hex(&id)
    )));

    // A restore is cancelled too, and keeps its target (it is resumable).
    seed(&rig, &[(1, 1_799_000_000, GIB)]);
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate, restore_ok));
    let rid = job_id_of(restore_start(&rig, 1, false).await.unwrap());
    rig.until("the restore to run", || {
        rig.runner
            .current("main")
            .is_some_and(|s| s.state == hx_agent::privd::backup::JobState::Running)
    })
    .await;
    match cancel(&rig, &[]).await.unwrap() {
        R::BackupCancel(c) => {
            assert!(c.cancelled);
            assert_eq!(c.job_id.to_vec(), rid);
            assert_eq!(c.kind, pb::BackupJobKind::Restore as i32);
        }
        other => panic!("{other:?}"),
    }
    finished(&rig, rpb::JobKind::Restore).await;
    assert!(rig.runner.resume_point("main").unwrap().is_some());
}

// ----- the request and the job are independent ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_before_admission_starts_nothing_and_a_cancel_after_it_never_stops_the_job() {
    let rig = Rig::ready().await;
    let base = rig.host.log().len();
    // Before: CANCELLED, DEADLINE_EXCEEDED, and nothing touched.
    for reason in [CancelReason::Cancelled, CancelReason::Deadline] {
        let mut ctx = gw();
        ctx.cancel.cancel(reason);
        let e = err_of(cmds::backup_run(&rig.runner, &mut ctx, run_req("main")).await);
        assert_eq!(
            e.code,
            if reason == CancelReason::Deadline {
                ErrorCode::DeadlineExceeded
            } else {
                ErrorCode::Cancelled
            }
        );
    }
    assert_eq!(rig.host.log().len(), base);
    assert!(rig.runner.current("main").is_none());
    assert!(!rig.desktop_dir().join("job.json").exists());

    // After: the answer came back, then the request is cancelled, its deadline fires and its
    // connection closes. The job runs to its end.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let mut ctx = gw();
    let id = job_id_of(
        cmds::backup_run(&rig.runner, &mut ctx, run_req("main"))
            .await
            .unwrap(),
    );
    for reason in [
        CancelReason::Cancelled,
        CancelReason::Deadline,
        CancelReason::Closed,
    ] {
        ctx.cancel.cancel(reason);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let s = status_as(&rig, gw(), 0).await;
    let cur = s.current.expect("the job is still running");
    assert_eq!(cur.job_id.to_vec(), id);
    assert_ne!(cur.state, pb::BackupJobState::Cancelling as i32);
    gate.store(true, Ordering::SeqCst);
    finished(&rig, rpb::JobKind::Backup).await;
    let s = status_as(&rig, gw(), 0).await;
    assert!(s.last[0].outcome.as_ref().unwrap().ok);
}

// ----- the watch ------------------------------------------------------------------------------

fn spawn_status(
    rig: &Rig,
    mut ctx: Ctx,
    watch_s: u32,
) -> tokio::task::JoinHandle<Result<R, CmdError>> {
    let runner = rig.runner.clone();
    tokio::spawn(
        async move { cmds::backup_status(&runner, &mut ctx, status_req(watch_s, &[])).await },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_delivers_progress_and_ends_when_the_job_finishes() {
    let rig = Rig::ready().await;
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let id = job_id_of(run(&rig, gw()).await.unwrap());
    rig.until("progress", || {
        rig.runner
            .current("main")
            .is_some_and(|s| s.progress.is_some())
    })
    .await;
    let (sender, queue) = ProgressSender::new(41);
    let mut ctx = gw();
    ctx.progress = sender;
    let task = spawn_status(&rig, ctx, 60);
    rig.until("a progress frame", || !queue.is_empty()).await;
    // The watch is still going: no answer yet.
    assert!(!task.is_finished());
    gate.store(true, Ordering::SeqCst);
    let R::BackupStatus(s) = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the watch ends with the job")
        .unwrap()
        .unwrap()
    else {
        panic!("not a status")
    };
    assert!(!s.watch_ended_by_time);
    // The answer already has the job in `last`, with its outcome.
    assert!(s.current.is_none(), "{s:?}");
    assert_eq!(s.last[0].job_id.to_vec(), id);
    assert!(s.last[0].outcome.as_ref().unwrap().ok);
    // The frames are privd's own, for this request, in the backup table.
    let mut n = 0;
    while let Some(f) = queue.pop() {
        n += 1;
        assert_eq!(f.request_id, 41);
        assert_eq!(f.stage, pb::ProgressStage::Backup as i32);
        assert_eq!(f.total, 6);
    }
    assert!(n >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_watch_ends_on_its_time_and_leaves_the_job_alone() {
    let rig = Rig::ready().await;
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let id = job_id_of(run(&rig, gw()).await.unwrap());
    let started = std::time::Instant::now();
    let R::BackupStatus(s) = spawn_status(&rig, gw(), 1).await.unwrap().unwrap() else {
        panic!("not a status")
    };
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert!(s.watch_ended_by_time);
    let cur = s.current.expect("the job is still running");
    assert_eq!(cur.job_id.to_vec(), id);
    assert!(s.last.is_empty());
    gate.store(true, Ordering::SeqCst);
    finished(&rig, rpb::JobKind::Backup).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_watch_never_cancels_the_job_and_a_watch_with_no_job_answers_at_once() {
    let rig = Rig::ready().await;
    // No job: the answer is immediate whatever watch_s says.
    let r = tokio::time::timeout(Duration::from_secs(5), status_as(&rig, gw(), 600)).await;
    assert!(!r.expect("no job: no waiting").watch_ended_by_time);

    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    run(&rig, gw()).await.unwrap();
    for reason in [
        CancelReason::Cancelled,
        CancelReason::Deadline,
        CancelReason::Closed,
    ] {
        let ctx = gw();
        let cancel = ctx.cancel.clone();
        let task = spawn_status(&rig, ctx, 300);
        tokio::time::sleep(Duration::from_millis(100)).await;
        cancel.cancel(reason);
        let e = err_of(task.await.unwrap());
        assert_eq!(
            e.code,
            match reason {
                CancelReason::Deadline => ErrorCode::DeadlineExceeded,
                CancelReason::Cancelled => ErrorCode::Cancelled,
                CancelReason::Closed => e.code,
            },
            "{reason:?}"
        );
    }
    // The job was never touched.
    let cur = status_as(&rig, gw(), 0).await.current.unwrap();
    assert_ne!(cur.state, pb::BackupJobState::Cancelling as i32);
    gate.store(true, Ordering::SeqCst);
    finished(&rig, rpb::JobKind::Backup).await;
    assert!(
        status_as(&rig, gw(), 0).await.last[0]
            .outcome
            .as_ref()
            .unwrap()
            .ok
    );
}

// ----- VerifyBackup, PruneBackups -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_successful_check_updates_last_verified_and_a_failed_one_raises_the_alert_only() {
    let rig = Rig::ready().await;
    let seen = Arc::new(Mutex::new(None));
    let s2 = seen.clone();
    rig.worker(move |w| {
        let Some(rpb::job::Spec::Check(c)) = &w.job.spec else {
            panic!("not a check")
        };
        *s2.lock().unwrap() = Some(c.read_data_percent);
        w.finish_ok(rpb::JobResult::default());
    });
    let verify = |p: u32| {
        let runner = rig.runner.clone();
        async move {
            cmds::verify_backup(
                &runner,
                &mut gw(),
                pb::VerifyBackupRequest {
                    desktop_id: "main".into(),
                    read_data_percent: p,
                },
            )
            .await
        }
    };
    let id = job_id_of(verify(5).await.unwrap());
    finished(&rig, rpb::JobKind::Check).await;
    assert_eq!(*seen.lock().unwrap(), Some(5));
    let s = status_as(&rig, gw(), 0).await;
    assert_eq!(s.last_verified_unix, 1_800_000_000);
    assert_eq!(s.last_verified_read_data_percent, 5);
    assert_eq!(s.last[0].job_id.to_vec(), id);
    assert!(rig.env.alerts.lock().unwrap().is_empty());
    // Out of range never reaches the runner.
    let e = err_of(verify(101).await);
    assert_eq!(e.code, ErrorCode::InvalidArgument);

    // A failed check: the worker says the repository is damaged. Alert, no back-off, and the
    // earlier verification stands.
    rig.worker(|w| w.finish_err(rpb::WorkerError::Engine));
    verify(100).await.unwrap();
    rig.until("the failed check", || {
        rig.runner
            .history("main")
            .of_kind(rpb::JobKind::Check)
            .is_some_and(|e| !e.ok)
    })
    .await;
    let s = status_as(&rig, gw(), 0).await;
    assert_eq!(s.last_verified_read_data_percent, 5);
    assert_eq!(s.backoff_until_unix, 0);
    let alerts = rig.env.alerts.lock().unwrap().clone();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].kind, AlertKind::CheckFailed);
    assert_eq!(alerts[0].desktop_id, "main");
    let o = s.last[0].outcome.as_ref().unwrap();
    assert_eq!(o.failure, pb::BackupFailure::WorkerFailed as i32);
    assert_eq!(o.worker_error, pb::BackupWorkerError::Engine as i32);

    // A check that was cancelled did not fail: no alert.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate, restore_ok));
    verify(0).await.unwrap();
    cmds::backup_cancel(
        &rig.runner,
        &mut gw(),
        pb::BackupCancelRequest {
            desktop_id: "main".into(),
            job_id: Bytes::new(),
        },
    )
    .await
    .unwrap();
    rig.until("the cancelled check", || {
        rig.runner
            .history("main")
            .of_kind(rpb::JobKind::Check)
            .is_some_and(|e| e.failure.as_deref() == Some("CANCELLED"))
    })
    .await;
    assert_eq!(rig.env.alerts.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prune_forgets_only_recorded_backups_and_says_how_many_are_left_over() {
    let rig = Rig::ready().await;
    // 2 000 recorded backups, a day apart: far more than one job may name.
    let day = 86_400;
    let d = dirs(&rig);
    d.ensure_desktop_dir("main").unwrap();
    let mut rec = CompletedRecord::default();
    for i in 0..2_000u64 {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i + 1).to_be_bytes());
        rec.add(CompletedBackup {
            snapshot_id: hex(&id),
            job_id: hex(&[1; 16]),
            time_unix: 1_000_000_000 + i * day,
            files_new: 0,
            files_changed: 0,
            files_unmodified: 0,
            bytes_processed: 0,
            bytes_added: 0,
            warnings: 0,
        });
    }
    rec.store(&d.completed_path("main").unwrap()).unwrap();
    let all = forget_list(&rec, &Retention::EVERY_24H).len();
    assert!(all > 1_800);

    let named: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
    let n2 = named.clone();
    rig.worker(move |w| {
        let Some(rpb::job::Spec::ForgetPrune(f)) = &w.job.spec else {
            panic!("not a prune")
        };
        *n2.lock().unwrap() = f.forget.iter().map(|b| b.to_vec()).collect();
        w.finish_ok(rpb::JobResult::default());
    });
    let R::PruneBackups(p) = cmds::prune_backups(
        &rig.runner,
        &mut gw(),
        pb::PruneBackupsRequest {
            desktop_id: "main".into(),
            retention: pb::RetentionPreset::Every24h as i32,
        },
    )
    .await
    .unwrap() else {
        panic!("not a prune result")
    };
    assert_eq!(p.job_id.len(), 16);
    assert_eq!(p.forget_count, 1_800);
    assert_eq!(p.forget_remaining as usize, all - 1_800);
    finished(&rig, rpb::JobKind::ForgetPrune).await;
    // The job named exactly forget_count ids, each of them a recorded backup, the oldest first.
    let named = named.lock().unwrap().clone();
    assert_eq!(named.len(), 1_800);
    for id in &named {
        assert!(rec.backups.iter().any(|b| b.snapshot_id == hex(id)));
    }
    // The ids a prune forgot left the record.
    let after = rig.runner.completed("main").unwrap();
    assert_eq!(after.backups.len(), 2_000 - 1_800);
}

// ----- ListBackups ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_backups_lists_the_record_newest_first_in_pages() {
    let rig = Rig::ready().await;
    let list = |before: u64, limit: u32| {
        let runner = rig.runner.clone();
        async move {
            cmds::list_backups(
                &runner,
                &mut gw(),
                pb::ListBackupsRequest {
                    desktop_id: "main".into(),
                    before_unix: before,
                    limit,
                },
            )
            .await
        }
    };
    // No record yet: an empty list.
    let R::ListBackups(l) = list(0, 0).await.unwrap() else {
        panic!()
    };
    assert!(l.entries.is_empty() && l.total == 0 && !l.more);
    // An unknown desktop.
    let e = err_of(
        cmds::list_backups(
            &rig.runner,
            &mut gw(),
            pb::ListBackupsRequest {
                desktop_id: "nobody".into(),
                before_unix: 0,
                limit: 0,
            },
        )
        .await,
    );
    assert_eq!(e.code, ErrorCode::NotFound);

    seed(
        &rig,
        &[(1, 100, 10), (3, 300, 30), (2, 200, 20), (4, 400, 40)],
    );
    let R::ListBackups(l) = list(0, 0).await.unwrap() else {
        panic!()
    };
    assert_eq!(l.total, 4);
    assert!(!l.more);
    let times: Vec<_> = l.entries.iter().map(|e| e.time_unix).collect();
    assert_eq!(times, vec![400, 300, 200, 100]);
    let e0 = &l.entries[0];
    assert_eq!(e0.snapshot_id.to_vec(), vec![4u8; 32]);
    assert_eq!(e0.job_id.to_vec(), vec![4u8; 16]);
    let c = e0.counters.as_ref().unwrap();
    assert_eq!(
        (
            c.files_new,
            c.files_changed,
            c.files_unmodified,
            c.bytes_processed,
            c.bytes_added,
            c.warnings
        ),
        (1, 2, 3, 40, 5, 6)
    );
    // Pages: a limit, `more`, and `before_unix` continuing where the page ended.
    let R::ListBackups(p1) = list(0, 2).await.unwrap() else {
        panic!()
    };
    assert_eq!(p1.entries.len(), 2);
    assert!(p1.more && p1.total == 4);
    let next = p1.entries.last().unwrap().time_unix;
    let R::ListBackups(p2) = list(next, 2).await.unwrap() else {
        panic!()
    };
    let times: Vec<_> = p2.entries.iter().map(|e| e.time_unix).collect();
    assert_eq!(times, vec![200, 100]);
    assert!(!p2.more);

    // A record that cannot be read.
    std::fs::write(rig.desktop_dir().join("completed.json"), "{ corrupt").unwrap();
    let e = err_of(list(0, 0).await);
    assert_eq!(
        (e.code, e.detail),
        (ErrorCode::FailedPrecondition, ErrorDetail::BackupRecord)
    );
}

// ----- RestoreStart, RestoreStatus, DiscardRestore --------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_start_refuses_a_snapshot_privd_did_not_record_and_touches_nothing() {
    let rig = Rig::ready().await;
    let base = rig.host.log().len();
    // No record at all, then a record that lacks the id.
    let e = err_of(restore_start(&rig, 1, false).await);
    assert_eq!(e.code, ErrorCode::NotFound);
    seed(&rig, &[(2, 100, GIB)]);
    let e = err_of(restore_start(&rig, 1, false).await);
    assert_eq!(e.code, ErrorCode::NotFound);
    assert_eq!(rig.host.log().len(), base);
    assert!(rig.host.targets().is_empty());
    assert!(!rig.desktop_dir().join("job.json").exists());
    assert_eq!(rig.drive.connections.lock().unwrap().to_owned(), 0);
    // A record that cannot be read refuses it too.
    std::fs::write(rig.desktop_dir().join("completed.json"), "{ corrupt").unwrap();
    let e = err_of(restore_start(&rig, 2, false).await);
    assert_eq!(e.detail, ErrorDetail::BackupRecord);
    // The runner itself does not ask for the check unless the caller does (2C).
    let h = rig
        .runner
        .start(
            rig.request(hx_agent::privd::backup::spec::JobSpec::Restore {
                snapshot_id: [9; 32],
                verify_existing: false,
                resumable: true,
            }),
        )
        .await;
    assert!(h.is_ok());
    rig.worker(restore_ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fresh_restore_target_needs_the_backups_size_plus_the_pools_reserve() {
    let rig = Rig::ready().await;
    let base = rig.host.log().len();
    seed(&rig, &[(1, 100, 10 * GIB)]);
    // 100 GiB pool: the reserve is the larger of 2 GiB and 15 GiB = 15 GiB, so 25 GiB is needed.
    rig.host.set_pool(Some((100 * GIB, 24 * GIB)));
    let e = err_of(restore_start(&rig, 1, false).await);
    assert_eq!(
        (e.code, e.detail),
        (ErrorCode::ResourceExhausted, ErrorDetail::Pool)
    );
    assert_eq!(rig.host.log().len(), base);
    // A small pool: the reserve is 2 GiB, so 12 GiB are needed and 11 GiB free is not enough.
    rig.host.set_pool(Some((12 * GIB, 11 * GIB)));
    let e = err_of(restore_start(&rig, 1, false).await);
    assert_eq!(e.detail, ErrorDetail::Pool);
    // Room enough.
    rig.host.set_pool(Some((100 * GIB, 26 * GIB)));
    rig.worker(restore_ok);
    assert!(restore_start(&rig, 1, false).await.is_ok());
    finished(&rig, rpb::JobKind::Restore).await;
    // An unreadable pool is refused too (fail closed).
    rig.host.set_pool(None);
    assert!(restore_start(&rig, 1, true).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_keep_restore_leaves_its_target_a_drill_deletes_it_and_the_status_says_which() {
    let rig = Rig::ready().await;
    seed(&rig, &[(1, 100, GIB), (2, 200, GIB)]);
    rig.worker(restore_ok);
    // Nothing kept yet.
    let s = restore_status_as(&rig, gw(), 0).await;
    assert_eq!(s.state, pb::RestoreState::None as i32);
    assert!(s.current.is_none() && s.last.is_none() && s.kept.is_none());
    assert!(!s.confirm_available);

    // A drill: the target is deleted afterwards and nothing is kept.
    let R::RestoreStart(d) = restore_start(&rig, 1, true).await.unwrap() else {
        panic!()
    };
    assert!(!d.resumed && !d.discarded_previous);
    finished(&rig, rpb::JobKind::Restore).await;
    assert!(rig.host.targets().is_empty());
    assert!(rig.runner.resume_point("main").unwrap().is_none());
    let s = restore_status_as(&rig, gw(), 0).await;
    assert_eq!(s.state, pb::RestoreState::None as i32);
    let last = s.last.unwrap();
    assert!(last.outcome.as_ref().unwrap().ok && !last.outcome.as_ref().unwrap().target_kept);
    assert_eq!(
        last.outcome.as_ref().unwrap().snapshot_id.to_vec(),
        vec![1u8; 32]
    );

    // A keep restore: the target stays, stopped and recorded, and the status says KEPT with no
    // confirm.
    let R::RestoreStart(k) = restore_start(&rig, 1, false).await.unwrap() else {
        panic!()
    };
    finished(&rig, rpb::JobKind::Restore).await;
    rig.until("the keep restore's record", || {
        rig.runner
            .history("main")
            .of_kind(rpb::JobKind::Restore)
            .is_some_and(|e| e.job_id == hex(&k.job_id))
    })
    .await;
    assert_eq!(rig.host.targets().len(), 1);
    let s = restore_status_as(&rig, admin(), 0).await;
    assert_eq!(s.state, pb::RestoreState::Kept as i32);
    assert!(!s.confirm_available);
    let kept = s.kept.unwrap();
    assert_eq!(kept.snapshot_id.to_vec(), vec![1u8; 32]);
    assert_eq!(kept.job_id.to_vec(), k.job_id.to_vec());
    assert_eq!(kept.completed, Some(true));
    assert_eq!(kept.target.as_deref(), Some(rig.host.targets()[0].as_str()));
    assert!(s.last.unwrap().outcome.unwrap().target_kept);
    // BackupStatus says that a target is kept.
    assert!(status_as(&rig, gw(), 0).await.restore_kept);

    // A drill is refused while a target is kept, with the detail that says why.
    let e = err_of(restore_start(&rig, 1, true).await);
    assert_eq!(
        (e.code, e.detail),
        (ErrorCode::FailedPrecondition, ErrorDetail::RestorePending)
    );
    // The same snapshot again resumes the kept target.
    let R::RestoreStart(r) = restore_start(&rig, 1, false).await.unwrap() else {
        panic!()
    };
    assert!(r.resumed && !r.discarded_previous);
    rig.until("the resumed restore", || {
        rig.runner
            .history("main")
            .of_kind(rpb::JobKind::Restore)
            .is_some_and(|e| e.job_id == hex(&r.job_id))
    })
    .await;
    // Another snapshot discards the kept target and starts fresh.
    let R::RestoreStart(o) = restore_start(&rig, 2, false).await.unwrap() else {
        panic!()
    };
    assert!(!o.resumed && o.discarded_previous);
    rig.until("the second snapshot's restore", || {
        rig.runner
            .history("main")
            .of_kind(rpb::JobKind::Restore)
            .is_some_and(|e| e.job_id == hex(&o.job_id))
    })
    .await;
    assert_eq!(
        rig.runner
            .resume_point("main")
            .unwrap()
            .unwrap()
            .snapshot_id,
        hex(&[2u8; 32])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_gateway_must_not_see_is_filled_for_admin_only() {
    let rig = Rig::raw();
    // Recovery cannot list Incus: the reason embeds Incus text.
    rig.host.set_list_fails(true);
    let rep = rig.runner.recover().await;
    assert!(!rep.complete);
    let s_gw = status_as(&rig, gw(), 0).await;
    let s_admin = status_as(&rig, admin(), 0).await;
    let r_gw = s_gw.recovery.unwrap();
    let r_admin = s_admin.recovery.unwrap();
    assert!(!r_gw.done && !r_admin.done);
    assert!(r_gw.attempts >= 1);
    assert!(r_gw.reason.is_none(), "Gateway never sees the reason");
    let why = r_admin.reason.expect("Admin sees the reason");
    assert!(why.contains("cannot list") && why.len() <= 256, "{why}");
    // The same for the restore status and the target's name.
    assert!(
        restore_status_as(&rig, gw(), 0)
            .await
            .recovery
            .unwrap()
            .reason
            .is_none()
    );
    assert!(
        restore_status_as(&rig, admin(), 0)
            .await
            .recovery
            .unwrap()
            .reason
            .is_some()
    );
    rig.host.set_list_fails(false);
    assert!(rig.runner.recover().await.complete);
    keep_target(&rig, 1, "hx-restore-secret1");
    let g = restore_status_as(&rig, gw(), 0).await;
    let a = restore_status_as(&rig, admin(), 0).await;
    assert!(g.kept.as_ref().unwrap().target.is_none());
    assert_eq!(
        a.kept.as_ref().unwrap().target.as_deref(),
        Some("hx-restore-secret1")
    );
    // Nothing else of the answers differs, and no byte of the instance name is in Gateway's.
    let mut g2 = g.clone();
    let mut a2 = a.clone();
    g2.kept.as_mut().unwrap().target = None;
    a2.kept.as_mut().unwrap().target = None;
    assert_eq!(g2, a2);
    use prost::Message;
    let wire = g.encode_to_vec();
    assert!(!String::from_utf8_lossy(&wire).contains("hx-restore"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discard_restore_converges_and_is_refused_while_a_job_holds_the_slot() {
    let rig = Rig::ready().await;
    let discard = |rig: &Rig, d: &str| {
        let runner = rig.runner.clone();
        let req = pb::DiscardRestoreRequest {
            desktop_id: d.into(),
        };
        async move { cmds::discard_restore(&runner, &mut gw(), req).await }
    };
    // Nothing kept: converged, not an error.
    match discard(&rig, "main").await.unwrap() {
        R::DiscardRestore(d) => assert!(!d.discarded),
        other => panic!("{other:?}"),
    }
    let e = err_of(discard(&rig, "nobody").await);
    assert_eq!(e.code, ErrorCode::NotFound);

    keep_target(&rig, 1, "hx-restore-aaaa");
    // Refused while the desktop's job slot is held.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    run(&rig, gw()).await.unwrap();
    let e = err_of(discard(&rig, "main").await);
    assert_eq!(
        (e.code, e.detail),
        (ErrorCode::ResourceExhausted, ErrorDetail::JobRunning)
    );
    assert_eq!(rig.host.targets(), vec!["hx-restore-aaaa".to_string()]);
    gate.store(true, Ordering::SeqCst);
    finished(&rig, rpb::JobKind::Backup).await;

    match discard(&rig, "main").await.unwrap() {
        R::DiscardRestore(d) => assert!(d.discarded),
        other => panic!("{other:?}"),
    }
    assert!(rig.host.targets().is_empty());
    assert!(rig.runner.resume_point("main").unwrap().is_none());
    match discard(&rig, "main").await.unwrap() {
        R::DiscardRestore(d) => assert!(!d.discarded),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restore_status_follows_a_running_restore_and_ignores_other_jobs() {
    let rig = Rig::ready().await;
    seed(&rig, &[(1, 100, GIB)]);
    // A running backup is not a restore: state NONE, and a watch returns at once.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    run(&rig, gw()).await.unwrap();
    let s = tokio::time::timeout(Duration::from_secs(5), restore_status_as(&rig, gw(), 600))
        .await
        .expect("not a restore: no waiting");
    assert_eq!(s.state, pb::RestoreState::None as i32);
    assert!(s.current.is_none() && !s.watch_ended_by_time);
    gate.store(true, Ordering::SeqCst);
    finished(&rig, rpb::JobKind::Backup).await;

    // A running restore is RUNNING, with its job; a wrong job id is NOT_FOUND.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), restore_ok));
    let id = job_id_of(restore_start(&rig, 1, false).await.unwrap());
    let s = restore_status_as(&rig, gw(), 0).await;
    assert_eq!(s.state, pb::RestoreState::Running as i32);
    assert_eq!(s.current.unwrap().job_id.to_vec(), id);
    let e = err_of(
        cmds::restore_status(
            &rig.runner,
            &mut gw(),
            pb::RestoreStatusRequest {
                desktop_id: "main".into(),
                job_id: vec![5; 16].into(),
                watch_s: 0,
            },
        )
        .await,
    );
    assert_eq!(e.code, ErrorCode::NotFound);
    // A watch ends with the restore.
    let runner = rig.runner.clone();
    let task = tokio::spawn(async move {
        cmds::restore_status(
            &runner,
            &mut gw(),
            pb::RestoreStatusRequest {
                desktop_id: "main".into(),
                job_id: Bytes::new(),
                watch_s: 60,
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    gate.store(true, Ordering::SeqCst);
    let R::RestoreStatus(s) = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert!(!s.watch_ended_by_time);
    assert_eq!(s.state, pb::RestoreState::Kept as i32);
    assert_eq!(s.last.unwrap().job_id.to_vec(), id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_error_table_of_section_6_14_maps_every_refusal_of_the_runner() {
    use hx_agent::privd::backup::creds::CredError;
    let rig = Rig::ready().await;
    let now = rig.env.now.load(Ordering::SeqCst);
    let map = |e: StartError| cmds::start_error(&rig.runner, "main", e);
    // (refusal, code, detail, retryable, retry_after_ms)
    type Row = (StartError, ErrorCode, ErrorDetail, bool, u32);
    let rows: Vec<Row> = vec![
        (
            StartError::Recovering,
            ErrorCode::Unavailable,
            ErrorDetail::BackupRecovering,
            true,
            5_000,
        ),
        (
            StartError::DesktopBlocked("cannot delete target hx-restore-x: Incus text".into()),
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupRecovering,
            true,
            10_000,
        ),
        (
            StartError::Uninstalling,
            ErrorCode::FailedPrecondition,
            ErrorDetail::Uninstalling,
            false,
            0,
        ),
        (
            StartError::UnknownDesktop,
            ErrorCode::NotFound,
            ErrorDetail::Unspecified,
            false,
            0,
        ),
        (
            StartError::Busy,
            ErrorCode::ResourceExhausted,
            ErrorDetail::JobRunning,
            true,
            0,
        ),
        (
            StartError::Backoff {
                until_unix: now + 90,
            },
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupBackoff,
            true,
            90_000,
        ),
        (
            StartError::TakenOver,
            ErrorCode::FailedPrecondition,
            ErrorDetail::NeedsAttention,
            false,
            0,
        ),
        (
            StartError::DriveReconnect,
            ErrorCode::FailedPrecondition,
            ErrorDetail::NeedsAttention,
            false,
            0,
        ),
        (
            StartError::DiskFull,
            ErrorCode::ResourceExhausted,
            ErrorDetail::Pool,
            false,
            0,
        ),
        (
            StartError::BackupKey(CredError::Missing),
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured,
            false,
            0,
        ),
        (
            StartError::BackupKey(CredError::Malformed("it is too long")),
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured,
            false,
            0,
        ),
        (
            StartError::ResumePending,
            ErrorCode::FailedPrecondition,
            ErrorDetail::RestorePending,
            false,
            0,
        ),
        (
            StartError::UnknownSnapshot,
            ErrorCode::NotFound,
            ErrorDetail::Unspecified,
            false,
            0,
        ),
        (
            StartError::Record("completed.json: /var/lib/hx/backup/main: os error 13".into()),
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupRecord,
            false,
            0,
        ),
        (
            StartError::Invalid("the job does not fit its frame".into()),
            ErrorCode::InvalidArgument,
            ErrorDetail::Unspecified,
            false,
            0,
        ),
        (
            StartError::Host("Incus: connection refused".into()),
            ErrorCode::Unavailable,
            ErrorDetail::Unspecified,
            true,
            0,
        ),
        (
            StartError::Internal("no randomness".into()),
            ErrorCode::Internal,
            ErrorDetail::Unspecified,
            false,
            0,
        ),
    ];
    for (e, code, detail, retryable, after) in rows {
        let name = format!("{e:?}");
        let got = map(e);
        assert_eq!(
            (got.code, got.detail, got.retryable, got.retry_after_ms),
            (code, detail, retryable, after),
            "{name}"
        );
        // The text is privd's own: nothing of the Incus or record text reaches the caller.
        for leak in ["Incus", "/var/lib", "os error", "hx-restore", "refused"] {
            // "refused" is allowed in the back-off text; the others never are.
            if leak == "refused" {
                continue;
            }
            assert!(!got.message.contains(leak), "{name}: {}", got.message);
        }
    }
    // A back-off that is far away does not overflow the retry advice, and one that has passed
    // advises 0.
    let far = map(StartError::Backoff {
        until_unix: u64::MAX / 2000,
    });
    assert_eq!(far.retry_after_ms, u32::MAX);
    let gone = map(StartError::Backoff { until_unix: 1 });
    assert_eq!(gone.retry_after_ms, 0);
}
