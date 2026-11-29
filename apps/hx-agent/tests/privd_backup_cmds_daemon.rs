//! The backup commands through the daemon (ipc.md section 6.14): authorization by phase and role,
//! the rate limits of the table, the mutating cap, the error mapping of a refused admission over
//! the daemon's own runner, and a request over the real socket with the watch. The runner's
//! behaviour with a fake worker is in `privd_backup_cmds.rs`.

use std::time::{Duration, Instant};

use hx_agent::privd::daemon::Ctx;
use hx_agent::privd::testing::{Harness, RawClient, error_of, request};
use hx_ipc::privd::pb::{
    self, ErrorCode, ErrorDetail, Role, frame::Frame as F, request::Command, response::Result as R,
};
use prost::Message;

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

fn ctx(role: Role) -> Ctx {
    Ctx::new(role)
}

async fn call(h: &Harness, role: Role, command: Command) -> pb::Response {
    h.daemon.handle(request(1, command), ctx(role)).await
}

fn ok(r: pb::Response) -> R {
    match r.result {
        Some(R::Error(e)) => panic!("{:?} {:?}: {}", e.code(), e.detail(), e.message),
        Some(v) => v,
        None => panic!("empty response"),
    }
}

fn err(r: &pb::Response) -> pb::Error {
    error_of(r)
        .unwrap_or_else(|| panic!("expected an error, got {r:?}"))
        .clone()
}

async fn ready(h: &Harness) {
    ok(call(h, Role::Admin, Command::BeginSetup(Default::default())).await);
    ok(call(
        h,
        Role::Admin,
        Command::FinishSetup(pb::FinishSetupRequest { force: Some(true) }),
    )
    .await);
    h.incus
        .add_desktop("hx-main", "ubuntu-24.04-xfce-basic", "alice", true);
    h.daemon.register_desktop("main").unwrap();
    h.daemon.recover_backups().await;
    assert!(h.daemon.backups().is_recovered());
}

fn run_cmd() -> Command {
    Command::BackupRun(pb::BackupRunRequest {
        desktop_id: "main".into(),
    })
}

fn status_cmd(watch_s: u32) -> Command {
    Command::BackupStatus(pb::BackupStatusRequest {
        desktop_id: "main".into(),
        job_id: Default::default(),
        watch_s,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_phase_gates_the_routine_commands_and_the_reads_answer_for_a_known_desktop_only() {
    let h = Harness::start(me());
    // Not set up: class A is `SETUP_WINDOW_CLOSED` for Gateway; Admin is let through to the
    // command, which finds no such desktop.
    let r = call(&h, Role::Gateway, run_cmd()).await;
    let e = err(&r);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::SetupWindowClosed
        )
    );
    let r = call(&h, Role::Admin, run_cmd()).await;
    assert!(matches!(
        err(&r).code(),
        ErrorCode::Unavailable | ErrorCode::NotFound
    ));
    // Class R is never gated by the phase, and an unknown desktop is NOT_FOUND.
    for c in [
        status_cmd(0),
        Command::ListBackups(pb::ListBackupsRequest {
            desktop_id: "main".into(),
            before_unix: 0,
            limit: 0,
        }),
        Command::RestoreStatus(pb::RestoreStatusRequest {
            desktop_id: "main".into(),
            job_id: Default::default(),
            watch_s: 0,
        }),
    ] {
        let r = call(&h, Role::Gateway, c).await;
        assert_eq!(err(&r).code(), ErrorCode::NotFound, "{r:?}");
    }
    ready(&h).await;
    // Both roles read an empty status of a desktop that never backed up.
    for role in [Role::Gateway, Role::Admin] {
        let R::BackupStatus(s) = ok(call(&h, role, status_cmd(0)).await) else {
            panic!("not a status")
        };
        assert!(s.current.is_none() && s.last.is_empty() && s.backups_recorded == 0);
        assert!(s.recovery.unwrap().done);
        let R::ListBackups(l) = ok(call(
            &h,
            role,
            Command::ListBackups(pb::ListBackupsRequest {
                desktop_id: "main".into(),
                before_unix: 0,
                limit: 0,
            }),
        )
        .await) else {
            panic!("not a list")
        };
        assert!(l.entries.is_empty());
        let R::RestoreStatus(s) = ok(call(
            &h,
            role,
            Command::RestoreStatus(pb::RestoreStatusRequest {
                desktop_id: "main".into(),
                job_id: Default::default(),
                watch_s: 0,
            }),
        )
        .await) else {
            panic!("not a restore status")
        };
        assert_eq!(s.state, pb::RestoreState::None as i32);
    }
    // The audit log has the per-request record with the command and the desktop.
    let lines = h.audit.lines();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("BackupStatus") && l.contains("main")),
        "{lines:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_without_backup_credentials_answers_backup_not_configured_and_audits_nothing_of_a_job()
 {
    let h = Harness::start(me());
    ready(&h).await;
    for role in [Role::Gateway, Role::Admin] {
        let r = call(&h, role, run_cmd()).await;
        let e = err(&r);
        assert_eq!(
            (e.code(), e.detail(), e.retryable),
            (
                ErrorCode::FailedPrecondition,
                ErrorDetail::BackupNotConfigured,
                false
            )
        );
    }
    assert!(
        !h.audit.lines().iter().any(|l| l.contains("requested:")),
        "a refused job is not a job"
    );
    // The other job-starting commands meet the same refusal in the same place. (A restore of a
    // snapshot privd never recorded is NOT_FOUND only once admission reaches that check, which
    // is after the credentials: with no backup key it is BACKUP_NOT_CONFIGURED, as here.)
    let r = call(
        &h,
        Role::Gateway,
        Command::VerifyBackup(pb::VerifyBackupRequest {
            desktop_id: "main".into(),
            read_data_percent: 0,
        }),
    )
    .await;
    assert_eq!(err(&r).detail(), ErrorDetail::BackupNotConfigured);
    let r = call(
        &h,
        Role::Gateway,
        Command::RestoreStart(pb::RestoreStartRequest {
            desktop_id: "main".into(),
            snapshot_id: vec![1; 32].into(),
            drill: false,
        }),
    )
    .await;
    assert_eq!(err(&r).detail(), ErrorDetail::BackupNotConfigured);
    // DiscardRestore converges on a desktop with nothing kept.
    let R::DiscardRestore(d) = ok(call(
        &h,
        Role::Gateway,
        Command::DiscardRestore(pb::DiscardRestoreRequest {
            desktop_id: "main".into(),
        }),
    )
    .await) else {
        panic!("not a discard result")
    };
    assert!(!d.discarded);
    // BackupCancel with nothing running is a success.
    let R::BackupCancel(c) = ok(call(
        &h,
        Role::Gateway,
        Command::BackupCancel(pb::BackupCancelRequest {
            desktop_id: "main".into(),
            job_id: Default::default(),
        }),
    )
    .await) else {
        panic!("not a cancel result")
    };
    assert!(!c.cancelled);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rate_limits_of_the_table_apply_per_role_and_desktop() {
    // BackupRun: 12 an hour. Every call is admitted and refused by the command itself (no
    // credentials), so what changes at the 13th is the code.
    let h = Harness::start(me());
    ready(&h).await;
    for i in 0..12 {
        let r = call(&h, Role::Admin, run_cmd()).await;
        assert_eq!(
            err(&r).detail(),
            ErrorDetail::BackupNotConfigured,
            "call {i}"
        );
    }
    let e = err(&call(&h, Role::Admin, run_cmd()).await);
    assert_eq!(e.code(), ErrorCode::ResourceExhausted);
    assert!(e.retry_after_ms > 0 && e.retryable);
    // Another role has its own bucket; the hour passing frees the first.
    let e = err(&call(&h, Role::Gateway, run_cmd()).await);
    assert_eq!(e.detail(), ErrorDetail::BackupNotConfigured);
    h.clock.advance_secs(3_601);
    let e = err(&call(&h, Role::Admin, run_cmd()).await);
    assert_eq!(e.detail(), ErrorDetail::BackupNotConfigured);

    // VerifyBackup: 4 a day. PruneBackups: 6 a day. RestoreStart and DiscardRestore: 6 an hour.
    let h = Harness::start(me());
    ready(&h).await;
    let verify = || {
        Command::VerifyBackup(pb::VerifyBackupRequest {
            desktop_id: "main".into(),
            read_data_percent: 5,
        })
    };
    for _ in 0..4 {
        assert_eq!(
            err(&call(&h, Role::Admin, verify()).await).detail(),
            ErrorDetail::BackupNotConfigured
        );
    }
    assert_eq!(
        err(&call(&h, Role::Admin, verify()).await).code(),
        ErrorCode::ResourceExhausted
    );
    let prune = || {
        Command::PruneBackups(pb::PruneBackupsRequest {
            desktop_id: "main".into(),
            retention: pb::RetentionPreset::Every12h as i32,
        })
    };
    for _ in 0..6 {
        assert_eq!(
            err(&call(&h, Role::Admin, prune()).await).detail(),
            ErrorDetail::BackupNotConfigured
        );
    }
    assert_eq!(
        err(&call(&h, Role::Admin, prune()).await).code(),
        ErrorCode::ResourceExhausted
    );
    let discard = || {
        Command::DiscardRestore(pb::DiscardRestoreRequest {
            desktop_id: "main".into(),
        })
    };
    for _ in 0..6 {
        ok(call(&h, Role::Admin, discard()).await);
    }
    assert_eq!(
        err(&call(&h, Role::Admin, discard()).await).code(),
        ErrorCode::ResourceExhausted
    );
    let restore = || {
        Command::RestoreStart(pb::RestoreStartRequest {
            desktop_id: "main".into(),
            snapshot_id: vec![1; 32].into(),
            drill: true,
        })
    };
    for _ in 0..6 {
        assert_eq!(
            err(&call(&h, Role::Admin, restore()).await).detail(),
            ErrorDetail::BackupNotConfigured
        );
    }
    assert_eq!(
        err(&call(&h, Role::Admin, restore()).await).code(),
        ErrorCode::ResourceExhausted
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_commands_count_toward_the_thirty_a_minute_of_gateway_and_the_reads_do_not() {
    let h = Harness::start(me());
    ready(&h).await;
    // 30 BackupCancel (class A, no rate rule of its own) fill the Gateway's minute.
    let cancel = || {
        Command::BackupCancel(pb::BackupCancelRequest {
            desktop_id: "main".into(),
            job_id: Default::default(),
        })
    };
    for _ in 0..30 {
        ok(call(&h, Role::Gateway, cancel()).await);
    }
    let e = err(&call(&h, Role::Gateway, cancel()).await);
    assert_eq!(e.code(), ErrorCode::ResourceExhausted);
    assert!(e.message.contains("per minute"), "{}", e.message);
    // Reads do not count (they have their 20 a second), and Admin is exempt from the cap.
    ok(call(&h, Role::Gateway, status_cmd(0)).await);
    for _ in 0..40 {
        ok(call(&h, Role::Admin, cancel()).await);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn over_the_socket_a_watch_with_no_job_answers_at_once_and_the_bounds_are_enforced() {
    let h = Harness::start(me());
    ready(&h).await;
    let mut c: RawClient = h.connect();
    let ack = c.hello();
    assert_eq!(ack.role(), Role::Gateway);
    // A watch of 600 s with nothing to watch returns at once.
    let started = Instant::now();
    let r = c.call(status_cmd(600), &[]);
    assert!(started.elapsed() < Duration::from_secs(5));
    let R::BackupStatus(s) = ok(r) else {
        panic!("not a status")
    };
    assert!(!s.watch_ended_by_time);
    // 601 seconds never reaches the command: the bound is the server's (sent as raw bytes,
    // because the client-side codec refuses to encode it).
    let bad = pb::Frame {
        frame: Some(F::Request(pb::Request {
            request_id: 99,
            deadline_ms: 0,
            secret_slots: vec![],
            command: Some(status_cmd(601)),
        })),
    };
    let body = bad.encode_to_vec();
    let mut raw = ((body.len() + 1) as u32).to_le_bytes().to_vec();
    raw.push(1);
    raw.extend_from_slice(&body);
    c.send_raw(&raw);
    let r = c.wait_response(99);
    assert_eq!(err(&r).code(), ErrorCode::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_commands_that_stay_reserved_still_answer_unimplemented() {
    let h = Harness::start(me());
    ready(&h).await;
    for c in [
        Command::SetBackupSchedule(Default::default()),
        Command::SetBackupCredentials(Default::default()),
        Command::RestoreConfirm(Default::default()),
        Command::GenerateRecoveryKey(Default::default()),
        Command::BeginSecretUpload(pb::BeginSecretUploadRequest {
            kind: pb::SecretKind::DriveToken as i32,
            desktop_id: "main".into(),
        }),
        Command::GetRecoveryKeyBox(Default::default()),
        Command::ConfirmRecoveryKey(Default::default()),
    ] {
        let r = call(&h, Role::Gateway, c).await;
        assert_eq!(err(&r).code(), ErrorCode::Unimplemented, "{r:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rate_buckets_are_per_desktop() {
    // BackupRun: 12 an hour per role and desktop. Another desktop has its own bucket.
    let h = Harness::start(me());
    ready(&h).await;
    h.incus
        .add_desktop("hx-other", "ubuntu-24.04-xfce-basic", "bob", true);
    h.daemon.register_desktop("other").unwrap();
    let run_on = |d: &str| {
        Command::BackupRun(pb::BackupRunRequest {
            desktop_id: d.into(),
        })
    };
    for _ in 0..12 {
        assert_eq!(
            err(&call(&h, Role::Admin, run_on("main")).await).detail(),
            ErrorDetail::BackupNotConfigured
        );
    }
    assert_eq!(
        err(&call(&h, Role::Admin, run_on("main")).await).code(),
        ErrorCode::ResourceExhausted
    );
    // "other" is untouched by the exhausted bucket of "main".
    for _ in 0..12 {
        assert_eq!(
            err(&call(&h, Role::Admin, run_on("other")).await).detail(),
            ErrorDetail::BackupNotConfigured
        );
    }
    assert_eq!(
        err(&call(&h, Role::Admin, run_on("other")).await).code(),
        ErrorCode::ResourceExhausted
    );
}

fn presence_on(d: &str, active: bool) -> Command {
    Command::SetClientPresence(pb::SetClientPresenceRequest {
        desktop_id: d.into(),
        active,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_client_presence_is_class_a_per_desktop_rate_limited_and_not_counted_toward_the_thirty()
{
    let h = Harness::start(me());
    // Not set up: class A is refused for Gateway like the other routine commands.
    let e = err(&call(&h, Role::Gateway, presence_on("main", true)).await);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::SetupWindowClosed
        )
    );
    ready(&h).await;
    h.incus
        .add_desktop("hx-other", "ubuntu-24.04-xfce-basic", "bob", true);
    h.daemon.register_desktop("other").unwrap();
    // Both roles are served, and the answer is the cap.
    let R::SetClientPresence(r) = ok(call(&h, Role::Gateway, presence_on("main", true)).await)
    else {
        panic!("not a presence result")
    };
    assert_eq!(r.upload_cap_bps, 524_288);
    let R::SetClientPresence(r) = ok(call(&h, Role::Admin, presence_on("main", true)).await) else {
        panic!("not a presence result")
    };
    assert_eq!(r.upload_cap_bps, 524_288);
    // Unknown desktop: NOT_FOUND, and nothing is recorded for it, whatever the id looks like (a
    // malformed one is refused earlier, at the socket: `hx-ipc`'s validation).
    for id in ["ghost", "../x"] {
        let e = err(&call(&h, Role::Gateway, presence_on(id, true)).await);
        assert_eq!(e.code(), ErrorCode::NotFound, "{id}");
        assert!(!h.daemon.backups().upload().client_active(id));
    }
    // Not counted toward the 30 a minute: 97 more of them (the Gateway has made 98 for "main" and
    // the refused ones above consumed nothing of the hourly bucket), then the Gateway still has
    // its whole 30.
    for _ in 0..97 {
        ok(call(&h, Role::Gateway, presence_on("main", true)).await);
    }
    for _ in 0..30 {
        ok(call(
            &h,
            Role::Gateway,
            Command::BackupCancel(pb::BackupCancelRequest {
                desktop_id: "main".into(),
                job_id: Default::default(),
            }),
        )
        .await);
    }
    // 120 an hour per role and desktop: 98 are used, 22 are left and the 23rd is refused;
    // "other" is untouched.
    for _ in 0..22 {
        ok(call(&h, Role::Gateway, presence_on("main", true)).await);
    }
    let e = err(&call(&h, Role::Gateway, presence_on("main", true)).await);
    assert_eq!(e.code(), ErrorCode::ResourceExhausted);
    assert!(e.retry_after_ms > 0 && e.retryable);
    ok(call(&h, Role::Gateway, presence_on("other", true)).await);
    // Admin has a bucket of its own, and the hour frees the first.
    ok(call(&h, Role::Admin, presence_on("main", false)).await);
    h.clock.advance_secs(3_601);
    ok(call(&h, Role::Gateway, presence_on("main", false)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn made_up_desktop_ids_make_no_buckets_and_their_audit_lines_are_throttled() {
    let h = Harness::start(me());
    ready(&h).await;
    let keys_before = h.daemon.limiter_keys();
    let lines_before = h.audit.lines().len();
    let (mut not_found, mut limited) = (0, 0);
    for i in 0..5000 {
        let r = call(&h, Role::Gateway, presence_on(&format!("u{i}"), true)).await;
        match err(&r).code() {
            ErrorCode::NotFound => not_found += 1,
            ErrorCode::ResourceExhausted => limited += 1,
            c => panic!("{c:?}"),
        }
    }
    // They share one bucket per role and command: 120 a time, then the shared limit.
    assert_eq!((not_found, limited), (120, 4880));
    assert!(
        h.daemon.limiter_keys() <= keys_before + 3,
        "{} keys after {keys_before}",
        h.daemon.limiter_keys()
    );
    // The audit log did not take 5000 lines: refusals and NOT_FOUND share the 5 a second.
    let lines = h.audit.lines().len() - lines_before;
    assert!(lines <= 20, "{lines} audit lines");
    // A desktop privd manages keeps its own bucket.
    ok(call(&h, Role::Gateway, presence_on("main", true)).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hosts_disk_use_is_none_when_incus_reports_nothing_or_zero() {
    use hx_agent::privd::backup::host::{BackupHost, IncusHost};
    use hx_agent::privd::testing::FakeProbe;
    let h = Harness::start(me());
    ready(&h).await;
    let host = IncusHost::new(
        h.incus.client(),
        hx_provision::host::Naming::production(),
        h.runner.clone(),
        std::sync::Arc::new(FakeProbe::default()),
    );
    let set = |extra: serde_json::Value| {
        h.incus.with(|s| {
            s.instances.get_mut("hx-main").unwrap().state_extra = extra;
        });
    };
    let used = || async {
        host.desktop_facts("hx-main")
            .await
            .unwrap()
            .unwrap()
            .disk_used_bytes
    };
    set(serde_json::json!({"disk": {"root": {"usage": 5_368_709_120u64}}}));
    assert_eq!(used().await, Some(5_368_709_120));
    // A driver without accounting reports 0 (or nothing): that is no figure.
    set(serde_json::json!({"disk": {"root": {"usage": 0}}}));
    assert_eq!(used().await, None);
    set(serde_json::json!({"disk": {}}));
    assert_eq!(used().await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_real_desktop_named_unknown_does_not_share_the_bucket_of_made_up_ids() {
    let h = Harness::start(me());
    ready(&h).await;
    h.incus
        .add_desktop("hx-unknown", "ubuntu-24.04-xfce-basic", "bob", true);
    h.daemon.register_desktop("unknown").unwrap();
    // Drain the shared bucket of made-up ids.
    for i in 0..200 {
        let e = err(&call(&h, Role::Gateway, presence_on(&format!("u{i}"), true)).await);
        assert!(matches!(
            e.code(),
            ErrorCode::NotFound | ErrorCode::ResourceExhausted
        ));
    }
    assert_eq!(
        err(&call(&h, Role::Gateway, presence_on("zz", true)).await).code(),
        ErrorCode::ResourceExhausted
    );
    // The real desktop has its own bucket.
    ok(call(&h, Role::Gateway, presence_on("unknown", true)).await);
}
