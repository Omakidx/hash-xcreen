//! The quota check of a `BACKUP` (ipc.md section 29, "The quota check", W5b-2): `QUOTA_SHORT` and
//! the alert `DRIVE_FULL` before anything is snapshotted or uploaded, the estimate, hostile
//! `Quota` answers and the other ways the check ends. The fakes and the manual clock of the
//! other backup tests.

mod backup_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use backup_common::*;
use bytes::Bytes;
use hx_agent::privd::backup::completed::{CompletedBackup, CompletedRecord, QUOTA_MIN_ESTIMATE};
use hx_agent::privd::backup::runner::QuotaInfo;
use hx_agent::privd::backup::slot::{Backoff, BackupDirs};
use hx_agent::privd::backup::spec::JobSpec;
use hx_agent::privd::backup::upload::DEFAULT_CAP;
use hx_agent::privd::backup::{AlertKind, Failure, JobState};
use hx_agent::privd::state::Flag;
use hx_ipc::repo::pb::{self, ErrorClass, ObjectType as T};

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;

fn backup_ok(w: &mut WorkerPeer) {
    let s = w.put(T::Snapshot, &body(100, 9));
    w.finish_ok(pb::JobResult {
        snapshot_id: Bytes::copy_from_slice(&s),
        bytes_added: 1000,
        ..Default::default()
    });
}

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
            w.finish_err(pb::WorkerError::Cancelled);
        } else {
            then(w);
        }
    }
}

fn dirs(rig: &Rig) -> BackupDirs {
    BackupDirs::new(&rig.cfg.state_dir)
}

fn quota(rig: &Rig, limit: u64, usage: u64, trash: u64) {
    rig.drive.knobs.lock().unwrap().quota = Some((limit, usage, trash));
}

/// Writes `completed.json` with `(time, bytes_added)` entries.
fn seed(rig: &Rig, entries: &[(u64, u64)]) {
    let d = dirs(rig);
    d.ensure_desktop_dir("main").unwrap();
    let mut rec = CompletedRecord::default();
    for (n, (t, added)) in entries.iter().enumerate() {
        rec.add(CompletedBackup {
            snapshot_id: hex(&[n as u8 + 1; 32]),
            job_id: hex(&[n as u8 + 1; 16]),
            time_unix: *t,
            files_new: 1,
            files_changed: 1,
            files_unmodified: 1,
            bytes_processed: 10 * GIB,
            bytes_added: *added,
            warnings: 0,
        });
    }
    rec.store(&d.completed_path("main").unwrap()).unwrap();
}

async fn run(rig: &Rig) -> Arc<hx_agent::privd::backup::JobOutcome> {
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rig.outcome(&h).await
}

/// Runs a backup that must pass the check and returns what the check recorded.
async fn estimate_of(rig: &Rig) -> u64 {
    rig.worker(backup_ok);
    let out = run(rig).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
    rig.runner.quota("main").expect("a quota was read").estimate
}

// ----- QUOTA_SHORT --------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_short_drive_fails_the_job_before_any_snapshot_with_the_alert_and_no_back_off() {
    let rig = Rig::ready().await;
    // No record yet: half of the desktop's 4 GiB of used disk, 2 GiB. The Drive has 1.5 GiB left.
    quota(&rig, 10 * GIB, 10 * GIB - 3 * GIB / 2, 3 * GIB);
    rig.worker(backup_ok);
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    let out = rig.outcome(&h).await;
    assert_eq!(out.result.as_ref().unwrap_err(), &Failure::QuotaShort);
    assert_eq!(out.result.as_ref().unwrap_err().name(), "QUOTA_SHORT");
    // Nothing was snapshotted, no helper was made, nothing was uploaded.
    assert!(rig.host.snapshots("hx-main").is_empty());
    let log = rig.host.log();
    assert!(
        !log.iter()
            .any(|l| l.starts_with("create_snapshot") || l.starts_with("create_helper")),
        "{log:?}"
    );
    for ty in [T::Pack, T::Index, T::Snapshot, T::Config] {
        assert!(rig.drive.objects(ty).is_empty());
    }
    assert!(
        !rig.drive
            .seen()
            .iter()
            .any(|s| matches!(s, Seen::Request(r) if r.starts_with("write"))
                || matches!(s, Seen::Data { .. })),
        "{:?}",
        rig.drive.seen()
    );
    // The session was closed in order.
    rig.until("Bye", || rig.drive.seen().contains(&Seen::Bye))
        .await;
    // The owner alert, once, naming the desktop and the job; no back-off, no attention flag.
    let alerts = rig.env.alerts.lock().unwrap().clone();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].kind, AlertKind::DriveFull);
    assert_eq!(alerts[0].desktop_id, "main");
    assert_eq!(alerts[0].job_id, h.job_id);
    assert!(
        Backoff::load(&dirs(&rig).backoff_path("main").unwrap())
            .unwrap()
            .is_none()
    );
    assert!(rig.env.flags.lock().unwrap().is_empty());
    // The audit line carries numbers only.
    let a = rig.audit();
    assert!(
        a.contains("QUOTA_SHORT") && a.contains("failure=QUOTA_SHORT"),
        "{a}"
    );
    // History shows the failure; the slot is free and a roomier Drive lets the next one run.
    let e = rig.runner.history("main");
    let e = e.of_kind(pb::JobKind::Backup).unwrap();
    assert_eq!(e.failure.as_deref(), Some("QUOTA_SHORT"));
    assert!(!e.ok);
    quota(&rig, 100 * GIB, GIB, 0);
    assert!(run(&rig).await.result.is_ok(), "{}", rig.audit());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn free_space_equal_to_the_estimate_passes_and_one_byte_less_does_not() {
    let rig = Rig::ready().await;
    let est = 2 * GIB; // half of 4 GiB
    rig.worker(backup_ok);
    quota(&rig, est + 5 * GIB, 5 * GIB + 1, 0);
    assert_eq!(
        run(&rig).await.result.as_ref().unwrap_err(),
        &Failure::QuotaShort
    );
    quota(&rig, est + 5 * GIB, 5 * GIB, 0);
    assert!(run(&rig).await.result.is_ok(), "{}", rig.audit());
    let q = rig.runner.quota("main").unwrap();
    assert_eq!(
        q,
        QuotaInfo {
            limit: est + 5 * GIB,
            usage: 5 * GIB,
            usage_in_trash: 0,
            checked_unix: 1_800_000_000,
            estimate: 2 * GIB,
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limit_zero_is_unlimited_and_a_usage_above_the_limit_leaves_nothing_free() {
    // Unlimited: whatever the usage says.
    let rig = Rig::ready().await;
    rig.worker(backup_ok);
    quota(&rig, 0, u64::MAX, u64::MAX);
    assert!(run(&rig).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.runner.quota("main").unwrap().usage, u64::MAX);
    assert!(rig.env.alerts.lock().unwrap().is_empty());
    // A usage above the limit: free is 0, with no wrap-around, whatever the figures.
    for (limit, usage) in [(GIB, 2 * GIB), (1, u64::MAX), (u64::MAX - 1, u64::MAX)] {
        let rig = Rig::ready().await;
        rig.worker(backup_ok);
        quota(&rig, limit, usage, u64::MAX);
        assert_eq!(
            run(&rig).await.result.as_ref().unwrap_err(),
            &Failure::QuotaShort,
            "limit {limit} usage {usage}"
        );
        assert!(rig.host.snapshots("hx-main").is_empty());
    }
}

// ----- the estimate ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_estimate_of_a_first_backup_is_half_the_used_disk() {
    let rig = Rig::ready().await;
    rig.host.set_disk_used(Some(6 * GIB));
    assert_eq!(estimate_of(&rig).await, 3 * GIB);
    // Incus reports none: the 64 MiB minimum.
    let rig = Rig::ready().await;
    rig.host.set_disk_used(None);
    assert_eq!(estimate_of(&rig).await, QUOTA_MIN_ESTIMATE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_estimate_is_twice_the_largest_increment_of_the_last_seven_and_at_least_64_mib() {
    let rig = Rig::ready().await;
    // Nine records: the oldest two are outside the last seven (the huge one is ignored), the
    // largest of the seven is 300 MiB.
    seed(
        &rig,
        &[
            (1, 3 * GIB),
            (2, 3 * GIB),
            (100, 10 * MIB),
            (101, 20 * MIB),
            (102, 300 * MIB),
            (103, 30 * MIB),
            (104, 40 * MIB),
            (105, 50 * MIB),
            (106, 60 * MIB),
        ],
    );
    assert_eq!(estimate_of(&rig).await, 600 * MIB);
    // The order they were added does not matter: the newest by time count.
    let rig = Rig::ready().await;
    seed(
        &rig,
        &[
            (106, 60 * MIB),
            (105, 50 * MIB),
            (1, 3 * GIB),
            (104, 40 * MIB),
            (103, 30 * MIB),
            (102, 20 * MIB),
            (101, 10 * MIB),
            (100, 5 * MIB),
        ],
    );
    assert_eq!(estimate_of(&rig).await, 120 * MIB);
    // Small increments: the 64 MiB minimum.
    let rig = Rig::ready().await;
    seed(&rig, &[(100, 1), (101, 1000)]);
    assert_eq!(estimate_of(&rig).await, QUOTA_MIN_ESTIMATE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_increment_cannot_push_the_estimate_past_the_used_disk_or_the_root_size() {
    // The worker's `bytes_added` is untrusted: the estimate is bounded by what the disk holds.
    let rig = Rig::ready().await;
    seed(&rig, &[(100, u64::MAX), (101, u64::MAX / 2 + 7)]);
    assert_eq!(estimate_of(&rig).await, 4 * GIB);
    // A used disk of 0 is no figure (drivers without accounting report 0): the root size bounds.
    let rig = Rig::ready().await;
    rig.host.set_disk_used(Some(0));
    rig.host.set_root_size(Some("40GiB"));
    seed(&rig, &[(100, u64::MAX)]);
    assert_eq!(estimate_of(&rig).await, 40 * GIB);
    // No disk use: the root size bounds it, and a finite Drive with room for it lets the job run.
    let rig = Rig::ready().await;
    rig.host.set_disk_used(None);
    rig.host.set_root_size(Some("40GiB"));
    seed(&rig, &[(100, u64::MAX)]);
    quota(&rig, 100 * GIB, 0, 0);
    assert_eq!(estimate_of(&rig).await, 40 * GIB);
    // A tiny disk bounds it to the 64 MiB minimum.
    let rig = Rig::ready().await;
    rig.host.set_disk_used(Some(MIB));
    seed(&rig, &[(100, 10 * GIB)]);
    assert_eq!(estimate_of(&rig).await, QUOTA_MIN_ESTIMATE);
    // Neither figure: only the recording clamp holds, the arithmetic still saturates (and the
    // Drive cannot hold the estimate).
    let rig = Rig::ready().await;
    rig.host.set_disk_used(None);
    seed(&rig, &[(100, u64::MAX)]);
    quota(&rig, 100 * GIB, 0, 0);
    rig.worker(backup_ok);
    assert_eq!(
        run(&rig).await.result.as_ref().unwrap_err(),
        &Failure::QuotaShort
    );
    assert_eq!(rig.runner.quota("main").unwrap().estimate, u64::MAX);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_bytes_added_is_recorded_no_larger_than_the_bytes_privd_relayed() {
    // The worker claims u64::MAX added; privd relayed a 100 byte snapshot.
    let rig = Rig::ready().await;
    rig.host.set_disk_used(None);
    rig.worker(|w| {
        let s = w.put(T::Snapshot, &body(100, 9));
        w.finish_ok(pb::JobResult {
            snapshot_id: Bytes::copy_from_slice(&s),
            bytes_added: u64::MAX,
            bytes_processed: 5,
            ..Default::default()
        });
    });
    let out = run(&rig).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
    assert_eq!(out.transfer_bytes, 100);
    let rec = rig.runner.completed("main").unwrap();
    assert_eq!(rec.backups.len(), 1);
    assert_eq!(rec.backups[0].bytes_added, 100);
    assert_eq!(
        rec.backups[0].bytes_processed, 5,
        "only bytes_added is bounded"
    );
    // So the next backup is not blocked by it, even with no disk figure and 100 GiB free.
    quota(&rig, 100 * GIB, 0, 0);
    rig.worker(backup_ok);
    assert!(run(&rig).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(
        rig.runner.quota("main").unwrap().estimate,
        QUOTA_MIN_ESTIMATE
    );
    // Reading does not raise the bound: a worker that downloads a lot and uploads little is
    // recorded at no more than its uploads.
    let rig = Rig::ready().await;
    rig.host.set_disk_used(None);
    rig.worker(|w| {
        let pack = w.put(T::Pack, &body(2000, 5));
        for _ in 0..50 {
            assert!(matches!(w.read(T::Pack, &pack), Reply::Read(_)));
        }
        let s = w.put(T::Snapshot, &body(100, 12));
        w.finish_ok(pb::JobResult {
            snapshot_id: Bytes::copy_from_slice(&s),
            bytes_added: u64::MAX,
            ..Default::default()
        });
    });
    let out = run(&rig).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
    assert!(
        out.transfer_bytes > 100_000,
        "the downloads were relayed too"
    );
    assert_eq!(
        rig.runner.completed("main").unwrap().backups[0].bytes_added,
        2100
    );
    // A reported figure under what was relayed is kept as it is.
    let rig = Rig::ready().await;
    rig.worker(backup_ok); // bytes_added 1000 over a 100 byte relay
    run(&rig).await;
    rig.worker(|w| {
        let s = w.put(T::Snapshot, &body(100, 10));
        w.put(T::Pack, &body(5000, 3));
        w.finish_ok(pb::JobResult {
            snapshot_id: Bytes::copy_from_slice(&s),
            bytes_added: 4000,
            ..Default::default()
        });
    });
    run(&rig).await;
    let added: Vec<u64> = rig
        .runner
        .completed("main")
        .unwrap()
        .backups
        .iter()
        .map(|b| b.bytes_added)
        .collect();
    assert_eq!(added, vec![100, 4000]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_that_cannot_be_read_uses_the_first_backup_estimate() {
    let rig = Rig::ready().await;
    dirs(&rig).ensure_desktop_dir("main").unwrap();
    std::fs::write(dirs(&rig).completed_path("main").unwrap(), b"{ not json").unwrap();
    rig.worker(backup_ok);
    let out = run(&rig).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.runner.quota("main").unwrap().estimate, 2 * GIB);
    assert!(
        rig.audit().contains("cannot be read") && rig.audit().contains("first backup"),
        "{}",
        rig.audit()
    );
}

// ----- the other ways the check ends -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_token_or_a_lease_held_elsewhere_in_the_quota_answer_has_its_usual_effects() {
    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().quota_error = Some(ErrorClass::AuthRevoked);
    rig.worker(backup_ok);
    let out = run(&rig).await;
    assert_eq!(
        out.result.as_ref().unwrap_err(),
        &Failure::Repo(ErrorClass::AuthRevoked)
    );
    assert!(rig.env.has_flag(None, Flag::DriveReconnect));
    assert!(rig.host.snapshots("hx-main").is_empty());
    assert!(rig.env.alerts.lock().unwrap().is_empty(), "no DRIVE_FULL");

    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().quota_error = Some(ErrorClass::LeaseHeld);
    rig.worker(backup_ok);
    let out = run(&rig).await;
    assert_eq!(
        out.result.as_ref().unwrap_err(),
        &Failure::Repo(ErrorClass::LeaseHeld)
    );
    assert!(rig.env.has_flag(Some("main"), Flag::BackupTakenOver));
    assert!(
        !rig.host
            .log()
            .iter()
            .any(|l| l.starts_with("create_snapshot"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_other_class_skips_the_check_and_the_skip_is_audited() {
    for class in [
        ErrorClass::Internal,
        ErrorClass::NotFound,
        ErrorClass::QuotaExceeded,
        ErrorClass::RateLimited,
        ErrorClass::Transient,
        ErrorClass::Permission,
        ErrorClass::DailyLimit,
    ] {
        let rig = Rig::ready().await;
        rig.drive.knobs.lock().unwrap().quota_error = Some(class);
        rig.worker(backup_ok);
        let out = run(&rig).await;
        assert!(out.result.is_ok(), "{class:?}: {}", rig.audit());
        assert!(
            rig.audit().contains("the quota check was skipped"),
            "{class:?}: {}",
            rig.audit()
        );
        assert!(rig.runner.quota("main").is_none());
        assert!(rig.env.alerts.lock().unwrap().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_in_60_s_skips_the_check_cancels_the_request_and_the_job_goes_on() {
    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().hold_quota = true;
    rig.worker(backup_ok);
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rig.until("the Quota request", || rig.drive.quotas() == 1)
        .await;
    // 59 s: still waiting, and nothing has started (no snapshot).
    rig.advance(59_000, 5_000).await;
    assert!(
        rig.host
            .log()
            .iter()
            .all(|l| !l.starts_with("create_snapshot"))
    );
    assert!(h.status().state != JobState::Finished);
    // The check times out at 60 s; the rest of the job runs in real time (the worker link needs
    // a moment, and the clock must not run ahead of it).
    rig.advance(2_000, 1_000).await;
    let out = rig.outcome(&h).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
    assert!(
        rig.audit().contains("no answer within 60 s"),
        "{}",
        rig.audit()
    );
    assert!(
        rig.drive
            .seen()
            .iter()
            .any(|s| matches!(s, Seen::CancelRequest(_))),
        "the helper was told to give up"
    );
    assert_eq!(rig.drive.quotas(), 1);
    assert!(rig.runner.quota("main").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_while_the_quota_is_awaited_ends_the_job_before_the_snapshot() {
    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().hold_quota = true;
    rig.worker(backup_ok);
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rig.until("the Quota request", || rig.drive.quotas() == 1)
        .await;
    h.cancel();
    let out = rig.outcome(&h).await;
    assert_eq!(out.result.as_ref().unwrap_err(), &Failure::Cancelled);
    assert!(
        rig.drive
            .seen()
            .iter()
            .any(|s| matches!(s, Seen::CancelRequest(_)))
    );
    assert!(
        rig.host
            .log()
            .iter()
            .all(|l| !l.starts_with("create_snapshot"))
    );
    assert!(
        !rig.audit().contains("quota check was skipped"),
        "{}",
        rig.audit()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_backup_asks_for_the_quota() {
    let rig = Rig::ready().await;
    rig.worker(|w| w.finish_ok(pb::JobResult::default()));
    let h = rig
        .runner
        .start(rig.request(JobSpec::Check {
            read_data_percent: 0,
        }))
        .await
        .unwrap();
    assert!(rig.outcome(&h).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.drive.quotas(), 0, "{:?}", rig.drive.seen());
    assert!(rig.runner.quota("main").is_none());
    // A backup sends exactly one, after OpenRepo and before anything else.
    rig.worker(backup_ok);
    assert!(run(&rig).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.drive.quotas(), 1);
    let seen = rig.drive.seen();
    let open = seen
        .iter()
        .rposition(|s| matches!(s, Seen::Open(_)))
        .unwrap();
    assert_eq!(seen[open + 1], Seen::Quota, "{seen:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_quota_and_the_rate_are_outstanding_together_and_a_changed_rate_waits_for_the_answer() {
    let rig = Rig::ready().await;
    {
        let mut k = rig.drive.knobs.lock().unwrap();
        k.hold_quota = true;
        k.hold_rates = true;
    }
    rig.runner.set_client_presence("main", true);
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    // Both are out at once: the quota check and the rate, neither answered.
    rig.until("both requests", || {
        rig.drive.quotas() == 1 && rig.drive.rates() == vec![DEFAULT_CAP]
    })
    .await;
    // The wanted rate changes meanwhile: it waits for the answer to the one outstanding
    // (`rate_inflight`), so no third request is sent. (`MAX_OWN_REQUESTS` is a second guard that
    // this construction never reaches; what is checked here is the observable bound of 2.)
    rig.runner
        .upload()
        .add_sample(rig.env.as_ref(), 640 * MIB, 60_000);
    rig.advance(3_000, 500).await;
    assert_eq!(rig.drive.rates(), vec![DEFAULT_CAP]);
    assert_eq!(rig.drive.quotas(), 1);
    assert_eq!(rig.drive.own_max.load(Ordering::SeqCst), 2);
    // The answers come and the job goes on; the newest rate follows.
    rig.drive.knobs.lock().unwrap().hold_quota = false;
    rig.drive.knobs.lock().unwrap().hold_rates = false;
    rig.drive.cmd.send(DriveCmd::ReleaseQuota).unwrap();
    rig.drive.cmd.send(DriveCmd::ReleaseRates).unwrap();
    rig.until("the newest rate", || rig.drive.rates().len() == 2)
        .await;
    gate.store(true, Ordering::SeqCst);
    assert!(rig.outcome(&h).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.drive.own_max.load(Ordering::SeqCst), 2);
    assert_eq!(rig.drive.rate_max.load(Ordering::SeqCst), 1);
}
