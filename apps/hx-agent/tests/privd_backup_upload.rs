//! The upload cap of ipc.md section 29 (W5b-2) over the job runner with its fakes: client
//! presence, the rate and its delivery with `SetUploadRate`, the uplink estimate and `uplink.json`.
//! Time is the manual monotonic clock; nothing sleeps for a fixed time to wait for a result.

mod backup_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use backup_common::*;
use bytes::Bytes;
use hx_agent::privd::backup::runner::JobRunner;
use hx_agent::privd::backup::slot::BackupDirs;
use hx_agent::privd::backup::upload::{
    DEFAULT_CAP, MAX_ESTIMATE, MIN_CAP, SAMPLE_MIN_BYTES, SAMPLE_MIN_MS, UploadPolicy, cap_for,
};
use hx_agent::privd::backup::{Failure, JobState};
use hx_ipc::repo::pb::{self, ErrorClass, ObjectType as T};

const MIB: u64 = 1 << 20;

fn backup_ok(w: &mut WorkerPeer) {
    let s = w.put(T::Snapshot, &body(100, 9));
    w.finish_ok(pb::JobResult {
        snapshot_id: Bytes::copy_from_slice(&s),
        ..Default::default()
    });
}

/// A worker that waits (answering pings) until `gate` opens or `Cancel` arrives, then ends as
/// `then` says.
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

async fn running(rig: &Rig) {
    rig.until("the job to run", || {
        rig.runner
            .current("main")
            .is_some_and(|s| s.state == JobState::Running)
    })
    .await;
}

async fn rates_are(rig: &Rig, want: &[u64]) {
    let t = std::time::Instant::now();
    while rig.drive.rates() != want {
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "timed out waiting for the rates {want:?}; sent {:?}; job {:?}; audit:\n{}",
            rig.drive.rates(),
            rig.runner.current("main").map(|s| s.state),
            rig.audit()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ----- presence and the rate --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_desktop_starts_inactive_and_its_job_sends_no_rate() {
    let rig = Rig::ready().await;
    assert!(!rig.runner.upload().client_active("main"));
    assert_eq!(rig.runner.upload_status("main").cap_bps, 0);
    rig.worker(backup_ok);
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    let out = rig.outcome(&h).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
    // The session starts unlimited: with no client there is nothing to send.
    assert!(rig.drive.rates().is_empty(), "{:?}", rig.drive.seen());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_active_client_caps_the_job_at_the_default_and_the_cap_lifts_60_s_after_it_left() {
    let rig = Rig::ready().await;
    assert_eq!(rig.runner.set_client_presence("main", true), DEFAULT_CAP);
    assert!(rig.runner.upload().client_active("main"));
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    // Right after OpenRepo's Done, with the cap.
    running(&rig).await;
    rates_are(&rig, &[DEFAULT_CAP]).await;
    running(&rig).await;
    let seen = rig.drive.seen();
    let open = seen
        .iter()
        .position(|s| matches!(s, Seen::Open(_)))
        .unwrap();
    let rate = seen
        .iter()
        .position(|s| matches!(s, Seen::Rate(_)))
        .unwrap();
    assert!(open < rate);
    // The client leaves: the cap stays for 60 s so that a client that comes back does not make
    // it flap.
    assert_eq!(rig.runner.set_client_presence("main", false), DEFAULT_CAP);
    assert!(!rig.runner.upload().client_active("main"));
    rig.advance(59_000, 5_000).await;
    assert_eq!(rig.drive.rates(), vec![DEFAULT_CAP]);
    rig.advance(2_000, 1_000).await;
    rates_are(&rig, &[DEFAULT_CAP, 0]).await;
    assert_eq!(rig.runner.upload_status("main").cap_bps, 0);
    // One notice for each change of the cap.
    let a = rig.audit();
    assert_eq!(
        a.matches("upload cap set to 524288 bytes/s").count(),
        1,
        "{a}"
    );
    assert_eq!(a.matches("upload cap lifted").count(), 1, "{a}");
    gate.store(true, Ordering::SeqCst);
    assert!(rig.outcome(&h).await.result.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_returns_within_the_minute_never_lifts_the_cap() {
    let rig = Rig::ready().await;
    rig.runner.set_client_presence("main", true);
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rates_are(&rig, &[DEFAULT_CAP]).await;
    running(&rig).await;
    rig.runner.set_client_presence("main", false);
    rig.advance(40_000, 5_000).await;
    assert_eq!(rig.runner.set_client_presence("main", true), DEFAULT_CAP);
    rig.advance(120_000, 5_000).await;
    assert_eq!(rig.drive.rates(), vec![DEFAULT_CAP], "no flapping");
    assert!(rig.runner.upload().client_active("main"));
    gate.store(true, Ordering::SeqCst);
    assert!(rig.outcome(&h).await.result.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_presence_that_is_not_refreshed_expires_after_15_minutes_and_the_cap_lifts_a_minute_later()
 {
    let rig = Rig::ready().await;
    rig.runner.set_client_presence("main", true);
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rates_are(&rig, &[DEFAULT_CAP]).await;
    running(&rig).await;
    // A refresh at 10 minutes starts the 15 minutes again.
    rig.advance_paced(10 * 60_000, 3_000, 25).await;
    rig.runner.set_client_presence("main", true);
    rig.advance_paced(14 * 60_000, 3_000, 25).await;
    assert!(rig.runner.upload().client_active("main"), "24 minutes in");
    assert_eq!(rig.drive.rates(), vec![DEFAULT_CAP]);
    rig.advance_paced(61_000, 3_000, 25).await;
    // Expired: not active any more, but the cap is still on for 60 s.
    assert!(!rig.runner.upload().client_active("main"), "25 minutes in");
    assert_eq!(rig.runner.upload_status("main").cap_bps, DEFAULT_CAP);
    assert_eq!(rig.drive.rates(), vec![DEFAULT_CAP]);
    rig.advance_paced(60_000, 3_000, 25).await;
    rates_are(&rig, &[DEFAULT_CAP, 0]).await;
    gate.store(true, Ordering::SeqCst);
    assert!(rig.outcome(&h).await.result.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn presence_is_per_desktop() {
    let rig = Rig::ready_with(&["main", "other"]).await;
    rig.runner.set_client_presence("main", true);
    assert!(rig.runner.upload().client_active("main"));
    assert!(!rig.runner.upload().client_active("other"));
    assert_eq!(rig.runner.upload_status("other").cap_bps, 0);
    rig.worker(backup_ok);
    let mut req = rig.backup_request();
    req.desktop_id = "other".into();
    let h = rig.runner.start(req).await.unwrap();
    assert!(rig.outcome(&h).await.result.is_ok(), "{}", rig.audit());
    assert!(rig.drive.rates().is_empty(), "{:?}", rig.drive.seen());
    // A `false` for a desktop that never had a client changes nothing.
    assert_eq!(rig.runner.set_client_presence("other", false), 0);
    assert_eq!(rig.runner.upload_status("main").cap_bps, DEFAULT_CAP);
}

// ----- the estimate decides the cap ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cap_is_half_the_estimate_with_a_floor_and_the_default_without_one() {
    let rig = Rig::ready().await;
    let up = rig.runner.upload().clone();
    assert_eq!(up.estimate(), None);
    assert_eq!(rig.runner.set_client_presence("main", true), DEFAULT_CAP);
    // 640 MiB in 60 s is 10.67 MiB/s: the cap is half.
    assert!(up.add_sample(rig.env.as_ref(), 640 * MIB, 60_000));
    let est = up.estimate().unwrap();
    assert_eq!(est, 640 * MIB * 1000 / 60_000);
    assert_eq!(rig.runner.upload_status("main").cap_bps, est / 2);
    assert_eq!(cap_for(Some(est)), est / 2);
    // A very slow uplink: the floor holds.
    let slow = Rig::ready().await;
    slow.runner
        .upload()
        .add_sample(slow.env.as_ref(), SAMPLE_MIN_BYTES, 3_600_000);
    assert!(slow.runner.upload().estimate().unwrap() < 2 * MIN_CAP);
    assert_eq!(slow.runner.set_client_presence("main", true), MIN_CAP);
    // The job gets the cap the estimate says.
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rates_are(&rig, &[est / 2]).await;
    gate.store(true, Ordering::SeqCst);
    assert!(rig.outcome(&h).await.result.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_rate_waits_for_the_one_outstanding_and_only_the_newest_is_sent() {
    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().hold_rates = true;
    rig.runner.set_client_presence("main", true);
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    // The first rate is sent and not answered.
    rates_are(&rig, &[DEFAULT_CAP]).await;
    running(&rig).await;
    // The wanted rate changes twice while it is outstanding (a measurement each time).
    let up = rig.runner.upload().clone();
    up.add_sample(rig.env.as_ref(), 640 * MIB, 60_000);
    up.add_sample(rig.env.as_ref(), 3200 * MIB, 60_000);
    let newest = cap_for(up.estimate());
    assert_ne!(newest, DEFAULT_CAP);
    // Time passes (and the loop with it): nothing is sent while the first is outstanding.
    rig.advance(3_000, 500).await;
    assert_eq!(rig.drive.rates(), vec![DEFAULT_CAP]);
    // The answer comes: the newest wanted rate goes out, and the middle one never does.
    rig.drive.knobs.lock().unwrap().hold_rates = false;
    rig.drive.cmd.send(DriveCmd::ReleaseRates).unwrap();
    rates_are(&rig, &[DEFAULT_CAP, newest]).await;
    assert_eq!(
        rig.drive.rate_max.load(Ordering::SeqCst),
        1,
        "one at a time"
    );
    assert!(rig.drive.own_max.load(Ordering::SeqCst) <= 2);
    gate.store(true, Ordering::SeqCst);
    assert!(rig.outcome(&h).await.result.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_error_answer_to_set_upload_rate_is_audited_and_the_job_goes_on() {
    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().rate_error = Some(ErrorClass::Internal);
    rig.runner.set_client_presence("main", true);
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate.clone(), backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rates_are(&rig, &[DEFAULT_CAP]).await;
    running(&rig).await;
    rig.until("the refusal to be audited", || {
        rig.audit().contains("refused SetUploadRate")
    })
    .await;
    // The same rate is not sent again in a loop.
    rig.advance(5_000, 500).await;
    assert_eq!(rig.drive.rates(), vec![DEFAULT_CAP]);
    // A different wanted rate is tried.
    rig.runner
        .upload()
        .add_sample(rig.env.as_ref(), 640 * MIB, 60_000);
    rig.until("the new rate to be tried", || rig.drive.rates().len() == 2)
        .await;
    gate.store(true, Ordering::SeqCst);
    let out = rig.outcome(&h).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_guard_timer_applies_to_a_set_upload_rate_that_is_never_answered() {
    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().hold_rates = true;
    rig.runner.set_client_presence("main", true);
    let gate = Arc::new(AtomicBool::new(false));
    rig.worker(gated(gate, backup_ok));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    rates_are(&rig, &[DEFAULT_CAP]).await;
    running(&rig).await;
    // 31 minutes without a sign of life from the helper (it answers `Ping`, which is not one of
    // the signs of section 32): the request is stale and the Drive session is lost.
    // Paced: the peers must answer a `Ping` within 45 s of the manual clock, which at 3 s a step is
    // fifteen steps of real time; at 15 s a step it was three (75 ms), and a loaded host starved a
    // peer thread for that long (`Silent` instead of `Guard`).
    rig.advance_until_done_paced(&h, 3_000, 25, 700).await;
    let out = rig.outcome(&h).await;
    assert_eq!(
        out.result.as_ref().unwrap_err(),
        &Failure::Guard,
        "{}",
        rig.audit()
    );
}

// ----- the estimate and uplink.json ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sample_needs_64_mib_and_60_s_is_smoothed_by_half_and_survives_a_restart() {
    let rig = Rig::ready().await;
    let up = rig.runner.upload().clone();
    let env = rig.env.as_ref();
    assert!(!up.add_sample(env, SAMPLE_MIN_BYTES - 1, SAMPLE_MIN_MS));
    assert!(!up.add_sample(env, SAMPLE_MIN_BYTES, SAMPLE_MIN_MS - 1));
    assert_eq!(up.estimate(), None);
    assert!(!dirs(&rig).uplink_path().exists());
    // The first sample is the estimate, the next one averages with it.
    assert!(up.add_sample(env, 120 * MIB, 60_000));
    let first = 120 * MIB * 1000 / 60_000;
    assert_eq!(up.estimate(), Some(first));
    assert!(up.add_sample(env, 360 * MIB, 60_000));
    let second = 360 * MIB * 1000 / 60_000;
    assert_eq!(up.estimate(), Some((first + second) / 2));
    // Kept in uplink.json (0600), and read by the next privd.
    use std::os::unix::fs::PermissionsExt;
    let path = dirs(&rig).uplink_path();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(v["format"], 1);
    assert_eq!(v["bytes_per_s"], (first + second) / 2);
    assert_eq!(v["updated_unix"], 1_800_000_000u64);
    let again = JobRunner::new(
        rig.cfg.clone(),
        rig.host.clone(),
        rig.env.clone(),
        rig.mono.clone(),
    );
    assert_eq!(again.upload().estimate(), Some((first + second) / 2));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_absent_or_corrupt_uplink_file_is_no_estimate_and_hostile_values_are_clamped() {
    let rig = Rig::raw();
    let path = dirs(&rig).uplink_path();
    dirs(&rig).ensure_root().unwrap();
    let load = || UploadPolicy::load(dirs(&rig), rig.mono.clone(), rig.env.as_ref()).estimate();
    // Absent.
    assert_eq!(load(), None);
    assert!(
        !rig.audit().contains("uplink.json"),
        "absent is not an error"
    );
    let bad: [&[u8]; 8] = [
        b"",
        b"not json",
        br#"{"format":2,"bytes_per_s":1000,"updated_unix":1}"#,
        br#"{"format":1,"bytes_per_s":0,"updated_unix":1}"#,
        br#"{"format":1,"bytes_per_s":-5,"updated_unix":1}"#,
        br#"{"format":1,"bytes_per_s":1000,"updated_unix":1,"extra":true}"#,
        br#"{"format":1,"bytes_per_s":"fast","updated_unix":1}"#,
        &[b' '; 5000],
    ];
    for b in bad {
        std::fs::write(&path, b).unwrap();
        assert_eq!(
            load(),
            None,
            "{:?}",
            String::from_utf8_lossy(&b[..b.len().min(60)])
        );
    }
    assert!(rig.audit().contains("uplink.json cannot be used"));
    // A huge figure is clamped, not believed.
    std::fs::write(
        &path,
        br#"{"format":1,"bytes_per_s":18446744073709551615,"updated_unix":1}"#,
    )
    .unwrap();
    assert_eq!(load(), Some(MAX_ESTIMATE));
    // And so is a hostile measurement.
    let up = UploadPolicy::load(dirs(&rig), rig.mono.clone(), rig.env.as_ref());
    assert!(up.add_sample(rig.env.as_ref(), u64::MAX, SAMPLE_MIN_MS));
    assert_eq!(up.estimate(), Some(MAX_ESTIMATE));
    assert_eq!(cap_for(up.estimate()), MAX_ESTIMATE / 2);
}

/// A worker that writes one `data` pack and ends the job.
fn pack_worker(data: Arc<Vec<u8>>) -> impl Fn(&mut WorkerPeer) + Send + Sync + 'static {
    move |w| {
        w.put(T::Pack, &data);
        backup_ok(w);
    }
}

/// Waits until the Drive helper has the whole of the first upload (its `END` is in).
async fn upload_is_in(rig: &Rig) {
    rig.until_for("the upload's END at the Drive helper", 120, || {
        rig.drive
            .seen()
            .iter()
            .any(|s| matches!(s, Seen::Data { end: true, len, .. } if *len > 0))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_measures_an_uncapped_upload_and_keeps_it_in_the_estimate() {
    let rig = Rig::ready().await;
    // The pack is held by the helper (as a slow uplink would hold it) for 61 s of the clock.
    rig.drive.knobs.lock().unwrap().hold_writes = true;
    rig.worker(pack_worker(Arc::new(body(65 * MIB as usize, 7))));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    upload_is_in(&rig).await;
    rig.advance(61_000, 5_000).await;
    rig.drive.knobs.lock().unwrap().hold_writes = false;
    rig.drive.cmd.send(DriveCmd::ReleaseWrites).unwrap();
    let out = rig.outcome(&h).await;
    assert!(out.result.is_ok(), "{}", rig.audit());
    // 65 MiB over 61 s of busy, uncapped time (the job's other write is 100 bytes).
    let est = rig
        .runner
        .upload()
        .estimate()
        .expect("a sample at the end of the job");
    let want = 65 * MIB * 1000 / 61_000;
    // The clock moves in steps of 5 s, so the start may be read one step late: 8 % at most.
    assert!(est.abs_diff(want) <= want / 8, "{est} against {want}");
    assert!(dirs(&rig).uplink_path().exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_was_capped_is_not_measured() {
    // A cap from the start of the job.
    let rig = Rig::ready().await;
    rig.runner.set_client_presence("main", true);
    rig.drive.knobs.lock().unwrap().hold_writes = true;
    rig.worker(pack_worker(Arc::new(body(65 * MIB as usize, 8))));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    upload_is_in(&rig).await;
    rig.advance(61_000, 5_000).await;
    rig.drive.knobs.lock().unwrap().hold_writes = false;
    rig.drive.cmd.send(DriveCmd::ReleaseWrites).unwrap();
    assert!(rig.outcome(&h).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.runner.upload().estimate(), None);
    assert!(!dirs(&rig).uplink_path().exists());

    // A cap that arrives while the upload is busy spoils it as well.
    let rig = Rig::ready().await;
    rig.drive.knobs.lock().unwrap().hold_writes = true;
    rig.worker(pack_worker(Arc::new(body(65 * MIB as usize, 9))));
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    upload_is_in(&rig).await;
    rig.advance(30_000, 5_000).await;
    rig.runner.set_client_presence("main", true);
    rates_are(&rig, &[DEFAULT_CAP]).await;
    running(&rig).await;
    rig.advance(31_000, 5_000).await;
    rig.drive.knobs.lock().unwrap().hold_writes = false;
    rig.drive.cmd.send(DriveCmd::ReleaseWrites).unwrap();
    assert!(rig.outcome(&h).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.runner.upload().estimate(), None);
}

// ----- review round 1 ------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cap_changes_the_clock_makes_are_audited_with_no_job_running() {
    let rig = Rig::ready().await;
    assert_eq!(rig.runner.set_client_presence("main", true), DEFAULT_CAP);
    // No refresh: the presence expires after 15 minutes and the cap lifts a minute later. Nobody
    // asks and no job runs; the next command writes the transitions that the clock implies.
    rig.mono.advance_secs(15 * 60 + 61);
    assert_eq!(rig.runner.upload_status("main").cap_bps, 0);
    assert_eq!(rig.runner.set_client_presence("main", false), 0);
    let a = rig.audit();
    let set = a.find("upload cap set to 524288").expect(&a);
    let lifted = a.find("upload cap lifted").expect(&a);
    assert!(set < lifted, "{a}");
    assert_eq!(a.matches("upload cap lifted").count(), 1, "{a}");
    // A new client: one more notice for the new cap, none for the repeated command.
    rig.runner.set_client_presence("main", true);
    rig.runner.set_client_presence("main", true);
    assert_eq!(rig.audit().matches("upload cap set to 524288").count(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_slow_sample_cannot_cancel_the_history_and_concurrent_samples_leave_a_good_file() {
    let rig = Rig::ready().await;
    let up = rig.runner.upload().clone();
    let env = rig.env.as_ref();
    up.add_sample(env, 6400 * MIB, 60_000); // 106 MiB/s
    let old = up.estimate().unwrap();
    // 64 MiB in an hour is 18 KiB/s: it counts as no less than a quarter of the old figure.
    up.add_sample(env, SAMPLE_MIN_BYTES, 3_600_000);
    let after = up.estimate().unwrap();
    assert_eq!(after, (old + old / 4) / 2);
    // Concurrent samples: stores never interleave on the temporary file.
    let handles: Vec<_> = (0..8)
        .map(|t| {
            let (up, env) = (up.clone(), rig.env.clone());
            std::thread::spawn(move || {
                for k in 0..40u64 {
                    up.add_sample(env.as_ref(), (64 + t + k) * MIB, 60_000);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert!(
        !rig.audit().contains("cannot be written"),
        "{}",
        rig.audit()
    );
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dirs(&rig).uplink_path()).unwrap()).unwrap();
    assert_eq!(v["bytes_per_s"], up.estimate().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fifo_a_link_or_a_directory_at_uplink_json_is_no_estimate_and_never_blocks() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let rig = Rig::raw();
    let path = dirs(&rig).uplink_path();
    dirs(&rig).ensure_root().unwrap();
    let load = || UploadPolicy::load(dirs(&rig), rig.mono.clone(), rig.env.as_ref()).estimate();
    // A FIFO with no writer would block an ordinary open for ever.
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_eq!(load(), None);
    std::fs::remove_file(&path).unwrap();
    // A link to a good file is not followed.
    let good = rig.dir.path().join("good.json");
    std::fs::write(
        &good,
        br#"{"format":1,"bytes_per_s":1000,"updated_unix":1}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(&good, &path).unwrap();
    assert_eq!(load(), None);
    std::fs::remove_file(&path).unwrap();
    // A directory.
    std::fs::create_dir(&path).unwrap();
    assert_eq!(load(), None);
    assert!(rig.audit().matches("uplink.json cannot be used").count() >= 3);
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(
        &path,
        br#"{"format":1,"bytes_per_s":1000,"updated_unix":1}"#,
    )
    .unwrap();
    assert_eq!(load(), Some(1000));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_daily_limit_pause_or_a_retry_during_an_upload_spoils_its_measurement() {
    for kind in [pb::EventKind::PausedDailyLimit, pb::EventKind::Retrying] {
        let rig = Rig::ready().await;
        rig.drive.knobs.lock().unwrap().hold_writes = true;
        rig.worker(pack_worker(Arc::new(body(65 * MIB as usize, 11))));
        let h = rig.runner.start(rig.backup_request()).await.unwrap();
        upload_is_in(&rig).await;
        rig.advance(30_000, 5_000).await;
        rig.drive
            .cmd
            .send(DriveCmd::Event(pb::Event {
                kind: kind as i32,
                until_ms: 0,
                error_class: 0,
            }))
            .unwrap();
        // The loop has seen it (a pause shows in the status; a retry is seen by the next frame).
        if kind == pb::EventKind::PausedDailyLimit {
            rig.until("the pause", || h.status().paused_until_ms.is_some())
                .await;
            rig.drive
                .cmd
                .send(DriveCmd::Event(pb::Event {
                    kind: pb::EventKind::Resumed as i32,
                    until_ms: 0,
                    error_class: 0,
                }))
                .unwrap();
            rig.until("the resume", || h.status().paused_until_ms.is_none())
                .await;
        }
        rig.advance(31_000, 5_000).await;
        rig.drive.knobs.lock().unwrap().hold_writes = false;
        rig.drive.cmd.send(DriveCmd::ReleaseWrites).unwrap();
        assert!(rig.outcome(&h).await.result.is_ok(), "{}", rig.audit());
        assert_eq!(rig.runner.upload().estimate(), None, "{kind:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_becomes_busy_during_a_pause_is_not_measured() {
    let rig = Rig::ready().await;
    {
        let mut k = rig.drive.knobs.lock().unwrap();
        k.hold_writes = true;
    }
    let data = Arc::new(body(65 * MIB as usize, 13));
    // Nothing is in flight when the pause starts: the worker writes the pack only after it, so
    // the pack becomes busy during the pause.
    let go = Arc::new(AtomicBool::new(false));
    let go2 = go.clone();
    rig.worker(move |w| {
        w.poll_every(Duration::from_millis(10));
        while !go2.load(Ordering::SeqCst) && !w.cancelled {
            if w.pump().is_err() {
                return;
            }
        }
        pack_worker(data.clone())(w);
    });
    let h = rig.runner.start(rig.backup_request()).await.unwrap();
    running(&rig).await;
    rig.drive
        .cmd
        .send(DriveCmd::Event(pb::Event {
            kind: pb::EventKind::PausedDailyLimit as i32,
            until_ms: 0,
            error_class: 0,
        }))
        .unwrap();
    rig.until("the pause", || h.status().paused_until_ms.is_some())
        .await;
    // No upload was busy at the pause, so the spoil of the event hit nothing: only the pause
    // itself says that this time is not uplink time.
    go.store(true, Ordering::SeqCst);
    upload_is_in(&rig).await;
    rig.advance(61_000, 5_000).await;
    rig.drive
        .cmd
        .send(DriveCmd::Event(pb::Event {
            kind: pb::EventKind::Resumed as i32,
            until_ms: 0,
            error_class: 0,
        }))
        .unwrap();
    rig.until("the resume", || h.status().paused_until_ms.is_none())
        .await;
    rig.drive.knobs.lock().unwrap().hold_writes = false;
    rig.drive.cmd.send(DriveCmd::ReleaseWrites).unwrap();
    assert!(rig.outcome(&h).await.result.is_ok(), "{}", rig.audit());
    assert_eq!(rig.runner.upload().estimate(), None);
}
