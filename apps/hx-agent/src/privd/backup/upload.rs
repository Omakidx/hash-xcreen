//! The upload cap, the client presence behind it and the uplink estimate (ipc.md section 29,
//! "Upload cap and quota", decisions 21 and 22; architecture section 9.5).
//!
//! * **Presence.** gatewayd says, per desktop, whether a client holds the session
//!   (`SetClientPresence`). `true` is valid for [`PRESENCE_TTL_MS`] and so expires on its own; a
//!   desktop starts inactive. The cap stays on for [`LIFT_DELAY_MS`] after the client left (the
//!   last `false`, or the expiry), so that a client that reconnects at once does not make it flap.
//! * **The rate.** While a client is active (or has just left) the cap is
//!   `max(MIN_CAP, uplink_estimate / 2)`, [`DEFAULT_CAP`] without an estimate; otherwise 0
//!   (unlimited). The cap only ever slows an upload down or lifts: it is never 0 bytes a second,
//!   so no input can pause a job, and nothing in it comes from a peer except the estimate, which
//!   privd measures from its own relay and which is clamped.
//! * **The estimate.** [`UplinkMeter`] (one per job session) measures the object bytes that the
//!   Drive helper committed over the time its uploads were busy **while uncapped**; samples are
//!   folded into an exponentially weighted average of weight 0.5 and kept in `uplink.json`.
//!
//! Everything here runs on privd's monotonic clock; the wall clock only stamps `uplink.json`.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::BackupEnv;
use super::clock::Monotonic;
use super::slot::{BackupDirs, FORMAT, RecordError};
use crate::privd::state::write_atomic;

/// The least a cap is: 128 KiB/s.
pub const MIN_CAP: u64 = 128 * 1024;
/// The cap while a client is active and no uplink has been measured yet: 512 KiB/s.
pub const DEFAULT_CAP: u64 = 512 * 1024;
/// A `true` presence is valid this long (15 minutes).
pub const PRESENCE_TTL_MS: u64 = 15 * 60_000;
/// The cap is lifted this long after the client left (60 s).
pub const LIFT_DELAY_MS: u64 = 60_000;
/// The largest uplink estimate privd believes, 1 GiB/s: a bound on the influence of a measurement
/// or a file, so that nothing a peer does can make the cap absurd.
pub const MAX_ESTIMATE: u64 = 1 << 30;
/// A sample is taken only after this many committed object bytes (64 MiB) ...
pub const SAMPLE_MIN_BYTES: u64 = 64 << 20;
/// ... and this much uncapped uploading (60 s).
pub const SAMPLE_MIN_MS: u64 = 60_000;
/// A sample is due after this much busy time (5 minutes).
pub const SAMPLE_EVERY_MS: u64 = 5 * 60_000;
/// The largest `uplink.json` privd reads.
const MAX_FILE: u64 = 4096;

/// `uplink.json` (ipc.md section 35): host-wide, 0600, atomic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UplinkRecord {
    /// Always [`FORMAT`].
    pub format: u32,
    /// The smoothed uplink estimate, bytes a second.
    pub bytes_per_s: u64,
    /// When it was last updated, Unix seconds.
    pub updated_unix: u64,
}

/// The cap for an estimate (the whole rule of "The rate" in ipc.md section 29, while a client is
/// active): `max(MIN_CAP, estimate / 2)`, [`DEFAULT_CAP`] without one.
pub fn cap_for(estimate: Option<u64>) -> u64 {
    match estimate {
        Some(e) => (e.clamp(1, MAX_ESTIMATE) / 2).max(MIN_CAP),
        None => DEFAULT_CAP,
    }
}

/// The exponentially weighted average of weight 0.5 of an old estimate and a new sample, clamped.
pub fn ewma(old: Option<u64>, sample: u64) -> u64 {
    let sample = sample.clamp(1, MAX_ESTIMATE);
    match old {
        None => sample,
        Some(o) => {
            let o = o.clamp(1, MAX_ESTIMATE);
            // (o + s) / 2 without overflow, rounded down.
            (o / 2 + sample / 2 + (o & sample & 1)).clamp(1, MAX_ESTIMATE)
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct Presence {
    /// The monotonic time of the last `true`.
    last_true: Option<u64>,
    /// The monotonic time of the last `false` after it (none after a `true`).
    left_at: Option<u64>,
}

impl Presence {
    fn active(&self, now: u64) -> bool {
        match self.last_true {
            Some(t) => self.left_at.is_none() && now < t.saturating_add(PRESENCE_TTL_MS),
            None => false,
        }
    }

    fn cap_applies(&self, now: u64) -> bool {
        let Some(t) = self.last_true else {
            return false;
        };
        if self.active(now) {
            return true;
        }
        let left = self
            .left_at
            .unwrap_or_else(|| t.saturating_add(PRESENCE_TTL_MS));
        now < left.saturating_add(LIFT_DELAY_MS)
    }
}

#[derive(Default)]
struct PolicyState {
    presence: HashMap<String, Presence>,
    estimate: Option<u64>,
    /// The rate last announced in the audit log, per desktop.
    noticed: HashMap<String, u64>,
}

/// The host-wide state of the upload cap: presence per desktop and the uplink estimate. Shared by
/// the runner (commands, status) and every job's session.
pub struct UploadPolicy {
    dirs: BackupDirs,
    mono: Arc<dyn Monotonic>,
    state: Mutex<PolicyState>,
    /// Serialises the average and the write of `uplink.json` (as `history_io` does for the
    /// history): two samples cannot interleave their stores on the one temporary file.
    store_io: Mutex<()>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl UploadPolicy {
    /// The policy for the runner at `dirs`, with the estimate of `uplink.json`. An absent,
    /// oversized, unreadable or corrupt file is "no estimate" (a corrupt one is audited once).
    pub fn load(dirs: BackupDirs, mono: Arc<dyn Monotonic>, env: &dyn BackupEnv) -> Self {
        let estimate = match read_estimate(&dirs) {
            Ok(e) => e,
            Err(e) => {
                env.audit(&format!(
                    "uplink.json cannot be used ({e}); the uplink estimate starts again"
                ));
                None
            }
        };
        Self {
            dirs,
            mono,
            state: Mutex::new(PolicyState {
                estimate,
                ..PolicyState::default()
            }),
            store_io: Mutex::new(()),
        }
    }

    fn now(&self) -> u64 {
        self.mono.now_ms()
    }

    /// The smoothed uplink estimate, bytes a second.
    pub fn estimate(&self) -> Option<u64> {
        lock(&self.state).estimate
    }

    /// Whether a client holds the desktop (as of now).
    pub fn client_active(&self, desktop: &str) -> bool {
        let now = self.now();
        lock(&self.state)
            .presence
            .get(desktop)
            .is_some_and(|p| p.active(now))
    }

    /// The rate the desktop's Drive session should have now, bytes a second (0 = unlimited).
    pub fn wanted(&self, desktop: &str) -> u64 {
        let now = self.now();
        let st = lock(&self.state);
        Self::wanted_in(&st, desktop, now)
    }

    fn wanted_in(st: &PolicyState, desktop: &str, now: u64) -> u64 {
        if st.presence.get(desktop).is_some_and(|p| p.cap_applies(now)) {
            cap_for(st.estimate)
        } else {
            0
        }
    }

    /// `SetClientPresence`: records the state and returns the cap now applied. Writes one notice
    /// to the audit log when the cap changed.
    pub fn set_presence(&self, env: &dyn BackupEnv, desktop: &str, active: bool) -> u64 {
        let now = self.now();
        let (rate, notices) = {
            let mut st = lock(&self.state);
            // What the clock changed since the last notice (the expiry, the lift) is written
            // first, so that every change of the cap has its notice with no job running.
            let before = Self::wanted_in(&st, desktop, now);
            let clock_notice = Self::notice_in(&mut st, desktop, before);
            let p = st.presence.entry(desktop.to_string()).or_default();
            if active {
                p.last_true = Some(now);
                p.left_at = None;
            } else if p.active(now) {
                p.left_at = Some(now);
            }
            let rate = Self::wanted_in(&st, desktop, now);
            let notices = [clock_notice, Self::notice_in(&mut st, desktop, rate)];
            (rate, notices)
        };
        for n in notices.into_iter().flatten() {
            env.audit(&n);
        }
        rate
    }

    /// Audits a change of the cap that the clock made (an expiry, the lift) or a command did, once
    /// per change.
    pub fn note_rate(&self, env: &dyn BackupEnv, desktop: &str, rate: u64) {
        let notice = Self::notice_in(&mut lock(&self.state), desktop, rate);
        if let Some(n) = notice {
            env.audit(&n);
        }
    }

    fn notice_in(st: &mut PolicyState, desktop: &str, rate: u64) -> Option<String> {
        let before = st.noticed.insert(desktop.to_string(), rate).unwrap_or(0);
        (before != rate).then(|| {
            if rate == 0 {
                format!("upload cap lifted for desktop={desktop}")
            } else {
                format!("upload cap set to {rate} bytes/s for desktop={desktop}")
            }
        })
    }

    /// Forgets a destroyed desktop's presence.
    pub fn forget(&self, desktop: &str) {
        let mut st = lock(&self.state);
        st.presence.remove(desktop);
        st.noticed.remove(desktop);
    }

    /// Folds a sample (`bytes` committed over `busy_ms` uncapped) into the estimate and writes
    /// `uplink.json`. A sample under the thresholds of ipc.md section 29 is refused (`false`).
    pub fn add_sample(&self, env: &dyn BackupEnv, bytes: u64, busy_ms: u64) -> bool {
        if bytes < SAMPLE_MIN_BYTES || busy_ms < SAMPLE_MIN_MS {
            return false;
        }
        // bytes a second, in u128 so that a hostile figure cannot overflow.
        let sample =
            u64::try_from(u128::from(bytes) * 1000 / u128::from(busy_ms)).unwrap_or(MAX_ESTIMATE);
        // Held across the average and the write.
        let _io = lock(&self.store_io);
        let new = {
            let mut st = lock(&self.state);
            // One sample counts as no less than a quarter of the old estimate: a stretch of slow
            // uploading cannot cancel the history (ipc.md section 29).
            let sample = st.estimate.map_or(sample, |old| sample.max(old / 4));
            let new = ewma(st.estimate, sample);
            st.estimate = Some(new);
            new
        };
        let rec = UplinkRecord {
            format: FORMAT,
            bytes_per_s: new,
            updated_unix: env.now_unix(),
        };
        if let Err(e) = self.store(&rec) {
            env.audit(&format!("uplink.json cannot be written: {e}"));
        }
        true
    }

    fn store(&self, rec: &UplinkRecord) -> Result<(), RecordError> {
        let io = |source| RecordError::Io {
            what: "uplink.json",
            source,
        };
        self.dirs.ensure_root().map_err(io)?;
        let bytes = serde_json::to_vec(rec).map_err(|_| RecordError::Corrupt("uplink.json"))?;
        write_atomic(&self.dirs.uplink_path(), &bytes, 0o600).map_err(io)
    }
}

fn read_estimate(dirs: &BackupDirs) -> Result<Option<u64>, String> {
    use std::io::Read;
    let path: PathBuf = dirs.uplink_path();
    // No-follow and non-blocking, and regular files only: a FIFO or a link planted there cannot
    // block privd's start.
    use std::os::unix::fs::OpenOptionsExt;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !f.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("it is not a regular file".into());
    }
    // Never read more than the bound, whatever the file claims to be.
    let mut buf = Vec::new();
    f.take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_FILE {
        return Err("it is too large".into());
    }
    let rec: UplinkRecord =
        serde_json::from_slice(&buf).map_err(|_| "it does not parse".to_string())?;
    if rec.format != FORMAT {
        return Err("it is not this format".into());
    }
    if rec.bytes_per_s == 0 {
        return Err("the estimate is zero".into());
    }
    Ok(Some(rec.bytes_per_s.min(MAX_ESTIMATE)))
}

/// The smallest upload the meter looks at: 1 MiB. Smaller ones are ignored entirely (they do not
/// start or extend a busy period and add no bytes), so a worker cannot dilute the measurement
/// with tiny writes.
pub const METER_MIN_UPLOAD: u64 = 1 << 20;

#[derive(Debug, Clone, Copy)]
struct Busy {
    size: u64,
    /// A cap, a failure or a pause was met while it was busy: it is never counted.
    spoiled: bool,
    /// It became busy after the current run began: its bytes count.
    counted: bool,
}

/// Measures the uplink from the uploads one job session relays (ipc.md section 29, "The uplink
/// estimate").
///
/// An upload of at least [`METER_MIN_UPLOAD`] is *busy* from the moment privd forwards its `END`
/// (the Drive helper holds an upload whole until then and sends it afterwards, so the worker's
/// own pace never counts) until the helper answers. A **run** is a stretch in which no spoiled
/// upload is in flight and the rate is uncapped; it starts when the first upload that will be
/// counted becomes busy, and an upload counts only if it became busy after the run began. A cap
/// wanted or delivered, a failed upload and a pause or retry of the helper **spoil** the uploads
/// busy then, and only those: the run ends, and a new one starts once every spoiled upload has
/// finished (the uploads that become busy after that count), however long the worker keeps
/// uploads in flight. At the end of a run, and every [`SAMPLE_EVERY_MS`] of a long one, its
/// committed bytes and its time go into an accumulator; a sample is handed to the policy when the
/// accumulator holds [`SAMPLE_MIN_BYTES`] and [`SAMPLE_MIN_MS`] and [`SAMPLE_EVERY_MS`] of busy
/// time have passed, and at the end of the job.
#[derive(Debug, Default)]
pub struct UplinkMeter {
    busy: BTreeMap<u64, Busy>,
    /// The start of the current run and the bytes committed in it.
    run: Option<(u64, u64)>,
    acc_bytes: u64,
    acc_ms: u64,
}

impl UplinkMeter {
    /// A fresh meter.
    pub fn new() -> Self {
        Self::default()
    }

    fn spoiled_in_flight(&self) -> bool {
        self.busy.values().any(|b| b.spoiled)
    }

    /// An upload became busy (its `END` was forwarded) at `now`; `capped` says whether the rate is
    /// capped or about to be.
    pub fn upload_started(&mut self, id: u64, size: u64, now: u64, capped: bool) {
        if size < METER_MIN_UPLOAD {
            return;
        }
        if capped {
            self.spoil();
            self.busy.insert(
                id,
                Busy {
                    size,
                    spoiled: true,
                    counted: false,
                },
            );
            return;
        }
        if self.run.is_none() && !self.spoiled_in_flight() {
            self.run = Some((now, 0));
        }
        let counted = self.run.is_some();
        self.busy.insert(
            id,
            Busy {
                size,
                spoiled: false,
                counted,
            },
        );
    }

    /// A cap was seen on, or the helper paused or retried: the run and the uploads busy now are
    /// spoiled. Uploads that become busy later are not.
    pub fn spoil(&mut self) {
        self.run = None;
        for b in self.busy.values_mut() {
            b.spoiled = true;
            b.counted = false;
        }
    }

    /// An upload was committed (`ok`) or failed at `now`. Returns a sample to fold into the
    /// estimate when one is due.
    pub fn upload_finished(&mut self, id: u64, ok: bool, now: u64) -> Option<(u64, u64)> {
        // One that was never busy (under the floor, or answered before its END) is not ours.
        let b = self.busy.remove(&id)?;
        if !ok {
            self.spoil();
        } else if b.counted
            && !b.spoiled
            && let Some((_, bytes)) = &mut self.run
        {
            *bytes = bytes.saturating_add(b.size);
        }
        if self.busy.is_empty() {
            self.close_run(now);
        } else if self.run.is_none() && !self.spoiled_in_flight() {
            // The last spoiled upload is done: a run begins now, and the uploads still busy
            // (which began before it) are not counted.
            self.run = Some((now, 0));
        } else {
            self.cut_if_long(now);
        }
        self.due()
    }

    /// A moment of the loop: a long run is cut so that a continuous upload is still sampled.
    pub fn tick(&mut self, now: u64) -> Option<(u64, u64)> {
        self.cut_if_long(now);
        self.due()
    }

    fn close_run(&mut self, now: u64) {
        // A run that holds no counted bytes adds no time either: it would only lower the estimate.
        if let Some((start, bytes)) = self.run.take()
            && bytes > 0
        {
            self.acc_bytes = self.acc_bytes.saturating_add(bytes);
            self.acc_ms = self.acc_ms.saturating_add(now.saturating_sub(start));
        }
    }

    /// Cuts a run that has lasted [`SAMPLE_EVERY_MS`] at a point where bytes were committed: the
    /// bytes so far over the time so far, and a new run starts at once (the uploads still busy go
    /// on into it).
    fn cut_if_long(&mut self, now: u64) {
        if let Some((start, bytes)) = self.run
            && now.saturating_sub(start) >= SAMPLE_EVERY_MS
            && bytes > 0
        {
            self.acc_bytes = self.acc_bytes.saturating_add(bytes);
            self.acc_ms = self.acc_ms.saturating_add(now.saturating_sub(start));
            self.run = Some((now, 0));
        }
    }

    fn due(&mut self) -> Option<(u64, u64)> {
        if self.acc_ms >= SAMPLE_EVERY_MS
            && self.acc_bytes >= SAMPLE_MIN_BYTES
            && self.acc_ms >= SAMPLE_MIN_MS
        {
            let s = (self.acc_bytes, self.acc_ms);
            self.acc_bytes = 0;
            self.acc_ms = 0;
            return Some(s);
        }
        None
    }

    /// The end of the job: what has accumulated, if it is enough. The accumulator is dropped
    /// either way (a sample never outlives its job). Uploads still busy are dropped with their
    /// time: a run that is still open is discarded, not closed (its time would count without the
    /// bytes of the uploads that did not finish).
    pub fn finish(&mut self, now: u64) -> Option<(u64, u64)> {
        if self.busy.is_empty() {
            self.close_run(now);
        } else {
            self.run = None;
            self.busy.clear();
        }
        let s = (self.acc_bytes, self.acc_ms);
        self.acc_bytes = 0;
        self.acc_ms = 0;
        (s.0 >= SAMPLE_MIN_BYTES && s.1 >= SAMPLE_MIN_MS).then_some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cap_is_half_the_estimate_with_a_floor_and_a_default() {
        assert_eq!(cap_for(None), DEFAULT_CAP);
        assert_eq!(cap_for(Some(4 << 20)), 2 << 20);
        assert_eq!(cap_for(Some(100 * 1024)), MIN_CAP);
        assert_eq!(cap_for(Some(1)), MIN_CAP);
        // Nothing makes it zero or absurd.
        assert_eq!(cap_for(Some(0)), MIN_CAP);
        assert_eq!(cap_for(Some(u64::MAX)), MAX_ESTIMATE / 2);
    }

    #[test]
    fn the_average_has_weight_one_half_and_cannot_overflow() {
        assert_eq!(ewma(None, 1000), 1000);
        assert_eq!(ewma(Some(1000), 3000), 2000);
        assert_eq!(ewma(Some(3), 5), 4);
        assert_eq!(ewma(Some(u64::MAX), u64::MAX), MAX_ESTIMATE);
        assert_eq!(ewma(None, 0), 1);
    }

    #[test]
    fn presence_expires_and_the_cap_lifts_a_minute_after_the_client_left() {
        let mut p = Presence::default();
        assert!(!p.active(0) && !p.cap_applies(0));
        p.last_true = Some(1000);
        assert!(p.active(1000) && p.cap_applies(1000));
        assert!(p.active(1000 + PRESENCE_TTL_MS - 1));
        assert!(!p.active(1000 + PRESENCE_TTL_MS));
        assert!(p.cap_applies(1000 + PRESENCE_TTL_MS + LIFT_DELAY_MS - 1));
        assert!(!p.cap_applies(1000 + PRESENCE_TTL_MS + LIFT_DELAY_MS));
        // A `false` ends it at once and the lift follows 60 s later.
        p.left_at = Some(5000);
        assert!(!p.active(5000) && p.cap_applies(5000 + LIFT_DELAY_MS - 1));
        assert!(!p.cap_applies(5000 + LIFT_DELAY_MS));
    }

    #[test]
    fn a_long_busy_run_is_sampled_in_pieces_and_a_spoiled_one_never() {
        let mib = 1 << 20;
        let mut m = UplinkMeter::new();
        // One 65 MiB upload over 61 s, uncapped: enough at the end of the job.
        m.upload_started(2, 65 * mib, 0, false);
        assert_eq!(m.upload_finished(2, true, 61_000), None);
        assert_eq!(m.finish(61_000), Some((65 * mib, 61_000)));
        // Capped during the upload: nothing.
        let mut m = UplinkMeter::new();
        m.upload_started(2, 65 * mib, 0, false);
        m.spoil();
        m.upload_finished(2, true, 90_000);
        assert_eq!(m.finish(90_000), None);
        // Uncapped bytes under the minimum: nothing.
        let mut m = UplinkMeter::new();
        m.upload_started(2, 10 * mib, 0, false);
        m.upload_finished(2, true, 120_000);
        assert_eq!(m.finish(120_000), None);
        // Continuous uploads: a sample every five busy minutes.
        let mut m = UplinkMeter::new();
        m.upload_started(2, 40 * mib, 0, false);
        m.upload_started(3, 40 * mib, 0, false);
        let mut got = None;
        let mut t = 0;
        let mut id = 4;
        while got.is_none() && t < 400_000 {
            t += 50_000;
            // Each upload is replaced as it completes: the run never goes idle.
            got = m.upload_finished(id - 2, true, t);
            m.upload_started(id, 40 * mib, t, false);
            id += 1;
        }
        let (bytes, ms) = got.expect("a sample within 400 s of continuous uploading");
        assert!(ms >= SAMPLE_EVERY_MS && bytes >= SAMPLE_MIN_BYTES);
    }

    const MIB: u64 = 1 << 20;

    #[test]
    fn uploads_under_a_mebibyte_are_ignored_entirely() {
        let mut m = UplinkMeter::new();
        // Hours of tiny serial writes neither start a run nor add bytes or time ...
        for k in 0..2000u64 {
            m.upload_started(k + 10, MIB - 1, k * 5_000, false);
            assert_eq!(m.upload_finished(k + 10, true, k * 5_000 + 4_000), None);
        }
        // ... so one pack afterwards is measured over its own time only.
        let t = 3 * 3_600_000;
        m.upload_started(5_000, 65 * MIB, t, false);
        assert_eq!(m.upload_finished(5_000, true, t + 61_000), None);
        assert_eq!(m.finish(t + 61_000), Some((65 * MIB, 61_000)));
        // A tiny write that fails does not spoil anything either.
        let mut m = UplinkMeter::new();
        m.upload_started(2, 65 * MIB, 0, false);
        m.upload_started(3, 100, 10, false);
        m.upload_finished(3, false, 20);
        m.upload_finished(2, true, 61_000);
        assert_eq!(m.finish(61_000), Some((65 * MIB, 61_000)));
    }

    #[test]
    fn overlapping_uploads_are_measured_again_after_a_cap_lift() {
        let mut m = UplinkMeter::new();
        // `a` is spoiled by a cap; `b` starts (uncapped) while `a` is still in flight and
        // `c` after a cap was lifted and `a` finished.
        m.upload_started(2, 40 * MIB, 0, true);
        m.upload_started(3, 40 * MIB, 10_000, false);
        // `a` finishes: the spoiled set is empty, a run begins now; `b` began before it.
        assert_eq!(m.upload_finished(2, true, 20_000), None);
        m.upload_started(4, 70 * MIB, 25_000, false);
        assert_eq!(m.upload_finished(3, true, 50_000), None);
        assert_eq!(m.upload_finished(4, true, 90_000), None);
        // Only `c`, over the 70 s since the run began.
        assert_eq!(m.finish(90_000), Some((70 * MIB, 70_000)));
    }

    #[test]
    fn overlapping_uploads_are_measured_again_after_a_failed_write() {
        let mut m = UplinkMeter::new();
        m.upload_started(2, 40 * MIB, 0, false);
        m.upload_started(3, 40 * MIB, 0, false);
        // One fails: both are spoiled, and neither counts.
        assert_eq!(m.upload_finished(2, false, 5_000), None);
        m.upload_started(4, 40 * MIB, 6_000, false);
        assert_eq!(m.upload_finished(3, true, 30_000), None);
        // `d` started while a spoiled upload was in flight (not counted); `e` after it finished.
        m.upload_started(5, 70 * MIB, 31_000, false);
        assert_eq!(m.upload_finished(4, true, 50_000), None);
        assert_eq!(m.upload_finished(5, true, 100_000), None);
        assert_eq!(m.finish(100_000), Some((70 * MIB, 70_000)));
        // A pause or retry of the helper spoils the busy uploads the same way.
        let mut m = UplinkMeter::new();
        m.upload_started(2, 65 * MIB, 0, false);
        m.spoil();
        m.upload_finished(2, true, 70_000);
        assert_eq!(m.finish(70_000), None);
    }

    #[test]
    fn the_end_of_a_job_drops_the_time_of_uploads_that_did_not_finish() {
        let mut m = UplinkMeter::new();
        m.upload_started(2, 65 * MIB, 0, false);
        m.upload_finished(2, true, 61_000);
        m.upload_started(3, 65 * MIB, 61_000, false);
        // Fatal failure with `c` still busy: its run is discarded, not closed.
        let mut dropped = UplinkMeter::new();
        dropped.upload_started(3, 65 * MIB, 0, false);
        assert_eq!(dropped.finish(3_600_000), None);
        // What had completed before is kept (this meter closed its first run).
        assert_eq!(m.finish(200_000), Some((65 * MIB, 61_000)));
    }

    #[test]
    fn a_run_with_no_counted_bytes_adds_no_time() {
        let mut m = UplinkMeter::new();
        // `a` is spoiled by a cap; `b` started before the clean moment and is never counted.
        m.upload_started(2, 40 * MIB, 0, true);
        m.upload_started(3, 40 * MIB, 10_000, false);
        assert_eq!(m.upload_finished(2, true, 20_000), None);
        // `b` finishes: a run of 60 s with no counted bytes is dropped, not added.
        assert_eq!(m.upload_finished(3, true, 80_000), None);
        m.upload_started(4, 65 * MIB, 100_000, false);
        assert_eq!(m.upload_finished(4, true, 161_000), None);
        assert_eq!(m.finish(161_000), Some((65 * MIB, 61_000)));
    }
}
