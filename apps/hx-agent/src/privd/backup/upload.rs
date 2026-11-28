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
        let (rate, notice) = {
            let mut st = lock(&self.state);
            let p = st.presence.entry(desktop.to_string()).or_default();
            if active {
                p.last_true = Some(now);
                p.left_at = None;
            } else if p.active(now) {
                p.left_at = Some(now);
            }
            let rate = Self::wanted_in(&st, desktop, now);
            (rate, Self::notice_in(&mut st, desktop, rate))
        };
        if let Some(n) = notice {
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

    /// Forgets every desktop's presence (an uninstall).
    pub fn forget_all(&self) {
        let mut st = lock(&self.state);
        st.presence.clear();
        st.noticed.clear();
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
        let new = {
            let mut st = lock(&self.state);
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
    let f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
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

/// Measures the uplink from the uploads one job session relays (ipc.md section 29, "The uplink
/// estimate").
///
/// An upload is *busy* from the moment privd forwards its `END` (the Drive helper holds an
/// upload whole until then and sends it afterwards, so the worker's own pace never counts) until
/// the helper answers. A **run** is a stretch with at least one upload busy and the rate uncapped
/// all the way: it starts when the first upload becomes busy and ends when none is. Any moment
/// with a cap (wanted or delivered) or any failed upload spoils the run and the uploads that were
/// busy in it. At the end of a run, and every [`SAMPLE_EVERY_MS`] of a long one, its committed
/// bytes and its time go into an accumulator; a sample is handed to the policy when the
/// accumulator holds [`SAMPLE_MIN_BYTES`] and [`SAMPLE_MIN_MS`] and [`SAMPLE_EVERY_MS`] of busy
/// time have passed, and at the end of the job.
#[derive(Debug, Default)]
pub struct UplinkMeter {
    /// Busy uploads by Drive request id: `(size, spoiled)`.
    busy: BTreeMap<u64, (u64, bool)>,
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

    /// An upload became busy (its `END` was forwarded) at `now`; `capped` says whether the rate is
    /// capped or about to be.
    pub fn upload_started(&mut self, id: u64, size: u64, now: u64, capped: bool) {
        if capped {
            self.spoil();
        }
        // A run begins only when nothing is busy, so every busy upload belongs to it.
        if self.busy.is_empty() {
            self.run = (!capped).then_some((now, 0));
        }
        self.busy.insert(id, (size, capped || self.run.is_none()));
    }

    /// The cap was seen on (wanted or delivered): the run and the uploads busy in it are spoiled.
    pub fn spoil(&mut self) {
        self.run = None;
        for (_, spoiled) in self.busy.values_mut() {
            *spoiled = true;
        }
    }

    /// An upload was committed (`ok`) or failed at `now`. Returns a sample to fold into the
    /// estimate when one is due.
    pub fn upload_finished(&mut self, id: u64, ok: bool, now: u64) -> Option<(u64, u64)> {
        let (size, spoiled) = self.busy.remove(&id)?;
        if !ok {
            self.spoil();
        } else if !spoiled && let Some((_, bytes)) = &mut self.run {
            *bytes = bytes.saturating_add(size);
        }
        if self.busy.is_empty() {
            self.close_run(now);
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
        if let Some((start, bytes)) = self.run.take() {
            self.acc_bytes = self.acc_bytes.saturating_add(bytes);
            self.acc_ms = self.acc_ms.saturating_add(now.saturating_sub(start));
        }
    }

    /// Cuts a run that has lasted [`SAMPLE_EVERY_MS`] at a point where bytes were just
    /// committed: the bytes so far over the time so far, and a new run starts at once (the
    /// uploads still busy go on into it).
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
            return self.take();
        }
        None
    }

    fn take(&mut self) -> Option<(u64, u64)> {
        let s = (self.acc_bytes, self.acc_ms);
        self.acc_bytes = 0;
        self.acc_ms = 0;
        Some(s)
    }

    /// The end of the job: what has accumulated, if it is enough. The accumulator is dropped
    /// either way (a sample never outlives its job).
    pub fn finish(&mut self, now: u64) -> Option<(u64, u64)> {
        // Uploads still busy at the end are not counted.
        self.busy.clear();
        self.close_run(now);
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
}
