//! The in-memory store of recovery key boxes and of the outcomes of key jobs (docs/ipc.md section
//! 6.14 `GetRecoveryKeyBox`, decisions 39 and 54).
//!
//! A box is **ciphertext** (HPKE Auth mode, sealed by privd to the owner key); it is kept here, in
//! memory only, for one hour on the monotonic clock and is **not consumed by a read**. At most 4
//! boxes are held (the oldest is dropped) and the outcomes of the last 8 key jobs. A privd restart
//! forgets everything, and a key whose box was never read is then undelivered (section 2.3).
//!
//! The clock is injectable like the nonce store's, so tests move time without sleeping.

use std::sync::{Arc, Mutex};

use super::backup::clock::Monotonic;

/// How long a box can be read.
pub const BOX_TTL_MS: u64 = 3_600_000;
/// Boxes held at once.
pub const MAX_BOXES: usize = 4;
/// Job outcomes remembered (boxes included).
pub const MAX_JOBS: usize = 8;

/// A box ready to be read.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadyBox {
    /// The rustic key id (32 bytes).
    pub rustic_key_id: [u8; 32],
    /// The `u32` id of the public key the box is sealed to.
    pub recipient_key_id: u32,
    /// The box, 78 bytes.
    pub sealed: Vec<u8>,
}

impl std::fmt::Debug for ReadyBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReadyBox(..)")
    }
}

/// What the store knows about a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    /// The box.
    Ready(ReadyBox),
    /// An `INIT` that found the repository (`REPOSITORY_EXISTS`).
    RepositoryExists,
    /// The job ended without a box.
    Failed,
    /// Nothing: an unknown job, another desktop's job, an expired box or a restart.
    Missing,
}

enum State {
    Ready(ReadyBox),
    RepositoryExists,
    Failed,
}

struct Entry {
    desktop: String,
    job_id: String,
    state: State,
    at_ms: u64,
}

/// The store.
pub struct BoxStore {
    jobs: Mutex<Vec<Entry>>,
    mono: Mutex<Arc<dyn Monotonic>>,
    /// Test hook: make the sealing of the next boxes fail (never set in production).
    #[cfg(any(test, feature = "test-support"))]
    seal_fault: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for BoxStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoxStore(..)")
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl BoxStore {
    /// A store on `mono`.
    pub fn new(mono: Arc<dyn Monotonic>) -> Self {
        Self {
            jobs: Mutex::new(Vec::new()),
            mono: Mutex::new(mono),
            #[cfg(any(test, feature = "test-support"))]
            seal_fault: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Makes sealing fail (tests only, the `test-support` feature).
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_seal_fault(&self, on: bool) {
        self.seal_fault
            .store(on, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn seal_fault(&self) -> bool {
        self.seal_fault.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Production has no such fault.
    #[cfg(not(any(test, feature = "test-support")))]
    pub(crate) fn seal_fault(&self) -> bool {
        false
    }

    /// Replaces the clock (tests).
    pub fn set_clock(&self, mono: Arc<dyn Monotonic>) {
        *lock(&self.mono) = mono;
    }

    fn now_ms(&self) -> u64 {
        lock(&self.mono).now_ms()
    }

    fn expired(&self, e: &Entry, now: u64) -> bool {
        matches!(e.state, State::Ready(_)) && now.saturating_sub(e.at_ms) >= BOX_TTL_MS
    }

    fn push(&self, desktop: &str, job_id: &str, state: State) {
        let now = self.now_ms();
        let mut g = lock(&self.jobs);
        g.retain(|e| !self.expired(e, now) && e.job_id != job_id);
        g.push(Entry {
            desktop: desktop.to_owned(),
            job_id: job_id.to_owned(),
            state,
            at_ms: now,
        });
        // At most 4 boxes: the oldest goes (its job keeps no outcome).
        while g
            .iter()
            .filter(|e| matches!(e.state, State::Ready(_)))
            .count()
            > MAX_BOXES
        {
            if let Some(i) = g.iter().position(|e| matches!(e.state, State::Ready(_))) {
                g.remove(i);
            }
        }
        while g.len() > MAX_JOBS {
            g.remove(0);
        }
    }

    /// Keeps the box of a job that succeeded.
    pub fn put_ready(&self, desktop: &str, job_id: &str, b: ReadyBox) {
        self.push(desktop, job_id, State::Ready(b));
    }

    /// Remembers that a key job ended without a box; `repository_exists` is the `REPOSITORY_EXISTS`
    /// of an `INIT`.
    pub fn put_failed(&self, desktop: &str, job_id: &str, repository_exists: bool) {
        self.push(
            desktop,
            job_id,
            if repository_exists {
                State::RepositoryExists
            } else {
                State::Failed
            },
        );
    }

    /// What is known about `job_id` of `desktop`. An expired box is dropped and is `Missing`.
    pub fn get(&self, desktop: &str, job_id: &str) -> Lookup {
        let now = self.now_ms();
        let mut g = lock(&self.jobs);
        g.retain(|e| !self.expired(e, now));
        match g
            .iter()
            .find(|e| e.job_id == job_id && e.desktop == desktop)
        {
            Some(Entry {
                state: State::Ready(b),
                ..
            }) => Lookup::Ready(b.clone()),
            Some(Entry {
                state: State::RepositoryExists,
                ..
            }) => Lookup::RepositoryExists,
            Some(_) => Lookup::Failed,
            None => Lookup::Missing,
        }
    }

    /// Whether the box of `job_id` is held and has not expired: the key it holds is not
    /// undelivered (section 2.3).
    pub fn holds(&self, job_id: &str) -> bool {
        let now = self.now_ms();
        lock(&self.jobs).iter().any(|e| {
            e.job_id == job_id && matches!(e.state, State::Ready(_)) && !self.expired(e, now)
        })
    }

    /// Drops the box of a job (its key was removed or is an orphan, section 6.14).
    pub fn drop_box(&self, job_id: &str) {
        lock(&self.jobs).retain(|e| !(e.job_id == job_id && matches!(e.state, State::Ready(_))));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privd::backup::clock::ManualMono;

    fn b(n: u8) -> ReadyBox {
        ReadyBox {
            rustic_key_id: [n; 32],
            recipient_key_id: u32::from(n),
            sealed: vec![n; 78],
        }
    }

    #[test]
    fn a_box_is_read_again_and_expires_after_an_hour_on_the_monotonic_clock() {
        let clock = Arc::new(ManualMono::new());
        let s = BoxStore::new(clock.clone());
        s.put_ready("main", "j1", b(1));
        for _ in 0..3 {
            assert_eq!(
                s.get("main", "j1"),
                Lookup::Ready(b(1)),
                "not consumed by a read"
            );
        }
        assert!(s.holds("j1"));
        clock.advance_ms(BOX_TTL_MS - 1);
        assert!(s.holds("j1"));
        clock.advance_ms(1);
        assert!(!s.holds("j1"));
        assert_eq!(s.get("main", "j1"), Lookup::Missing);
    }

    #[test]
    fn another_desktops_job_and_an_unknown_job_are_missing() {
        let s = BoxStore::new(Arc::new(ManualMono::new()));
        s.put_ready("main", "j1", b(1));
        assert_eq!(s.get("other", "j1"), Lookup::Missing);
        assert_eq!(s.get("main", "j2"), Lookup::Missing);
    }

    #[test]
    fn at_most_four_boxes_and_eight_outcomes_are_held() {
        let s = BoxStore::new(Arc::new(ManualMono::new()));
        for n in 1..=5u8 {
            s.put_ready("main", &format!("j{n}"), b(n));
        }
        assert_eq!(
            s.get("main", "j1"),
            Lookup::Missing,
            "the oldest box is dropped"
        );
        for n in 2..=5u8 {
            assert!(matches!(s.get("main", &format!("j{n}")), Lookup::Ready(_)));
        }
        for n in 10..20u8 {
            s.put_failed("main", &format!("f{n}"), n % 2 == 0);
        }
        let held = (10..20u8)
            .filter(|n| s.get("main", &format!("f{n}")) != Lookup::Missing)
            .count();
        assert!(held <= MAX_JOBS);
        assert_eq!(s.get("main", "f19"), Lookup::Failed);
        assert_eq!(s.get("main", "f18"), Lookup::RepositoryExists);
    }

    #[test]
    fn dropping_a_box_leaves_no_trace_of_the_key() {
        let s = BoxStore::new(Arc::new(ManualMono::new()));
        s.put_ready("main", "j1", b(1));
        s.drop_box("j1");
        assert_eq!(s.get("main", "j1"), Lookup::Missing);
        assert!(!s.holds("j1"));
    }
}
