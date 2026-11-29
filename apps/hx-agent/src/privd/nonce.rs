//! The one-time nonces of sealed uploads (docs/ipc.md 5.2 rule 3, 6.14 `BeginSecretUpload`).
//!
//! A nonce is 16 bytes from `getrandom`, bound to the **role** that asked for it, a secret kind and
//! a desktop, valid for 10 minutes on a monotonic clock and good for one lookup. The store is in
//! memory: a privd restart forgets every nonce and a client asks again. At most **16** are
//! outstanding, in two stores by role (12 for Gateway, 4 for Admin, so that Gateway cannot starve
//! Admin).
//!
//! * [`NonceStore::issue`] drops the expired nonces of the role first and refuses with the time
//!   until the oldest expires when the role's store is still full.
//! * [`NonceStore::take`] matches role, kind, desktop and the 16 bytes together and **removes** the
//!   match at once. A nonce presented with another kind or desktop is not a match and stays
//!   (decision 50); one that is unknown, expired or used is simply not found. The caller answers
//!   all of those with the one `PERMISSION_DENIED` of 5.2, and calls `take` before any key check.
//!
//! No nonce is ever logged, put in an error or written to disk. `Debug` shows counts only.

use std::sync::{Arc, Mutex};

use hx_ipc::privd::pb::Role;
use subtle::ConstantTimeEq;

use super::backup::clock::Monotonic;

/// Seconds a nonce stays valid (`BeginSecretUploadResult.expires_in_s`).
pub const NONCE_TTL_S: u32 = 600;
/// Nonces a Gateway may have outstanding.
pub const GATEWAY_CAPACITY: usize = 12;
/// Nonces an Admin may have outstanding.
pub const ADMIN_CAPACITY: usize = 4;
/// Length of a nonce.
pub const NONCE_LEN: usize = 16;

const TTL_MS: u64 = NONCE_TTL_S as u64 * 1000;

struct Entry {
    nonce: [u8; NONCE_LEN],
    kind: i32,
    desktop: String,
    expires_ms: u64,
}

#[derive(Default)]
struct Stores {
    gateway: Vec<Entry>,
    admin: Vec<Entry>,
}

impl Stores {
    fn of(&mut self, role: Role) -> Option<(&mut Vec<Entry>, usize)> {
        match role {
            Role::Gateway => Some((&mut self.gateway, GATEWAY_CAPACITY)),
            Role::Admin => Some((&mut self.admin, ADMIN_CAPACITY)),
            Role::Unspecified => None,
        }
    }
}

/// Why a nonce could not be issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueError {
    /// The caller's role store is full of live nonces; the oldest expires in this many ms (at
    /// least 1).
    Full {
        /// Milliseconds until a slot frees up.
        retry_after_ms: u32,
    },
    /// The role has no store (`Unspecified`).
    NoRole,
    /// The system random source failed.
    Random,
}

/// The two nonce stores.
pub struct NonceStore {
    mono: Mutex<Arc<dyn Monotonic>>,
    inner: Mutex<Stores>,
}

impl std::fmt::Debug for NonceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        write!(
            f,
            "NonceStore {{ gateway: {}, admin: {} }}",
            g.gateway.len(),
            g.admin.len()
        )
    }
}

impl NonceStore {
    /// A store on `mono`.
    pub fn new(mono: Arc<dyn Monotonic>) -> Self {
        Self {
            mono: Mutex::new(mono),
            inner: Mutex::new(Stores::default()),
        }
    }

    /// Replaces the clock (tests move it by hand). Nonces already issued keep their expiry on the
    /// old clock's scale, so a test calls this before it issues any.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_clock(&self, mono: Arc<dyn Monotonic>) {
        *self.mono.lock().unwrap_or_else(|e| e.into_inner()) = mono;
    }

    fn now_ms(&self) -> u64 {
        self.mono.lock().unwrap_or_else(|e| e.into_inner()).now_ms()
    }

    /// Issues a nonce for `role`, `kind` (a `SecretKind` number) and `desktop`.
    pub fn issue(
        &self,
        role: Role,
        kind: i32,
        desktop: &str,
    ) -> Result<[u8; NONCE_LEN], IssueError> {
        let now = self.now_ms();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (store, cap) = g.of(role).ok_or(IssueError::NoRole)?;
        store.retain(|e| e.expires_ms > now);
        if store.len() >= cap {
            let oldest = store.iter().map(|e| e.expires_ms).min().unwrap_or(now);
            let ms = oldest.saturating_sub(now).clamp(1, u64::from(u32::MAX));
            return Err(IssueError::Full {
                retry_after_ms: ms as u32,
            });
        }
        let mut nonce = [0u8; NONCE_LEN];
        loop {
            getrandom::fill(&mut nonce).map_err(|_| IssueError::Random)?;
            if nonce != [0u8; NONCE_LEN] && !store.iter().any(|e| e.nonce == nonce) {
                break;
            }
        }
        store.push(Entry {
            nonce,
            kind,
            desktop: desktop.to_string(),
            expires_ms: now.saturating_add(TTL_MS),
        });
        Ok(nonce)
    }

    /// Looks `nonce` up among the live nonces of `role` that match `kind` and `desktop` and removes
    /// it. `true` when there was one: the caller has now spent it, whatever it does next.
    pub fn take(&self, role: Role, kind: i32, desktop: &str, nonce: &[u8]) -> bool {
        let now = self.now_ms();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some((store, _)) = g.of(role) else {
            return false;
        };
        store.retain(|e| e.expires_ms > now);
        // Every entry is compared, so the time does not tell where a match was.
        let mut found = None;
        for (i, e) in store.iter().enumerate() {
            let same = e.nonce.as_slice().ct_eq(nonce).unwrap_u8() == 1;
            if same && e.kind == kind && e.desktop == desktop {
                found = Some(i);
            }
        }
        match found {
            Some(i) => {
                store.swap_remove(i);
                true
            }
            None => false,
        }
    }

    /// How many live nonces `role` holds (tests).
    pub fn outstanding(&self, role: Role) -> usize {
        let now = self.now_ms();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.of(role)
            .map(|(s, _)| s.iter().filter(|e| e.expires_ms > now).count())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privd::backup::clock::ManualMono;

    const K: i32 = 4;

    fn store() -> (Arc<ManualMono>, NonceStore) {
        let m = Arc::new(ManualMono::new());
        (m.clone(), NonceStore::new(m))
    }

    #[test]
    fn a_nonce_is_good_once_for_its_role_kind_and_desktop() {
        let (_, s) = store();
        let n = s.issue(Role::Gateway, K, "main").unwrap();
        assert_ne!(n, [0u8; 16]);
        // Another role, kind or desktop is not a match, and does not spend it.
        assert!(!s.take(Role::Admin, K, "main", &n));
        assert!(!s.take(Role::Gateway, 7, "main", &n));
        assert!(!s.take(Role::Gateway, K, "other", &n));
        assert_eq!(s.outstanding(Role::Gateway), 1);
        assert!(s.take(Role::Gateway, K, "main", &n));
        assert!(!s.take(Role::Gateway, K, "main", &n), "single use");
        assert_eq!(s.outstanding(Role::Gateway), 0);
        // A wrong length is no match either.
        let n = s.issue(Role::Gateway, K, "main").unwrap();
        assert!(!s.take(Role::Gateway, K, "main", &n[..15]));
        assert!(!s.take(Role::Gateway, K, "main", &[]));
        assert!(!s.take(Role::Unspecified, K, "main", &n));
    }

    #[test]
    fn nonces_expire_after_ten_minutes_on_the_monotonic_clock() {
        let (m, s) = store();
        let n = s.issue(Role::Gateway, K, "main").unwrap();
        m.advance_ms(599_999);
        assert_eq!(s.outstanding(Role::Gateway), 1);
        m.advance_ms(1);
        assert_eq!(s.outstanding(Role::Gateway), 0);
        assert!(!s.take(Role::Gateway, K, "main", &n));
    }

    #[test]
    fn the_stores_are_12_and_4_and_a_full_one_says_when_a_slot_frees() {
        let (m, s) = store();
        let mut first = None;
        for i in 0..GATEWAY_CAPACITY {
            let n = s.issue(Role::Gateway, K, "main").unwrap();
            first.get_or_insert(n);
            m.advance_ms(1_000 + i as u64);
        }
        // Full of live nonces: refused with the time until the oldest expires.
        match s.issue(Role::Gateway, K, "main") {
            Err(IssueError::Full { retry_after_ms }) => {
                let spent: u64 = (0..GATEWAY_CAPACITY as u64).map(|i| 1_000 + i).sum();
                assert_eq!(u64::from(retry_after_ms), 600_000 - spent);
            }
            other => panic!("{other:?}"),
        }
        // Admin has its own store of 4.
        for _ in 0..ADMIN_CAPACITY {
            s.issue(Role::Admin, K, "main").unwrap();
        }
        assert!(matches!(
            s.issue(Role::Admin, K, "main"),
            Err(IssueError::Full { .. })
        ));
        // Spending one frees a slot; expiry of the oldest frees one too.
        assert!(s.take(Role::Gateway, K, "main", &first.unwrap()));
        s.issue(Role::Gateway, K, "main").unwrap();
        assert!(matches!(
            s.issue(Role::Gateway, K, "main"),
            Err(IssueError::Full { .. })
        ));
        m.advance_ms(600_000);
        s.issue(Role::Gateway, K, "main").unwrap();
        assert!(matches!(
            s.issue(Role::Unspecified, K, "main"),
            Err(IssueError::NoRole)
        ));
    }

    #[test]
    fn debug_shows_counts_and_never_a_nonce() {
        let (_, s) = store();
        s.issue(Role::Admin, K, "main").unwrap();
        assert_eq!(format!("{s:?}"), "NonceStore { gateway: 0, admin: 1 }");
    }
}
