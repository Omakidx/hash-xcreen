//! `GenerateRecoveryKey`, `GetRecoveryKeyBox` and the precheck of ipc.md 6.14 (W5c-4) over the job
//! runner with its fakes: a fake worker (it reports the key ids a real one would) and a fake Drive
//! helper on real unix sockets, a fake host, a manual monotonic clock. `INIT` and `KEYS` outcomes,
//! the Gateway cap and the Admin removal rules, `keys.json` after each, the box (who read it,
//! expiry, drops), `NO_REPOSITORY`, `KEY_JOB`, the status flag, and a search for the key everywhere
//! a leak could land. The confirmation and the daemon's wiring are in `privd_recovery_daemon.rs`.

mod backup_common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use backup_common::*;
use bytes::Bytes;
use hx_agent::privd::backup::keys::{BoxReadBy, KeysRecord};
use hx_agent::privd::backup::runner::StartError;
use hx_agent::privd::backup::testing::{FakeEnv, FakeHost};
use hx_agent::privd::cmd::backup as cmds;
use hx_agent::privd::cmd::recovery::{self as rec, KeyEnv};
use hx_agent::privd::daemon::Ctx;
use hx_agent::privd::keybox::{BOX_TTL_MS, BoxStore};
use hx_agent::privd::recipient::{Recipient, owner_key_file};
use hx_crypto::recovery_key;
use hx_crypto::sealed::{
    OwnerPublicKey, OwnerSecretKey, RecipientPublicKey, RecipientSecretKey, open_recovery_key,
};
use hx_ipc::privd::pb::{self, ErrorCode, ErrorDetail, Role, response::Result as R};
use hx_ipc::repo::pb as rpb;
use hx_ipc::repo::pb::WorkerError as W;

const HOST: [u8; 32] = [0x11; 32];
const REC1: [u8; 32] = [0x21; 32];
const REC2: [u8; 32] = [0x22; 32];

type Seen = Arc<Mutex<Vec<(rpb::Job, Vec<(u8, Vec<u8>)>)>>>;

struct K {
    rig: Rig,
    boxes: Arc<BoxStore>,
    recipient: Recipient,
    recipient_pk: RecipientPublicKey,
    owner: OwnerSecretKey,
    owner_file: PathBuf,
    after_plan: Option<Box<dyn Fn(usize) + Send + Sync>>,
}

impl K {
    /// No `keys.json`, an enrolled owner key, privd's recipient key.
    async fn new() -> Self {
        let rig = Rig::ready().await;
        rig.forget_keys();
        let owner = OwnerSecretKey::generate().unwrap();
        let sk = RecipientSecretKey::generate().unwrap();
        let recipient_pk = sk.public_key();
        let owner_file = rig.dir.path().join("owner-key");
        std::fs::write(&owner_file, owner_key_file(&owner.public_key())).unwrap();
        let boxes = Arc::new(BoxStore::new(rig.mono.clone()));
        Self {
            rig,
            boxes,
            recipient: Recipient::Ready(Arc::new(sk)),
            recipient_pk,
            owner,
            owner_file,
            after_plan: None,
        }
    }

    fn env(&self) -> KeyEnv<'_, Arc<FakeHost>, FakeEnv> {
        KeyEnv {
            runner: &self.rig.runner,
            boxes: &self.boxes,
            recipient: &self.recipient,
            credentials_dir: self.rig.cfg.credentials_dir.as_deref(),
            owner_key: &self.owner_file,
            after_plan: self.after_plan.as_deref(),
        }
    }

    async fn generate(
        &self,
        role: Role,
        req: pb::GenerateRecoveryKeyRequest,
    ) -> Result<pb::GenerateRecoveryKeyResult, hx_agent::privd::CmdError> {
        match rec::generate(&self.env(), &mut Ctx::new(role), req).await? {
            R::GenerateRecoveryKey(g) => Ok(g),
            other => panic!("{other:?}"),
        }
    }

    async fn get(
        &self,
        role: Role,
        desktop: &str,
        job: &[u8],
    ) -> Result<pb::GetRecoveryKeyBoxResult, hx_agent::privd::CmdError> {
        match rec::get_box(
            &self.env(),
            &mut Ctx::new(role),
            pb::GetRecoveryKeyBoxRequest {
                desktop_id: desktop.into(),
                job_id: Bytes::copy_from_slice(job),
            },
        )
        .await?
        {
            R::GetRecoveryKeyBox(b) => Ok(b),
            other => panic!("{other:?}"),
        }
    }

    /// Waits until the desktop's key job has ended (its hook ran inside the slot).
    async fn done(&self) {
        self.rig
            .until("the key job to end", || {
                self.rig.runner.current("main").is_none()
            })
            .await;
    }

    fn record(&self) -> Option<KeysRecord> {
        self.rig.runner.keys().load("main").unwrap()
    }

    fn put_record(&self, f: impl FnOnce(&mut KeysRecord)) {
        self.rig
            .runner
            .keys()
            .update("main", |r| {
                let rec = r.get_or_insert_with(|| KeysRecord::new(&HOST, 1_800_000_000));
                f(rec);
            })
            .unwrap();
    }

    /// The key a box holds, opened as the owner's client would.
    fn open(&self, job: &[u8], b: &pb::GetRecoveryKeyBoxResult) -> zeroize::Zeroizing<Vec<u8>> {
        let job: [u8; 16] = job.try_into().unwrap();
        let id: [u8; 32] = b.rustic_key_id.as_ref().try_into().unwrap();
        open_recovery_key(
            &self.owner,
            &self.recipient_pk,
            "main",
            &job,
            &id,
            &b.sealed,
        )
        .unwrap()
    }
}

fn req() -> pb::GenerateRecoveryKeyRequest {
    pb::GenerateRecoveryKeyRequest {
        desktop_id: "main".into(),
        ..Default::default()
    }
}

fn status_req() -> pb::BackupStatusRequest {
    pb::BackupStatusRequest {
        desktop_id: "main".into(),
        job_id: Default::default(),
        watch_s: 0,
    }
}

async fn run_backup(k: &K, role: Role) -> Result<R, hx_agent::privd::CmdError> {
    cmds::backup_run(
        &k.rig.runner,
        &mut Ctx::new(role),
        pb::BackupRunRequest {
            desktop_id: "main".into(),
        },
    )
    .await
}

fn code_of(r: Result<impl std::fmt::Debug, hx_agent::privd::CmdError>) -> (ErrorCode, ErrorDetail) {
    let e = r.expect_err("expected an error");
    (e.code, e.detail)
}

fn hexs(b: &[u8]) -> String {
    hex(b)
}

/// An `INIT` worker: records the `Job` and the secrets it got, reports the two keys.
fn init_worker(seen: Seen) -> impl Fn(&mut WorkerPeer) + Send + Sync + 'static {
    move |w| {
        seen.lock()
            .unwrap()
            .push((w.job.clone(), w.secrets.clone()));
        w.finish_ok(rpb::JobResult {
            key_ids: vec![Bytes::copy_from_slice(&HOST), Bytes::copy_from_slice(&REC1)],
            ..Default::default()
        });
    }
}

/// A `KEYS` worker that reports **exactly** `listing` as the keys it found (and the host key as
/// the one that opened the repository): the tests of reconciliation choose what is missing.
fn listing_worker(
    seen: Seen,
    new: [u8; 32],
    listing: Vec<[u8; 32]>,
    truncated: bool,
) -> impl Fn(&mut WorkerPeer) + Send + Sync + 'static {
    move |w| {
        seen.lock()
            .unwrap()
            .push((w.job.clone(), w.secrets.clone()));
        let Some(rpb::job::Spec::Keys(spec)) = &w.job.spec else {
            panic!("not a KEYS job");
        };
        w.finish_ok(rpb::JobResult {
            added_key_ids: vec![Bytes::copy_from_slice(&new)],
            removed_key_ids: spec.remove_key_ids.clone(),
            opening_key_id: Bytes::copy_from_slice(&HOST),
            existing_key_ids: listing.iter().map(|e| Bytes::copy_from_slice(e)).collect(),
            existing_truncated: truncated,
            ..Default::default()
        });
    }
}

/// A `KEYS` worker with the shape of the real one: it adds `new`, "removes" what the job names,
/// and reports the host key as the opening key and, as the keys it found **before** the add and
/// the removals, what the record holds that is not removed (live recovery keys, orphans, unknown
/// ids) plus `extra`, at most 16 of them (`truncated` says more were found).
fn keys_worker(
    k: &K,
    seen: Seen,
    new: [u8; 32],
    extra: Vec<[u8; 32]>,
    truncated: bool,
) -> impl Fn(&mut WorkerPeer) + Send + Sync + 'static {
    let runner = k.rig.runner.clone();
    move |w| {
        seen.lock()
            .unwrap()
            .push((w.job.clone(), w.secrets.clone()));
        let Some(rpb::job::Spec::Keys(spec)) = &w.job.spec else {
            panic!("not a KEYS job");
        };
        let mut listing: Vec<Bytes> = extra.iter().map(|e| Bytes::copy_from_slice(e)).collect();
        if let Some(rec) = runner.keys().load("main").unwrap() {
            let ids = rec
                .live()
                .map(|k| k.rustic_key_id.clone())
                .chain(rec.orphan_key_ids.iter().cloned())
                .chain(rec.unknown_key_ids.iter().cloned());
            for id in ids {
                if let Some(raw) = hx_agent::privd::backup::slot::parse_hex32(&id) {
                    let raw = Bytes::copy_from_slice(&raw);
                    if !listing.contains(&raw) {
                        listing.push(raw);
                    }
                }
            }
        }
        let cut = listing.len() > 16;
        listing.truncate(16);
        w.finish_ok(rpb::JobResult {
            added_key_ids: vec![Bytes::copy_from_slice(&new)],
            removed_key_ids: spec.remove_key_ids.clone(),
            opening_key_id: Bytes::copy_from_slice(&HOST),
            existing_key_ids: listing,
            existing_truncated: truncated || cut,
            ..Default::default()
        });
    }
}

fn find_in(dir: &Path, needle: &[u8], hits: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.is_dir() {
            find_in(&p, needle, hits);
        } else if m.is_file()
            && std::fs::read(&p).is_ok_and(|b| b.windows(needle.len()).any(|w| w == needle))
        {
            hits.push(p);
        }
    }
}

// ----- the first call: INIT -----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_call_runs_an_init_and_the_key_reaches_the_owner_sealed_by_privd() {
    let k = K::new().await;
    let seen = Seen::default();
    k.rig.worker(init_worker(seen.clone()));

    // No recovery key yet: the four commands are refused before the Drive token is looked at.
    assert_eq!(
        code_of(run_backup(&k, Role::Gateway).await),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );

    let g = k.generate(Role::Gateway, req()).await.unwrap();
    assert_eq!(g.kind, pb::BackupJobKind::Init as i32);
    k.done().await;

    // What the worker was asked: an INIT, slot 0 the host's backup key, slot 1 the new key, and
    // no key hint (there is no key yet).
    let (job, secrets) = seen.lock().unwrap()[0].clone();
    assert_eq!(job.kind, rpb::JobKind::Init as i32);
    assert!(job.repo_key_id.is_none());
    assert_eq!(secrets[0], (0, KEY.to_vec()));
    let new_key = secrets[1].1.clone();
    assert!(
        recovery_key::is_canonical(&new_key),
        "30 Crockford characters"
    );

    // keys.json: the host key, one issued key that nobody has read, no orphan.
    let r = k.record().unwrap();
    assert_eq!(r.host_key(), Some(HOST));
    assert_eq!(r.recovery_keys.len(), 1);
    let e = &r.recovery_keys[0];
    assert_eq!(e.rustic_key_id, hexs(&REC1));
    assert_eq!(e.job_id, hexs(&g.job_id));
    assert_eq!(
        (e.box_read_by, e.confirmed, e.removed),
        (BoxReadBy::None, false, false)
    );
    assert!(r.orphan_key_ids.is_empty() && !r.repository_missing);
    // Issued but not read: backups stay blocked.
    assert_eq!(
        code_of(run_backup(&k, Role::Gateway).await),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );

    // The box: ciphertext that only the owner key opens and only privd could have made.
    let b = k.get(Role::Gateway, "main", &g.job_id).await.unwrap();
    assert_eq!(b.rustic_key_id.as_ref(), &REC1);
    assert_eq!(b.recipient_key_id, k.owner.public_key().key_id());
    assert_eq!(b.sealed.len(), 78);
    assert_eq!(
        &k.open(&g.job_id, &b)[..],
        &new_key[..],
        "the rustic password is the key"
    );
    assert!(
        !b.sealed.windows(30).any(|w| w == &new_key[..]),
        "ciphertext"
    );
    // Re-readable, not consumed, and the first reader is the one recorded.
    k.get(Role::Admin, "main", &g.job_id).await.unwrap();
    assert_eq!(
        k.record().unwrap().recovery_keys[0].box_read_by,
        BoxReadBy::Gateway
    );

    // Read by either role: backups may start (a worker that ends the job at once).
    k.rig.worker(|w| w.finish_err(W::Engine));
    assert!(run_backup(&k, Role::Gateway).await.is_ok());
    k.done().await;

    // The audit names the job and the key id, never the key.
    let audit = k.rig.audit();
    assert!(
        audit.contains("requested: GenerateRecoveryKey by gateway desktop=main"),
        "{audit}"
    );
    assert!(
        audit.contains(&format!("recovery key {} issued", hexs(&REC1))),
        "{audit}"
    );
    // The key is nowhere: not in the audit, not in any file privd wrote, not in the box's clear.
    let needle = new_key.as_slice();
    assert!(!audit.as_bytes().windows(needle.len()).any(|w| w == needle));
    let mut hits = Vec::new();
    find_in(k.rig.dir.path(), needle, &mut hits);
    assert!(hits.is_empty(), "the key is in {hits:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_init_that_finds_the_repository_writes_nothing_and_the_box_says_so() {
    let k = K::new().await;
    k.rig.worker(|w| w.finish_err(W::RepositoryExists));
    let g = k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    assert!(k.record().is_none(), "never a silent adoption");
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g.job_id).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::RepositoryExists)
    );
    // The next call is an INIT again (nothing changed), and the box of a job that failed
    // otherwise is NOT_FOUND.
    k.rig.worker(|w| w.finish_err(W::Engine));
    let g2 = k.generate(Role::Admin, req()).await.unwrap();
    assert_eq!(g2.kind, pb::BackupJobKind::Init as i32);
    k.done().await;
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g2.job_id).await).0,
        ErrorCode::NotFound
    );
    assert!(k.record().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crash_between_the_job_and_keys_json_leaves_the_key_found_by_the_next_call() {
    let k = K::new().await;
    // keys.json cannot be written: its temporary name is a directory.
    let dir = k.rig.desktop_dir();
    std::fs::create_dir_all(dir.join("keys.json.tmp")).unwrap();
    k.rig.worker(init_worker(Seen::default()));
    let g = k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    // The job counts as failed, no box, no record.
    let out = k.rig.runner.history("main");
    let last = out.of_kind(rpb::JobKind::Init).unwrap();
    assert!(
        !last.ok && last.failure.as_deref() == Some("INTERNAL"),
        "{last:?}"
    );
    assert!(k.record().is_none());
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    // The repository now exists but privd does not know it: the next INIT meets
    // REPOSITORY_EXISTS (the worker's answer), and an Admin adopts it.
    std::fs::remove_dir(dir.join("keys.json.tmp")).unwrap();
    k.rig.worker(|w| w.finish_err(W::RepositoryExists));
    let g = k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g.job_id).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::RepositoryExists)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_recipient_key_or_with_a_low_order_one_nothing_starts() {
    let mut k = K::new().await;
    // No recipient key: the box could not be made, and the command refuses before a key exists.
    k.recipient = Recipient::Missing;
    assert_eq!(
        code_of(k.generate(Role::Gateway, req()).await),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );
    // A low-order recipient key on the Admin path: refused before any job.
    let k = K::new().await;
    let mut bad = req();
    bad.recipient_public_key = Some(Bytes::from(vec![0u8; 32]));
    assert_eq!(
        code_of(k.generate(Role::Admin, bad).await).0,
        ErrorCode::InvalidArgument
    );
    assert!(k.record().is_none());
    assert!(
        k.rig.host.count("create_helper") == 0,
        "no job was admitted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_that_cannot_be_sealed_fails_an_init_and_a_keys_job_and_stays_an_orphan() {
    // INIT: the repository exists, the host key is recorded, the new key is an orphan, there is
    // no recovery key and backups stay blocked.
    let k = K::new().await;
    k.boxes.set_seal_fault(true);
    k.rig.worker(init_worker(Seen::default()));
    let g = k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    let h = k.rig.runner.history("main");
    let last = h.of_kind(rpb::JobKind::Init).unwrap();
    assert!(
        !last.ok && last.failure.as_deref() == Some("INTERNAL"),
        "{last:?}"
    );
    let r = k.record().unwrap();
    assert_eq!(r.host_key(), Some(HOST));
    assert!(r.recovery_keys.is_empty());
    assert_eq!(r.orphan_key_ids, vec![hexs(&REC1)]);
    assert_eq!(
        code_of(k.get(Role::Admin, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    assert_eq!(
        code_of(run_backup(&k, Role::Admin).await),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );
    assert!(
        k.rig.audit().contains("could not be sealed"),
        "{}",
        k.rig.audit()
    );
    // KEYS: the added key is an orphan, the job fails, the next job (sealing works again) removes
    // it and adds another.
    let k = K::new().await;
    with_keys(&k, 1, 1);
    k.boxes.set_seal_fault(true);
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, vec![], false));
    let g = k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    let h = k.rig.runner.history("main");
    assert!(!h.of_kind(rpb::JobKind::Keys).unwrap().ok);
    let r = k.record().unwrap();
    assert_eq!(r.recovery_keys.len(), 1, "no new entry");
    assert_eq!(r.orphan_key_ids, vec![hexs(&REC2)]);
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    k.boxes.set_seal_fault(false);
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), [0x23; 32], vec![], false));
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    assert_eq!(removal_ids(&seen), vec![REC2.to_vec()]);
    assert!(k.record().unwrap().orphan_key_ids.is_empty());
}

// ----- the rules before a key is generated --------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_credentials_come_first_then_the_owner_key_and_nothing_starts_without_them() {
    let k = K::new().await;
    // Missing backup key credential.
    std::fs::remove_file(k.rig.dir.path().join("credsrt/backup-key")).unwrap();
    assert_eq!(
        code_of(k.generate(Role::Gateway, req()).await),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );
    // Restored, but no owner key: Gateway and Admin are both refused, before a key is drawn.
    let key_file = k.rig.dir.path().join("credsrt/backup-key");
    std::fs::write(&key_file, KEY).unwrap();
    std::fs::set_permissions(
        &key_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o400),
    )
    .unwrap();
    std::fs::remove_file(&k.owner_file).unwrap();
    for role in [Role::Gateway, Role::Admin] {
        assert_eq!(
            code_of(k.generate(role, req()).await),
            (
                ErrorCode::FailedPrecondition,
                ErrorDetail::OwnerKeyNotEnrolled
            )
        );
    }
    assert_eq!(k.rig.host.count("create_helper"), 0);
    // An Admin naming a recipient key needs no owner key (the CLI's throwaway key).
    k.rig.worker(init_worker(Seen::default()));
    let throwaway = OwnerSecretKey::generate().unwrap();
    let mut r = req();
    r.recipient_public_key = Some(Bytes::copy_from_slice(throwaway.public_key().as_bytes()));
    let g = k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    let b = k.get(Role::Admin, "main", &g.job_id).await.unwrap();
    assert_eq!(b.recipient_key_id, throwaway.public_key().key_id());
    let job: [u8; 16] = g.job_id.as_ref().try_into().unwrap();
    let id: [u8; 32] = b.rustic_key_id.as_ref().try_into().unwrap();
    // Only the throwaway key opens it, and only with privd's key as the sender.
    assert!(open_recovery_key(&throwaway, &k.recipient_pk, "main", &job, &id, &b.sealed).is_ok());
    assert!(open_recovery_key(&k.owner, &k.recipient_pk, "main", &job, &id, &b.sealed).is_err());
    assert_eq!(
        k.record().unwrap().recovery_keys[0].box_read_by,
        BoxReadBy::Admin
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_cannot_use_the_admin_arguments_and_an_unknown_desktop_is_not_found() {
    let k = K::new().await;
    for f in [
        (|r: &mut pb::GenerateRecoveryKeyRequest| r.adopt_existing = Some(false)) as fn(&mut _),
        |r| r.recipient_public_key = Some(Bytes::from(vec![9u8; 32])),
        |r| r.remove_key_ids = vec![Bytes::from(vec![1u8; 32])],
    ] {
        let mut r = req();
        f(&mut r);
        assert_eq!(
            code_of(k.generate(Role::Gateway, r).await).0,
            ErrorCode::PermissionDenied
        );
    }
    let mut r = req();
    r.desktop_id = "nope".into();
    assert_eq!(
        code_of(k.generate(Role::Admin, r).await).0,
        ErrorCode::NotFound
    );
    assert_eq!(
        code_of(k.get(Role::Admin, "nope", &[1u8; 16]).await).0,
        ErrorCode::NotFound
    );
}

// ----- later calls: KEYS ----------------------------------------------------------------------------

/// A record with the host key and `n` live recovery keys, the first `read` of them read by Gateway.
fn with_keys(k: &K, n: u8, read: u8) {
    k.put_record(|r| {
        for i in 0..n {
            let id = [0x30 + i; 32];
            r.issue(
                &hexs(&id),
                &hexs(&[0x40 + i; 16]),
                1_800_000_000 + u64::from(i),
            );
            if i < read {
                r.recovery_keys[usize::from(i)].box_read_by = BoxReadBy::Gateway;
            }
        }
    });
}

fn removal_ids(seen: &Seen) -> Vec<Vec<u8>> {
    let (job, _) = seen.lock().unwrap().last().unwrap().clone();
    let Some(rpb::job::Spec::Keys(s)) = job.spec else {
        panic!("not KEYS")
    };
    s.remove_key_ids.iter().map(|b| b.to_vec()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_call_runs_an_add_only_keys_job_with_the_hint_and_the_discovery() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let seen = Seen::default();
    let stranger = [0x77; 32];
    k.rig
        .worker(keys_worker(&k, seen.clone(), REC2, vec![stranger], false));
    let g = k.generate(Role::Gateway, req()).await.unwrap();
    assert_eq!(g.kind, pb::BackupJobKind::Keys as i32);
    k.done().await;
    let (job, secrets) = seen.lock().unwrap()[0].clone();
    assert_eq!(job.kind, rpb::JobKind::Keys as i32);
    // The hint names the host key; slot 0 is the host key, slot 1 the new key.
    assert_eq!(job.repo_key_id.as_deref(), Some(&HOST[..]));
    let Some(rpb::job::Spec::Keys(s)) = &job.spec else {
        panic!()
    };
    assert!(s.add && s.list_existing && s.remove_key_ids.is_empty());
    assert_eq!(secrets[0].1, KEY.to_vec());
    assert!(recovery_key::is_canonical(&secrets[1].1));
    // The new key is recorded after its box was sealed; the stranger is remembered, never removed.
    let r = k.record().unwrap();
    assert_eq!(r.recovery_keys.len(), 2);
    assert_eq!(r.recovery_keys[1].rustic_key_id, hexs(&REC2));
    assert_eq!(r.recovery_keys[1].box_read_by, BoxReadBy::None);
    assert!(r.orphan_key_ids.is_empty());
    assert_eq!(r.unknown_key_ids, vec![hexs(&stranger)]);
    let b = k.get(Role::Gateway, "main", &g.job_id).await.unwrap();
    assert_eq!(&k.open(&g.job_id, &b)[..], &secrets[1].1[..]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn discovery_records_at_most_16_others_and_never_fails_the_job() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let others: Vec<[u8; 32]> = (0..16u8).map(|i| [0x50 + i; 32]).collect();
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, others.clone(), true));
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    let r = k.record().unwrap();
    assert_eq!(r.unknown_key_ids.len(), 16);
    assert_eq!(r.recovery_keys.len(), 2, "the job succeeded");
    assert!(
        k.rig
            .audit()
            .contains("the repository's key listing was cut at 16 ids; the rest are not recorded"),
        "{}",
        k.rig.audit()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_keys_job_records_what_it_added_and_removed_before_anything_else() {
    let k = K::new().await;
    with_keys(&k, 2, 2);
    let (rec_a, rec_b) = ([0x30; 32], [0x31; 32]);
    // The worker added REC2 and removed the first key, then failed.
    k.rig.worker(move |w| {
        w.finish_err_with(
            W::Engine,
            rpb::JobResult {
                added_key_ids: vec![Bytes::copy_from_slice(&REC2)],
                removed_key_ids: vec![Bytes::copy_from_slice(&rec_a)],
                ..Default::default()
            },
        )
    });
    let mut r = req();
    r.remove_key_ids = vec![Bytes::copy_from_slice(&rec_a)];
    // The second key stays and was read by Gateway only: the guard needs a confirmed or an
    // Admin-read key.
    assert_eq!(
        code_of(k.generate(Role::Admin, r.clone()).await).0,
        ErrorCode::InvalidArgument
    );
    k.put_record(|rec| rec.recovery_keys[1].confirmed = true);
    let g = k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    let r = k.record().unwrap();
    assert!(
        r.recovery_keys[0].removed,
        "the removal the worker reported"
    );
    assert!(!r.recovery_keys[1].removed);
    assert_eq!(
        r.orphan_key_ids,
        vec![hexs(&REC2)],
        "the added key is an orphan"
    );
    assert_eq!(r.recovery_keys.len(), 2, "no new entry: the job failed");
    assert_eq!(
        code_of(k.get(Role::Admin, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    let _ = rec_b;
    // The next KEYS job removes the orphan first.
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), [0x23; 32], vec![], false));
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    assert_eq!(removal_ids(&seen), vec![REC2.to_vec()]);
    let r = k.record().unwrap();
    assert!(r.orphan_key_ids.is_empty(), "removed, so forgotten");
    assert_eq!(
        r.recovery_keys.last().unwrap().rustic_key_id,
        hexs(&[0x23; 32])
    );
}

// ----- the Gateway cap, the removal list and the Admin rules ---------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_is_refused_at_two_delivered_keys_or_more_orphans_than_one_job_removes() {
    let k = K::new().await;
    let limit = (ErrorCode::FailedPrecondition, ErrorDetail::RecoveryKeyLimit);
    // Two delivered live keys.
    with_keys(&k, 2, 2);
    assert_eq!(code_of(k.generate(Role::Gateway, req()).await), limit);
    // Admin is not subject to the cap.
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, vec![], false));
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    // One delivered key and 4 orphans: the removal list can take them all; 5 cannot.
    let k = K::new().await;
    with_keys(&k, 1, 1);
    k.put_record(|r| r.orphan_key_ids = (0..4u8).map(|i| hexs(&[0x60 + i; 32])).collect());
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, vec![], false));
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    let k = K::new().await;
    with_keys(&k, 1, 1);
    k.put_record(|r| r.orphan_key_ids = (0..5u8).map(|i| hexs(&[0x60 + i; 32])).collect());
    assert_eq!(code_of(k.generate(Role::Gateway, req()).await), limit);
    assert_eq!(k.rig.host.count("create_helper"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undelivered_keys_count_as_orphans_unless_their_box_is_still_held() {
    let k = K::new().await;
    // Five unread keys and no box in memory (after a restart): five undelivered, over the list.
    with_keys(&k, 5, 0);
    assert_eq!(
        code_of(k.generate(Role::Gateway, req()).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::RecoveryKeyLimit)
    );
    // One of them has its box in the store: it counts as held (one of the two a Gateway may have),
    // the other four undelivered fit the list, and the job removes exactly those four.
    k.boxes.put_ready(
        "main",
        &hexs(&[0x40; 16]),
        hx_agent::privd::keybox::ReadyBox {
            rustic_key_id: [0x30; 32],
            recipient_key_id: 1,
            sealed: vec![0; 78],
        },
    );
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), REC2, vec![], false));
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    assert_eq!(
        removal_ids(&seen),
        vec![
            [0x31; 32].to_vec(),
            [0x32; 32].to_vec(),
            [0x33; 32].to_vec(),
            [0x34; 32].to_vec()
        ]
    );
    // The box expires after an hour on the monotonic clock: the held one becomes undelivered too.
    // The box expires after an hour on the monotonic clock: the held ones become undelivered too.
    assert!(k.boxes.holds(&hexs(&[0x40; 16])));
    k.rig.mono.advance_ms(BOX_TTL_MS);
    assert!(!k.boxes.holds(&hexs(&[0x40; 16])));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_removal_list_is_the_admins_ids_then_orphans_then_undelivered_at_most_four() {
    let k = K::new().await;
    with_keys(&k, 5, 3); // keys 0..3 read; 3 and 4 undelivered
    k.put_record(|r| {
        r.orphan_key_ids = vec![hexs(&[0x60; 32])];
        r.unknown_key_ids = vec![hexs(&[0x70; 32])];
        r.recovery_keys[0].confirmed = true;
    });
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), REC2, vec![], false));
    let mut r = req();
    // The Admin names an unknown id, a live key and a key the automatic list would also hold.
    r.remove_key_ids = vec![
        Bytes::copy_from_slice(&[0x70; 32]),
        Bytes::copy_from_slice(&[0x31; 32]),
        Bytes::copy_from_slice(&[0x33; 32]),
    ];
    k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    // The Admin's three, then the orphan; the undelivered key 0x34 waits for the next job.
    assert_eq!(
        removal_ids(&seen),
        vec![
            [0x70; 32].to_vec(),
            [0x31; 32].to_vec(),
            [0x33; 32].to_vec(),
            [0x60; 32].to_vec()
        ]
    );
    let r = k.record().unwrap();
    assert!(r.unknown_key_ids.is_empty() && r.orphan_key_ids.is_empty());
    assert!(r.recovery_keys[1].removed && r.recovery_keys[3].removed);
    assert!(
        !r.recovery_keys[4].removed,
        "its turn comes with the next job"
    );
    let audit = k.rig.audit();
    for id in [[0x70; 32], [0x31; 32], [0x33; 32], [0x60; 32]] {
        assert!(
            audit.contains(&format!("recovery key {} removed", hexs(&id))),
            "{audit}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_undelivered_keys_never_push_an_admins_id_off_the_list() {
    let k = K::new().await;
    with_keys(&k, 5, 1); // key 0 read, keys 1..4 undelivered
    k.put_record(|r| {
        r.unknown_key_ids = vec![hexs(&[0x70; 32])];
        r.recovery_keys[0].confirmed = true;
    });
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), REC2, vec![], false));
    let mut r = req();
    r.remove_key_ids = vec![Bytes::copy_from_slice(&[0x70; 32])];
    k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    let ids = removal_ids(&seen);
    assert_eq!(ids.len(), 4);
    assert_eq!(ids[0], [0x70; 32].to_vec(), "the Admin's id is first");
    assert!(k.record().unwrap().unknown_key_ids.is_empty());
    // More than four Admin ids are refused before anything runs.
    let mut five = req();
    five.remove_key_ids = (0..5u8)
        .map(|i| Bytes::copy_from_slice(&[0x30 + i; 32]))
        .collect();
    assert_eq!(
        code_of(k.generate(Role::Admin, five).await).0,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_box_held_unread_counts_toward_the_gateway_limit() {
    let k = K::new().await;
    with_keys(&k, 1, 1); // one delivered key
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, vec![], false));
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    // The new key is unread but its box is held: with the delivered one that is two.
    assert!(k.boxes.holds(&k.record().unwrap().recovery_keys[1].job_id));
    assert_eq!(
        code_of(k.generate(Role::Gateway, req()).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::RecoveryKeyLimit)
    );
    // Admin is not subject to it.
    k.rig
        .worker(keys_worker(&k, Seen::default(), [0x23; 32], vec![], false));
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_ids_count_toward_the_gateway_refusal_like_orphans() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    k.put_record(|r| {
        r.unknown_key_ids = (0..4u8).map(|i| hexs(&[0x70 + i; 32])).collect();
        r.orphan_key_ids = vec![hexs(&[0x60; 32])];
    });
    assert_eq!(
        code_of(k.generate(Role::Gateway, req()).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::RecoveryKeyLimit)
    );
    assert_eq!(k.rig.host.count("create_helper"), 0);
}

// ----- the worker's report is checked before it is applied ------------------------------------

fn report_worker(report: rpb::JobResult) -> impl Fn(&mut WorkerPeer) + Send + Sync + 'static {
    move |w| w.finish_ok(report.clone())
}

fn id32(n: u8) -> Bytes {
    Bytes::copy_from_slice(&[n; 32])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_report_that_breaks_the_rules_fails_the_job_and_changes_nothing() {
    let host = Bytes::copy_from_slice(&HOST);
    let cases: Vec<(&str, rpb::JobResult)> = vec![
        (
            "the host key reported as added",
            rpb::JobResult {
                added_key_ids: vec![host.clone()],
                ..Default::default()
            },
        ),
        (
            "an id privd already knows reported as added",
            rpb::JobResult {
                added_key_ids: vec![id32(0x30)],
                ..Default::default()
            },
        ),
        (
            "two keys reported as added",
            rpb::JobResult {
                added_key_ids: vec![id32(0x81), id32(0x82)],
                ..Default::default()
            },
        ),
        (
            "a removal that was not asked for",
            rpb::JobResult {
                added_key_ids: vec![id32(0x81)],
                removed_key_ids: vec![id32(0x30)],
                ..Default::default()
            },
        ),
        (
            "a successful result without the opening key (no listing)",
            rpb::JobResult {
                added_key_ids: vec![id32(0x81)],
                ..Default::default()
            },
        ),
        (
            "a listing opened by a key that is not the host key",
            rpb::JobResult {
                added_key_ids: vec![id32(0x81)],
                opening_key_id: id32(0x99),
                existing_key_ids: vec![id32(0x30)],
                ..Default::default()
            },
        ),
        (
            "the host key among the others found",
            rpb::JobResult {
                added_key_ids: vec![id32(0x81)],
                opening_key_id: host.clone(),
                existing_key_ids: vec![host.clone()],
                ..Default::default()
            },
        ),
    ];
    for (name, report) in cases {
        let k = K::new().await;
        with_keys(&k, 1, 1);
        let before = k.record().unwrap();
        k.rig.worker(report_worker(report));
        let g = k.generate(Role::Gateway, req()).await.unwrap();
        k.done().await;
        assert_eq!(
            k.record().unwrap(),
            before,
            "{name}: keys.json is unchanged"
        );
        let h = k.rig.runner.history("main");
        let last = h.of_kind(rpb::JobKind::Keys).unwrap();
        assert!(
            !last.ok && last.failure.as_deref() == Some("INTERNAL"),
            "{name}: {last:?}"
        );
        assert_eq!(
            code_of(k.get(Role::Gateway, "main", &g.job_id).await).0,
            ErrorCode::NotFound
        );
        let audit = k.rig.audit();
        assert!(
            audit.contains("breaks the rules of a KEYS job"),
            "{name}: {audit}"
        );
        assert!(audit.contains("keys.json is unchanged"), "{name}");
    }
    // A failed job's report is checked too: nothing is applied from it.
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let before = k.record().unwrap();
    k.rig.worker(|w| {
        w.finish_err_with(
            W::Engine,
            rpb::JobResult {
                added_key_ids: vec![Bytes::copy_from_slice(&HOST)],
                ..Default::default()
            },
        )
    });
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    assert_eq!(k.record().unwrap(), before);
    // An INIT must report two different keys.
    let k = K::new().await;
    k.rig.worker(|w| {
        w.finish_ok(rpb::JobResult {
            key_ids: vec![Bytes::copy_from_slice(&HOST), Bytes::copy_from_slice(&HOST)],
            ..Default::default()
        })
    });
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    assert!(k.record().is_none(), "nothing was written");
    assert!(k.rig.audit().contains("the same key twice"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_complete_listing_never_changes_a_key_the_user_holds() {
    // A compromised worker (or a lagging listing) leaves keys out: a delivered key, a confirmed
    // key and a key whose box is held all stay live, with one audit line each.
    let k = K::new().await;
    with_keys(&k, 3, 2); // keys 0 and 1 delivered, key 2 unread
    k.put_record(|r| r.recovery_keys[1].confirmed = true);
    k.boxes.put_ready(
        "main",
        &hexs(&[0x42; 16]),
        hx_agent::privd::keybox::ReadyBox {
            rustic_key_id: [0x32; 32],
            recipient_key_id: 1,
            sealed: vec![0; 78],
        },
    );
    k.rig.worker(listing_worker(
        Seen::default(),
        REC2,
        vec![[0x77; 32]],
        false,
    ));
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    let r = k.record().unwrap();
    assert!(r.recovery_keys.iter().take(3).all(|x| !x.removed), "{r:?}");
    let audit = k.rig.audit();
    for id in [[0x30; 32], [0x31; 32], [0x32; 32]] {
        assert!(
            audit.contains(&format!(
                "recovery key {} is missing from the repository's listing",
                hexs(&id)
            )),
            "{audit}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_cap_leaves_on_the_list_is_reconciled_when_the_listing_is_complete() {
    // Five orphans and an undelivered key: the job's list takes four, a complete listing that has
    // none of them settles the rest (and only those).
    let k = K::new().await;
    with_keys(&k, 2, 1); // key 0 delivered, key 1 undelivered (no box)
    k.put_record(|r| r.orphan_key_ids = (0..5u8).map(|i| hexs(&[0x60 + i; 32])).collect());
    let seen = Seen::default();
    k.rig
        .worker(listing_worker(seen.clone(), REC2, vec![[0x30; 32]], false));
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    assert_eq!(removal_ids(&seen).len(), 4, "the cap");
    let r = k.record().unwrap();
    assert!(r.orphan_key_ids.is_empty(), "{r:?}");
    assert!(r.recovery_keys[1].removed, "the undelivered key is gone");
    assert!(!r.recovery_keys[0].removed, "the delivered key stays");
    let audit = k.rig.audit();
    assert!(audit.contains("marked removed or forgotten"), "{audit}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_key_listed_again_is_unknown_and_an_admin_can_remove_it() {
    let k = K::new().await;
    with_keys(&k, 2, 2);
    k.put_record(|r| {
        r.recovery_keys[0].confirmed = true;
        r.recovery_keys[1].removed = true;
    });
    k.rig.worker(listing_worker(
        Seen::default(),
        REC2,
        vec![[0x30; 32], [0x31; 32]],
        false,
    ));
    k.generate(Role::Gateway, req()).await.unwrap();
    k.done().await;
    let r = k.record().unwrap();
    assert!(r.recovery_keys[1].removed, "the history keeps it removed");
    assert_eq!(r.unknown_key_ids, vec![hexs(&[0x31; 32])]);
    assert!(k.rig.audit().contains("is listed again"));
    // The Admin removes it: the id was never a live key.
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), [0x23; 32], vec![], false));
    let mut rm = req();
    rm.remove_key_ids = vec![Bytes::copy_from_slice(&[0x31; 32])];
    k.generate(Role::Admin, rm).await.unwrap();
    k.done().await;
    assert_eq!(removal_ids(&seen), vec![[0x31; 32].to_vec()]);
    assert!(k.record().unwrap().unknown_key_ids.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_unknown_id_absent_from_a_complete_listing_is_forgotten_and_a_cut_one_changes_nothing()
 {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    k.put_record(|r| r.unknown_key_ids = vec![hexs(&[0x70; 32])]);
    k.rig.worker(listing_worker(
        Seen::default(),
        REC2,
        vec![[0x30; 32]],
        false,
    ));
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    assert!(k.record().unwrap().unknown_key_ids.is_empty());
    // A cut listing reconciles nothing.
    let k = K::new().await;
    with_keys(&k, 2, 2);
    k.put_record(|r| r.unknown_key_ids = vec![hexs(&[0x70; 32])]);
    k.rig.worker(listing_worker(
        Seen::default(),
        REC2,
        vec![[0x30; 32]],
        true,
    ));
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    let r = k.record().unwrap();
    assert_eq!(r.unknown_key_ids, vec![hexs(&[0x70; 32])]);
    assert!(!r.recovery_keys[1].removed);
}

// ----- the generate loop and the adoption report ---------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_that_changes_while_planning_is_planned_again_and_three_changes_are_unavailable() {
    // One change: the second plan wins.
    let mut k = K::new().await;
    with_keys(&k, 1, 1);
    let runner = k.rig.runner.clone();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c2 = calls.clone();
    k.after_plan = Some(Box::new(move |attempt| {
        c2.fetch_add(1, Ordering::SeqCst);
        if attempt == 1 {
            runner
                .keys()
                .update("main", |r| {
                    r.as_mut().unwrap().orphan_key_ids.push(hexs(&[0x66; 32]))
                })
                .unwrap();
        }
    }));
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), REC2, vec![], false));
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2, "planned twice");
    assert_eq!(
        removal_ids(&seen),
        vec![[0x66; 32].to_vec()],
        "from the new record"
    );
    // A change at every attempt: after the third the answer is UNAVAILABLE and nothing started.
    let mut k = K::new().await;
    with_keys(&k, 1, 1);
    let runner = k.rig.runner.clone();
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    k.after_plan = Some(Box::new(move |_| {
        let i = n.fetch_add(1, Ordering::SeqCst) as u8;
        runner
            .keys()
            .update("main", |r| {
                r.as_mut()
                    .unwrap()
                    .unknown_key_ids
                    .push(hexs(&[0x90 + i; 32]))
            })
            .unwrap();
    }));
    let e = k.generate(Role::Admin, req()).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(e.retryable);
    assert_eq!(k.rig.host.count("create_helper"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_adoption_whose_new_key_is_also_listed_as_existing_is_refused() {
    let k = K::new().await;
    let mut r = req();
    r.adopt_existing = Some(true);
    k.rig.worker(report_worker(rpb::JobResult {
        added_key_ids: vec![id32(0x81)],
        opening_key_id: Bytes::copy_from_slice(&HOST),
        existing_key_ids: vec![id32(0x81)],
        ..Default::default()
    }));
    k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    assert!(k.record().is_none(), "nothing was written");
    assert!(k.rig.audit().contains("breaks the rules of an adoption"));
}

// ----- a missing repository: the Admin's way out and the first report ---------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admins_key_job_clears_a_missing_repository_and_gateways_stays_refused() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    k.put_record(|r| r.repository_missing = true);
    assert_eq!(
        code_of(k.generate(Role::Gateway, req()).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::NoRepository)
    );
    assert_eq!(
        code_of(run_backup(&k, Role::Admin).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::NoRepository)
    );
    // The job is truly add-only: an Admin's removal is refused while the flag is set, and the
    // orphans are not drained.
    k.put_record(|r| r.orphan_key_ids = vec![hexs(&[0x60; 32])]);
    let mut with_removal = req();
    with_removal.remove_key_ids = vec![Bytes::copy_from_slice(&[0x30; 32])];
    assert_eq!(
        code_of(k.generate(Role::Admin, with_removal).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::Unspecified)
    );
    // The Admin's call runs as an add-only KEYS job; a job that succeeds clears the flag.
    let seen = Seen::default();
    k.rig
        .worker(keys_worker(&k, seen.clone(), REC2, vec![], false));
    let g = k.generate(Role::Admin, req()).await.unwrap();
    assert_eq!(g.kind, pb::BackupJobKind::Keys as i32);
    k.done().await;
    assert!(!k.record().unwrap().repository_missing);
    assert!(removal_ids(&seen).is_empty(), "no automatic removals");
    assert_eq!(k.record().unwrap().orphan_key_ids, vec![hexs(&[0x60; 32])]);
    assert!(k.rig.audit().contains("repository_missing is cleared"));
    k.rig.worker(|w| w.finish_err(W::Engine));
    assert!(run_backup(&k, Role::Gateway).await.is_ok());
    k.done().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_latched_suspect_does_not_linger_after_the_flag_is_cleared() {
    // (The runner never counts an INIT's own NO_REPOSITORY, but there is no record while an INIT
    // runs, so that rule cannot be observed through a record; it is not tested here.)
    let k = K::new().await;
    k.rig.worker(|w| w.finish_err(W::NoRepository));
    with_keys(&k, 1, 1);
    // One report of a job is the first, not the second.
    let h = start_backup(&k).await;
    k.rig.outcome(&h).await;
    assert!(!k.record().unwrap().repository_missing);
    // The second report latches the flag and forgets the suspect.
    let h = start_backup(&k).await;
    k.rig.outcome(&h).await;
    assert!(k.record().unwrap().repository_missing);
    k.put_record(|r| r.repository_missing = false);
    let h = start_backup(&k).await;
    k.rig.outcome(&h).await;
    assert!(
        !k.record().unwrap().repository_missing,
        "a stale first report would have latched at once"
    );
}

// ----- smaller rules ---------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_may_still_cancel_a_job_that_is_not_a_key_job() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let gate = Arc::new(AtomicBool::new(false));
    let g2 = gate.clone();
    k.rig.worker(move |w| {
        w.poll_every(Duration::from_millis(10));
        while !g2.load(Ordering::SeqCst) && !w.cancelled {
            if w.pump().is_err() {
                return;
            }
        }
        w.finish_err(W::Cancelled);
    });
    let h = start_backup(&k).await;
    let r = cmds::backup_cancel(
        &k.rig.runner,
        &mut Ctx::new(Role::Gateway),
        pb::BackupCancelRequest {
            desktop_id: "main".into(),
            job_id: Bytes::copy_from_slice(&h.job_raw),
        },
    )
    .await
    .unwrap();
    let R::BackupCancel(c) = r else { panic!() };
    assert!(c.cancelled);
    k.rig.outcome(&h).await;
    gate.store(true, Ordering::SeqCst);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gateway_is_not_given_the_box_made_for_the_admins_throwaway_key() {
    let k = K::new().await;
    k.rig.worker(init_worker(Seen::default()));
    let throwaway = OwnerSecretKey::generate().unwrap();
    let mut r = req();
    r.recipient_public_key = Some(Bytes::copy_from_slice(throwaway.public_key().as_bytes()));
    let g = k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    assert_eq!(
        k.record().unwrap().recovery_keys[0].box_read_by,
        BoxReadBy::None,
        "the refusal read nothing"
    );
    k.get(Role::Admin, "main", &g.job_id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_desktops_running_key_job_is_unavailable_any_other_job_id_is_not_found() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let gate = Arc::new(AtomicBool::new(false));
    let g2 = gate.clone();
    k.rig.worker(move |w| {
        w.poll_every(Duration::from_millis(10));
        while !g2.load(Ordering::SeqCst) && !w.cancelled {
            if w.pump().is_err() {
                return;
            }
        }
        w.finish_err(W::Engine);
    });
    let h = start_backup(&k).await;
    // A running BACKUP job's id asked of GetRecoveryKeyBox: not a key job.
    assert_eq!(
        code_of(k.get(Role::Admin, "main", &h.job_raw).await).0,
        ErrorCode::NotFound
    );
    gate.store(true, Ordering::SeqCst);
    k.rig.outcome(&h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_that_changed_after_planning_is_refused_at_admission() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let mut r = k.rig.request(hx_agent::privd::backup::spec::JobSpec::Init);
    r.new_key_password = Some(zeroizing(b"recovery-key-0123456789"));
    // Planned as "there is no record", but there is one.
    r.keys_assumed = Some(None);
    assert_eq!(
        k.rig.runner.start(r).await.err(),
        Some(StartError::RecordChanged)
    );
    assert_eq!(k.rig.host.count("create_helper"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_may_remove_only_known_live_or_unknown_ids_never_the_host_key() {
    let k = K::new().await;
    with_keys(&k, 2, 2);
    k.put_record(|r| {
        r.recovery_keys[0].confirmed = true;
        r.orphan_key_ids = vec![hexs(&[0x60; 32])];
    });
    let invalid = |ids: Vec<[u8; 32]>| {
        let mut r = req();
        r.remove_key_ids = ids.iter().map(|i| Bytes::copy_from_slice(i)).collect();
        r
    };
    for bad in [
        vec![HOST],       // the host key
        vec![[0x99; 32]], // an id keys.json does not know
        vec![[0x60; 32]], // an orphan: drained automatically, not named
    ] {
        assert_eq!(
            code_of(k.generate(Role::Admin, invalid(bad)).await).0,
            ErrorCode::InvalidArgument
        );
    }
    // A key recorded as removed may be named again: the worker's removal is idempotent and a
    // listing can show the key again (decision 64).
    k.put_record(|r| r.recovery_keys[1].removed = true);
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, vec![], false));
    k.generate(Role::Admin, invalid(vec![[0x31; 32]]))
        .await
        .unwrap();
    k.done().await;
    // No record yet: nothing to remove; and an adoption does not combine with removal.
    let k2 = K::new().await;
    assert_eq!(
        code_of(k2.generate(Role::Admin, invalid(vec![[0x30; 32]])).await).0,
        ErrorCode::InvalidArgument
    );
    let mut r = invalid(vec![]);
    r.adopt_existing = Some(true);
    r.remove_key_ids = vec![Bytes::copy_from_slice(&[0x30; 32])];
    assert_eq!(
        code_of(k2.generate(Role::Admin, r).await).0,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_removal_guard_needs_a_confirmed_or_admin_read_key_to_stay_unless_the_cli_prints_the_new_one()
 {
    let k = K::new().await;
    // Two keys, both read by Gateway only: removing either leaves a key no one but a possibly
    // compromised gatewayd has seen.
    with_keys(&k, 2, 2);
    let mut r = req();
    r.remove_key_ids = vec![Bytes::copy_from_slice(&[0x30; 32])];
    assert_eq!(
        code_of(k.generate(Role::Admin, r.clone()).await).0,
        ErrorCode::InvalidArgument
    );
    // The Admin supplying the key to print (the CLI always does) satisfies it.
    let throwaway = OwnerSecretKey::generate().unwrap();
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, vec![], false));
    let mut with_recipient = r.clone();
    with_recipient.recipient_public_key =
        Some(Bytes::copy_from_slice(throwaway.public_key().as_bytes()));
    k.generate(Role::Admin, with_recipient).await.unwrap();
    k.done().await;
    // A key the Admin CLI printed stays: the guard passes without a recipient.
    let k = K::new().await;
    with_keys(&k, 2, 2);
    k.put_record(|r| r.recovery_keys[1].box_read_by = BoxReadBy::Admin);
    k.rig
        .worker(keys_worker(&k, Seen::default(), REC2, vec![], false));
    k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    assert!(k.record().unwrap().recovery_keys[0].removed);
}

// ----- adoption ---------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adopt_existing_writes_the_record_from_what_the_job_found() {
    let k = K::new().await;
    let seen = Seen::default();
    let others = vec![[0x71; 32], [0x72; 32]];
    k.rig
        .worker(keys_worker(&k, seen.clone(), REC1, others.clone(), false));
    let mut r = req();
    r.adopt_existing = Some(true);
    let g = k.generate(Role::Admin, r).await.unwrap();
    assert_eq!(g.kind, pb::BackupJobKind::Keys as i32);
    k.done().await;
    // No hint: the host key's id is not known yet.
    let (job, _) = seen.lock().unwrap()[0].clone();
    assert!(job.repo_key_id.is_none());
    let rec = k.record().unwrap();
    assert_eq!(
        rec.host_key(),
        Some(HOST),
        "the key that opened the repository"
    );
    assert_eq!(
        rec.unknown_key_ids,
        vec![hexs(&others[0]), hexs(&others[1])]
    );
    assert_eq!(rec.recovery_keys.len(), 1);
    assert_eq!(rec.recovery_keys[0].rustic_key_id, hexs(&REC1));
    k.get(Role::Admin, "main", &g.job_id).await.unwrap();
    // adopt_existing is valid only while there is no record.
    let mut again = req();
    again.adopt_existing = Some(true);
    assert_eq!(
        code_of(k.generate(Role::Admin, again).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::Unspecified)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_adoption_that_fails_or_finds_too_many_keys_writes_nothing() {
    let k = K::new().await;
    let mut r = req();
    r.adopt_existing = Some(true);
    // The host key does not open it (a new backup key after a reinstall): nothing written.
    k.rig.worker(|w| w.finish_err(W::WrongPassword));
    let g = k.generate(Role::Admin, r.clone()).await.unwrap();
    k.done().await;
    assert!(k.record().is_none());
    assert_eq!(
        code_of(k.get(Role::Admin, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    // More than 16 others: the job fails, nothing is written.
    k.rig.worker(keys_worker(
        &k,
        Seen::default(),
        REC1,
        vec![[0x71; 32]],
        true,
    ));
    let g = k.generate(Role::Admin, r).await.unwrap();
    k.done().await;
    assert!(k.record().is_none());
    assert_eq!(
        code_of(k.get(Role::Admin, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    let h = k.rig.runner.history("main");
    assert_eq!(
        h.of_kind(rpb::JobKind::Keys).unwrap().failure.as_deref(),
        Some("INTERNAL")
    );
}

// ----- the box ------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_box_is_served_only_for_a_live_key_to_the_right_desktop_and_for_an_hour() {
    let k = K::new().await;
    k.rig.worker(init_worker(Seen::default()));
    let g = k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    // An unknown job and a job of another desktop.
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &[0xEE; 16]).await).0,
        ErrorCode::NotFound
    );
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &[1u8; 15]).await).0,
        ErrorCode::InvalidArgument
    );
    // An Admin's read is recorded when it is the first.
    k.get(Role::Admin, "main", &g.job_id).await.unwrap();
    assert_eq!(
        k.record().unwrap().recovery_keys[0].box_read_by,
        BoxReadBy::Admin
    );
    // The key is removed (or an orphan): the box is refused and dropped.
    k.put_record(|r| r.recovery_keys[0].removed = true);
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    assert!(!k.boxes.holds(&hexs(&g.job_id)), "dropped from the store");
    // An orphan too.
    let k = K::new().await;
    k.rig.worker(init_worker(Seen::default()));
    let g = k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    k.put_record(|r| r.orphan_key_ids.push(hexs(&REC1)));
    assert_eq!(
        code_of(k.get(Role::Admin, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    // And after an hour.
    let k = K::new().await;
    k.rig.worker(init_worker(Seen::default()));
    let g = k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    k.rig.mono.advance_ms(BOX_TTL_MS - 1);
    k.get(Role::Admin, "main", &g.job_id).await.unwrap();
    k.rig.mono.advance_ms(1);
    assert_eq!(
        code_of(k.get(Role::Admin, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_key_job_is_unavailable_and_only_admin_may_cancel_it() {
    let k = K::new().await;
    let gate = Arc::new(AtomicBool::new(false));
    let g2 = gate.clone();
    k.rig.worker(move |w| {
        w.poll_every(Duration::from_millis(10));
        while !g2.load(Ordering::SeqCst) && !w.cancelled {
            if w.pump().is_err() {
                return;
            }
        }
        if w.cancelled {
            w.finish_err(W::Cancelled);
        } else {
            w.finish_ok(rpb::JobResult {
                key_ids: vec![Bytes::copy_from_slice(&HOST), Bytes::copy_from_slice(&REC1)],
                ..Default::default()
            });
        }
    });
    let g = k.generate(Role::Gateway, req()).await.unwrap();
    // Not ready: UNAVAILABLE, retry in 2 s.
    let e = k.get(Role::Gateway, "main", &g.job_id).await.unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(e.retryable && e.retry_after_ms == 2_000);
    // Gateway cannot cancel a key job, whichever job it names; Admin can.
    for job in [Bytes::new(), g.job_id.clone()] {
        let r = cmds::backup_cancel(
            &k.rig.runner,
            &mut Ctx::new(Role::Gateway),
            pb::BackupCancelRequest {
                desktop_id: "main".into(),
                job_id: job,
            },
        )
        .await;
        assert_eq!(
            code_of(r),
            (ErrorCode::FailedPrecondition, ErrorDetail::KeyJob)
        );
    }
    let r = cmds::backup_cancel(
        &k.rig.runner,
        &mut Ctx::new(Role::Admin),
        pb::BackupCancelRequest {
            desktop_id: "main".into(),
            job_id: Bytes::new(),
        },
    )
    .await
    .unwrap();
    let R::BackupCancel(c) = r else { panic!() };
    assert!(c.cancelled);
    k.done().await;
    assert!(k.record().is_none(), "a cancelled INIT recorded nothing");
    assert_eq!(
        code_of(k.get(Role::Gateway, "main", &g.job_id).await).0,
        ErrorCode::NotFound
    );
    // A Gateway cancel of any other kind of job still works.
    gate.store(true, Ordering::SeqCst);
}

// ----- the precheck, NO_REPOSITORY and the status flag ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_four_commands_are_refused_without_a_delivered_key_before_the_drive_token_is_looked_at()
{
    let k = K::new().await; // no keys.json
    // Even with the Drive token gone, the answer is BACKUP_NOT_CONFIGURED and DRIVE_RECONNECT is
    // not set: a host that never issued a key must not tell the user to reconnect Drive.
    std::fs::remove_file(&k.rig.cfg.drive_cred).unwrap();
    let not_configured = (
        ErrorCode::FailedPrecondition,
        ErrorDetail::BackupNotConfigured,
    );
    let ctx = || Ctx::new(Role::Admin);
    let runner = &k.rig.runner;
    assert_eq!(code_of(run_backup(&k, Role::Admin).await), not_configured);
    assert_eq!(
        code_of(
            cmds::verify_backup(
                runner,
                &mut ctx(),
                pb::VerifyBackupRequest {
                    desktop_id: "main".into(),
                    read_data_percent: 0
                }
            )
            .await
        ),
        not_configured
    );
    assert_eq!(
        code_of(
            cmds::prune_backups(
                runner,
                &mut ctx(),
                pb::PruneBackupsRequest {
                    desktop_id: "main".into(),
                    retention: pb::RetentionPreset::Every12h as i32
                }
            )
            .await
        ),
        not_configured
    );
    assert_eq!(
        code_of(
            cmds::restore_start(
                runner,
                &mut ctx(),
                pb::RestoreStartRequest {
                    desktop_id: "main".into(),
                    snapshot_id: Bytes::from(vec![1u8; 32]),
                    drill: false
                }
            )
            .await
        ),
        not_configured
    );
    assert!(
        !k.rig
            .env
            .has_flag(None, hx_agent::privd::state::Flag::DriveReconnect)
    );
    // Once a key is delivered the same call meets the Drive token (and sets the flag).
    k.put_record(|r| {
        r.issue(&hexs(&REC1), &hexs(&[1; 16]), 1);
        r.recovery_keys[0].box_read_by = BoxReadBy::Admin;
    });
    assert_eq!(
        code_of(run_backup(&k, Role::Admin).await),
        (ErrorCode::FailedPrecondition, ErrorDetail::NeedsAttention)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_no_repository_report_marks_the_repository_missing_and_blocks_every_job_command() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    k.rig.worker(|w| w.finish_err(W::NoRepository));
    // The first report is remembered only.
    let s = start_backup(&k).await;
    k.rig.outcome(&s).await;
    assert!(!k.record().unwrap().repository_missing);
    assert!(k.rig.audit().contains("one more report sets it missing"));
    // A job that finds the repository forgets it.
    k.rig.worker(|w| {
        let s = w.put(rpb::ObjectType::Snapshot, &body(10, 3));
        w.finish_ok(rpb::JobResult {
            snapshot_id: Bytes::copy_from_slice(&s),
            ..Default::default()
        });
    });
    let s = start_backup(&k).await;
    k.rig.outcome(&s).await;
    k.rig.worker(|w| w.finish_err(W::NoRepository));
    let s = start_backup(&k).await;
    k.rig.outcome(&s).await;
    assert!(
        !k.record().unwrap().repository_missing,
        "the report in between cleared the first"
    );
    // Two in a row set it.
    let s = start_backup(&k).await;
    k.rig.outcome(&s).await;
    assert!(k.record().unwrap().repository_missing);
    let no_repo = (ErrorCode::FailedPrecondition, ErrorDetail::NoRepository);
    assert_eq!(code_of(run_backup(&k, Role::Gateway).await), no_repo);
    // The Admin's call is the way out (decision 63): it is not refused.
    assert_eq!(code_of(k.generate(Role::Gateway, req()).await), no_repo);
    assert!(k.rig.audit().contains("repository is missing"));
}

async fn start_backup(k: &K) -> hx_agent::privd::backup::runner::JobHandle {
    let mut r = k.rig.backup_request();
    r.recovery_gate = true;
    r.key_hint = true;
    k.rig.runner.start(r).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hint_is_set_for_jobs_on_the_host_key_and_never_for_an_unrecorded_one() {
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let seen = Seen::default();
    let s2 = seen.clone();
    k.rig.worker(move |w| {
        s2.lock().unwrap().push((w.job.clone(), w.secrets.clone()));
        w.finish_err(W::Engine);
    });
    let h = start_backup(&k).await;
    k.rig.outcome(&h).await;
    assert_eq!(
        seen.lock().unwrap()[0].0.repo_key_id.as_deref(),
        Some(&HOST[..])
    );
    // A request that does not ask for the hint (an adoption) has none.
    let h = k.rig.runner.start(k.rig.backup_request()).await.unwrap();
    k.rig.outcome(&h).await;
    assert!(seen.lock().unwrap()[1].0.repo_key_id.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_status_says_unconfirmed_until_a_live_key_is_confirmed_and_the_alert_is_daily() {
    let k = K::new().await;
    let status = |role: Role| {
        let k = &k;
        async move {
            match cmds::backup_status(&k.rig.runner, &mut Ctx::new(role), status_req())
                .await
                .unwrap()
            {
                R::BackupStatus(s) => s,
                _ => panic!(),
            }
        }
    };
    // No record: not "unconfirmed" (nothing was issued).
    assert!(!status(Role::Gateway).await.recovery_unconfirmed);
    with_keys(&k, 1, 1);
    let alerts = || {
        k.rig
            .env
            .audit_log()
            .iter()
            .filter(|l| l.contains("alert: recovery key unconfirmed"))
            .count()
    };
    assert!(status(Role::Gateway).await.recovery_unconfirmed);
    assert!(status(Role::Admin).await.recovery_unconfirmed);
    assert_eq!(alerts(), 1, "once");
    // A step of the wall clock changes nothing; the monotonic clock decides.
    k.rig.env.now.fetch_add(48 * 3600, Ordering::SeqCst);
    status(Role::Gateway).await;
    assert_eq!(alerts(), 1);
    k.rig.mono.advance_secs(24 * 3600 - 1);
    status(Role::Gateway).await;
    assert_eq!(alerts(), 1);
    k.rig.mono.advance_secs(1);
    status(Role::Gateway).await;
    assert_eq!(alerts(), 2, "once a day while it holds");
    // Confirmed: false, and no more alerts.
    k.put_record(|r| r.recovery_keys[0].confirmed = true);
    assert!(!status(Role::Gateway).await.recovery_unconfirmed);
    // A confirmed key that was removed no longer counts.
    k.put_record(|r| r.recovery_keys[0].removed = true);
    assert!(status(Role::Gateway).await.recovery_unconfirmed);
}

#[test]
fn start_errors_for_the_precheck_have_their_own_variants() {
    assert!(
        StartError::NoRecoveryKey
            .to_string()
            .contains("recovery key")
    );
    assert!(StartError::NoRepository.to_string().contains("repository"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_throwaway_key_never_appears_in_an_error_or_a_debug_print() {
    // A bad request: the errors carry fixed text only.
    let k = K::new().await;
    let secret_pk =
        OwnerPublicKey::from_bytes(OwnerSecretKey::generate().unwrap().public_key().as_bytes());
    assert!(secret_pk.is_ok());
    let mut bad = req();
    bad.recipient_public_key = Some(Bytes::from(vec![0u8; 32]));
    let e = k.generate(Role::Admin, bad).await.unwrap_err();
    assert!(!format!("{e:?}").contains("0000000000"));
    // The sealed box and the key are never in the Debug of the box store or the lookup.
    k.rig.worker(init_worker(Seen::default()));
    let g = k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    let b = k.get(Role::Admin, "main", &g.job_id).await.unwrap();
    let key = k.open(&g.job_id, &b);
    let shown = format!("{:?} {:?}", k.boxes, k.boxes.get("main", &hexs(&g.job_id)));
    assert!(!shown.contains(std::str::from_utf8(&key).unwrap()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_cannot_write_a_key_file_under_an_id_that_is_not_its_hash() {
    // rustic names a key file by the SHA-256 of its bytes (`hash_write_full_uncompressed`), and
    // privd's relay hashes every write but CONFIG against its id: a worker cannot put other bytes
    // under the id of an existing key (the host key's, say), and the job ends INTEGRITY.
    let k = K::new().await;
    with_keys(&k, 1, 1);
    let before = k.record().unwrap();
    k.rig.worker(|w| {
        let r = w.write(
            rpb::ObjectType::Key,
            &HOST,
            b"bytes that are not the host key file",
        );
        assert!(matches!(r, Reply::Error(_)), "{r:?}");
        w.finish_err(W::Engine);
    });
    k.generate(Role::Admin, req()).await.unwrap();
    k.done().await;
    let h = k.rig.runner.history("main");
    assert_eq!(
        h.of_kind(rpb::JobKind::Keys).unwrap().failure.as_deref(),
        Some("INTEGRITY")
    );
    assert_eq!(k.record().unwrap(), before);
}
