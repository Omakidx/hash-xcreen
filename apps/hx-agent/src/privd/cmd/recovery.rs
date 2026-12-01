//! `GenerateRecoveryKey`, `GetRecoveryKeyBox` and `ConfirmRecoveryKey` (docs/ipc.md sections 6.14,
//! 34 and 2.3; decisions 38 to 47 and 53 to 59; W5c-4).
//!
//! * [`generate`] validates, builds the removal list, draws the key from `getrandom` into a
//!   `Zeroizing` buffer and starts an `INIT` (while `keys.json` is absent) or an add-only `KEYS`
//!   job with `list_existing`. The key lives in the job's completion hook (`finish`), which runs
//!   inside the job's slot: it records what the worker added and removed, seals the key to the
//!   owner key with privd as the sender, writes `keys.json` and keeps the box in memory, then
//!   drops the plaintext. The key is never logged, audited, put in an error, a progress step, a
//!   file or a protobuf message.
//! * [`get_box`] serves the box from memory (class R, re-readable for an hour) and records who read
//!   it first.
//! * [`confirm_recovery_key`] opens a sealed `RECOVERY_ACK` (nonce consumed first, one fixed
//!   `PERMISSION_DENIED` for every failure of opening) and sets `confirmed`.
//!
//! [`generate`] and [`get_box`] are generic over the job runner's host and env (like the commands
//! of `cmd::backup`), so the tests drive them with a fake worker.

use std::path::Path;
use std::sync::Arc;

use hx_crypto::recovery_key;
use hx_crypto::sealed::{OwnerPublicKey, RecipientSecretKey, SealedKind, seal_recovery_key};
use hx_ipc::privd::pb::{self, ErrorDetail, Role, SecretKind, response};
use hx_ipc::repo::pb::{JobKind, WorkerError};
use hx_provision::incus::Transport;
use zeroize::Zeroizing;

use crate::privd::audit::role_name;
use crate::privd::backup::creds::backup_key_present;
use crate::privd::backup::host::BackupHost;
use crate::privd::backup::keys::{BoxReadBy, KeysRecord, Reconciled};
use crate::privd::backup::runner::{
    Finish, FinishHook, JobRequest, JobRunner, RepoPassword, StartError,
};
use crate::privd::backup::slot::{RecordError, hex, parse_hex16, parse_hex32};
use crate::privd::backup::spec::JobSpec;
use crate::privd::backup::{BackupEnv, Failure};
use crate::privd::cmd::backup::start_error;
use crate::privd::cmd::credentials::open_sealed;
use crate::privd::daemon::{Ctx, Daemon, Reply};
use crate::privd::error::CmdError;
use crate::privd::keybox::{BoxStore, Lookup, ReadyBox};
use crate::privd::log;
use crate::privd::recipient::{self, Recipient};

/// The most key ids discovery records from one job (ipc.md section 6.14).
const MAX_DISCOVERED: usize = hx_ipc::repo::MAX_EXISTING_KEY_IDS;
/// The most key ids a `KEYS` job removes (ipc.md section 28).
const MAX_REMOVALS: usize = hx_ipc::repo::MAX_REMOVE_KEY_IDS;

/// What `generate` and `get_box` need besides the request: the runner (admission, `keys.json`),
/// the box store, privd's recipient key and the owner-key file.
pub struct KeyEnv<'a, H: BackupHost, E: BackupEnv> {
    /// The job runner.
    pub runner: &'a JobRunner<H, E>,
    /// The boxes in memory.
    pub boxes: &'a Arc<BoxStore>,
    /// privd's own recipient key (the sender of the boxes).
    pub recipient: &'a Recipient,
    /// `$CREDENTIALS_DIRECTORY`, where `backup-key` is.
    pub credentials_dir: Option<&'a Path>,
    /// `/var/lib/hx/owner-key`.
    pub owner_key: &'a Path,
    /// Test hook: called with the attempt number after a plan is made and before the job is
    /// started (the `test-support` feature only).
    #[cfg(any(test, feature = "test-support"))]
    pub after_plan: Option<&'a (dyn Fn(usize) + Send + Sync)>,
}

fn record_err(desktop: &str, e: RecordError) -> CmdError {
    log::warn(&format!("keys.json of {desktop}: {e}"));
    CmdError::precondition(
        ErrorDetail::BackupRecord,
        "the record of this desktop's recovery keys cannot be read or written",
    )
}

fn job_hex(raw: &[u8]) -> Result<String, CmdError> {
    <[u8; 16]>::try_from(raw)
        .map(|b| hex(&b))
        .map_err(|_| CmdError::invalid("job_id: 16 bytes"))
}

// ----- GenerateRecoveryKey -------------------------------------------------------------------

/// What the completion hook needs; the key is the only secret.
struct KeyJob {
    desktop: String,
    job_hex: String,
    job_raw: [u8; 16],
    /// An `INIT` (no `keys.json` yet, not an adoption).
    init: bool,
    /// A `KEYS` job that adopts an existing repository (no `keys.json` yet).
    adopt: bool,
    /// The 30-character key; dropped right after sealing.
    key: Zeroizing<Vec<u8>>,
    /// The key the box is sealed to: the owner key, or an Admin's throwaway key.
    to: OwnerPublicKey,
    /// The job's removal list (hex ids): what the worker's report is checked against.
    removal: Vec<String>,
}

/// `GenerateRecoveryKey` over the daemon.
pub async fn generate_recovery_key<T: Transport + Clone + 'static>(
    d: &Daemon<T>,
    ctx: &mut Ctx,
    r: pb::GenerateRecoveryKeyRequest,
) -> Result<Reply, CmdError> {
    generate(
        &KeyEnv {
            runner: d.backups(),
            boxes: &d.keyboxes,
            recipient: &d.recipient,
            credentials_dir: d.cfg.credentials_dir.as_deref(),
            owner_key: &d.store.path("owner-key"),
            #[cfg(any(test, feature = "test-support"))]
            after_plan: None,
        },
        ctx,
        r,
    )
    .await
}

/// `GenerateRecoveryKey` (class A, both roles; the Admin-only arguments are refused for Gateway).
pub async fn generate<H: BackupHost, E: BackupEnv>(
    k: &KeyEnv<'_, H, E>,
    ctx: &mut Ctx,
    r: pb::GenerateRecoveryKeyRequest,
) -> Result<Reply, CmdError> {
    let runner = k.runner;
    let desktop = r.desktop_id.clone();
    if !runner.desktop_known(&desktop) {
        return Err(CmdError::not_found("unknown desktop"));
    }
    // Defence in depth: `gateway_denied` refuses these before the command runs.
    if ctx.role != Role::Admin
        && (r.recipient_public_key.is_some()
            || !r.remove_key_ids.is_empty()
            || r.adopt_existing.is_some())
    {
        return Err(CmdError::denied(
            "generate_recovery_key: recipient_public_key, remove_key_ids and adopt_existing are Admin only",
        ));
    }
    let adopt = r.adopt_existing == Some(true);

    // The order of ipc.md 6.14: the credentials, then the key to seal to; both before a key is
    // generated or a job admitted.
    let Some(sealer) = k.recipient.secret_arc() else {
        return Err(not_configured());
    };
    if !backup_key_present(k.credentials_dir) {
        return Err(not_configured());
    }
    let (to, custom_recipient) = match &r.recipient_public_key {
        Some(b) => (
            OwnerPublicKey::from_bytes(b).map_err(|_| {
                CmdError::invalid(
                    "generate_recovery_key.recipient_public_key: not a valid X25519 public key",
                )
            })?,
            true,
        ),
        None => (
            recipient::read_owner_key(k.owner_key).key().ok_or_else(|| {
                CmdError::precondition(
                    ErrorDetail::OwnerKeyNotEnrolled,
                    "no owner key is enrolled; enrol one (hx-agent owner enrol), or generate the key on the server (hx-agent backup recovery-key)",
                )
            })?,
            false,
        ),
    };

    if r.remove_key_ids.len() > MAX_REMOVALS {
        return Err(CmdError::invalid(
            "generate_recovery_key.remove_key_ids: at most 4 ids",
        ));
    }
    // The record, the removal list and the rules that depend on it. The plan is made from the
    // record as read here; admission re-reads it under the slot and, if it changed, the plan is
    // made again (decision 65 b).
    let mut attempt = 0;
    let (handle, init) = loop {
        attempt += 1;
        let rec = runner
            .keys()
            .load(&desktop)
            .map_err(|e| record_err(&desktop, e))?;
        // A missing repository blocks every command but an Admin's add-only `KEYS` (decision 63).
        if rec.as_ref().is_some_and(|k| k.repository_missing) && ctx.role != Role::Admin {
            return Err(CmdError::precondition(
                ErrorDetail::NoRepository,
                "the repository is marked missing; an Administrator runs hx-agent backup recovery-key (use --new-repository only if the repository is really gone)",
            ));
        }
        if adopt && rec.is_some() {
            return Err(CmdError::precondition(
                ErrorDetail::Unspecified,
                "adopt_existing is valid only while this desktop has no record of keys",
            ));
        }
        if adopt && !r.remove_key_ids.is_empty() {
            return Err(CmdError::invalid(
                "generate_recovery_key: adopt_existing cannot be combined with remove_key_ids",
            ));
        }
        let init = rec.is_none() && !adopt;
        let removals: Vec<String> = match &rec {
            None if !r.remove_key_ids.is_empty() => {
                return Err(CmdError::invalid(
                    "generate_recovery_key.remove_key_ids: this desktop has no record of keys yet",
                ));
            }
            None => Vec::new(),
            Some(rec) => plan_removals(k.boxes, ctx.role, rec, &r, custom_recipient)?,
        };

        ctx.check_cancelled()?;
        let key = random_key()?;
        let hook = make_hook(
            k,
            Arc::clone(&sealer),
            desktop.clone(),
            init,
            adopt,
            &key,
            to,
            removals.clone(),
        );
        let spec = if init {
            JobSpec::Init
        } else {
            JobSpec::Keys {
                add: true,
                remove_key_ids: removals.iter().filter_map(|s| parse_hex32(s)).collect(),
                list_existing: true,
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        if let Some(hook) = k.after_plan {
            hook(attempt);
        }
        let started = runner
            .start(JobRequest {
                desktop_id: desktop.clone(),
                spec,
                repo_password: RepoPassword::HostBackupKey,
                new_key_password: Some(key),
                takeover: false,
                folder: None,
                progress: None,
                require_recorded_snapshot: false,
                recovery_gate: false,
                key_hint: !(init || adopt),
                on_finish: Some(hook),
                keys_assumed: Some(rec),
            })
            .await;
        match started {
            Ok(h) => break (h, init),
            Err(StartError::RecordChanged) if attempt < 3 => continue,
            Err(e) => return Err(start_error(runner, &desktop, e)),
        }
    };
    runner.env().audit(&format!(
        "backup job {} requested: GenerateRecoveryKey by {} desktop={desktop}",
        handle.job_id,
        role_name(ctx.role)
    ));
    Ok(response::Result::GenerateRecoveryKey(
        pb::GenerateRecoveryKeyResult {
            job_id: bytes::Bytes::copy_from_slice(&handle.job_raw),
            kind: if init {
                pb::BackupJobKind::Init
            } else {
                pb::BackupJobKind::Keys
            } as i32,
        },
    ))
}

fn not_configured() -> CmdError {
    CmdError::precondition(
        ErrorDetail::BackupNotConfigured,
        "backups are not set up on this server (the backup key or privd's recipient key is missing)",
    )
}

/// The completion hook: it owns a copy of the key, the box store, privd's recipient key and a
/// handle on the runner (for `keys.json` and the audit).
#[allow(clippy::too_many_arguments)]
fn make_hook<H: BackupHost, E: BackupEnv>(
    k: &KeyEnv<'_, H, E>,
    sealer: Arc<RecipientSecretKey>,
    desktop: String,
    init: bool,
    adopt: bool,
    key: &Zeroizing<Vec<u8>>,
    to: OwnerPublicKey,
    removal: Vec<String>,
) -> FinishHook {
    let runner = k.runner.clone();
    let boxes = Arc::clone(k.boxes);
    let key = Zeroizing::new(key.to_vec());
    Box::new(move |f| {
        let Some(job_raw) = parse_hex16(f.job_id) else {
            return Some(Failure::Internal("a malformed job id".into()));
        };
        let job = KeyJob {
            desktop,
            job_hex: f.job_id.to_owned(),
            job_raw,
            init,
            adopt,
            key,
            to,
            removal,
        };
        finish(&runner, &boxes, &sealer, job, f)
    })
}

/// 19 bytes from `getrandom`, the first 150 bits as 30 Crockford characters.
fn random_key() -> Result<Zeroizing<Vec<u8>>, CmdError> {
    let mut e = Zeroizing::new([0u8; recovery_key::ENTROPY_LEN]);
    getrandom::fill(&mut e[..]).map_err(|_| CmdError::internal("no randomness"))?;
    Ok(recovery_key::from_entropy(&e))
}

/// The `KEYS` job's removal list (hex ids) and the rules of ipc.md 6.14 and decisions 40, 47, 60 and
/// 62: the cap for Gateway, the Admin's ids first, then orphans and undelivered keys, at most 4,
/// the removal guard.
fn plan_removals(
    boxes: &BoxStore,
    role: Role,
    rec: &KeysRecord,
    r: &pb::GenerateRecoveryKeyRequest,
    custom_recipient: bool,
) -> Result<Vec<String>, CmdError> {
    // The job that clears a missing repository is add-only (decision 63).
    if rec.repository_missing {
        if !r.remove_key_ids.is_empty() {
            return Err(CmdError::precondition(
                ErrorDetail::Unspecified,
                "the repository is marked missing: this call only adds a key to find it again; remove keys after it succeeds",
            ));
        }
        return Ok(Vec::new());
    }
    let delivery = rec.delivery(&|j| boxes.holds(j));
    let (counted, drain) = rec.gateway_counts(&delivery);
    if role == Role::Gateway && (counted >= 2 || drain > MAX_REMOVALS) {
        return Err(CmdError::precondition(
            ErrorDetail::RecoveryKeyLimit,
            "too many recovery keys are outstanding; an Administrator must remove keys (hx-agent backup recovery-key --remove)",
        ));
    }
    let mut list: Vec<String> = Vec::new();
    for raw in &r.remove_key_ids {
        let id = hex(raw);
        // A key recorded as removed may be named too: the worker's removal is idempotent and a
        // listing can show it again (decision 64).
        let live = rec.recovery_keys.iter().any(|k| k.rustic_key_id == id);
        let unknown = rec.unknown_key_ids.contains(&id);
        if id == rec.host_key_id || !(live || unknown) {
            return Err(CmdError::invalid(
                "generate_recovery_key.remove_key_ids: only a recovery key (live or recorded as removed) or an unknown key of this repository can be removed, never the host key",
            ));
        }
        if !list.contains(&id) {
            list.push(id);
        }
    }
    // The Admin's ids are never dropped (decision 60): they come first, the automatic ones fill
    // what is left and the rest wait for the next job.
    for id in rec.automatic_removals(&delivery) {
        if !list.contains(&id) {
            list.push(id);
        }
    }
    list.truncate(MAX_REMOVALS);
    // The removal guard (decision 40): the keys that stay must include one that was confirmed or
    // printed by the Admin CLI, unless this request supplies the key that will be printed.
    if !r.remove_key_ids.is_empty() && !custom_recipient {
        let stays = rec.live().any(|k| {
            !list.contains(&k.rustic_key_id) && (k.confirmed || k.box_read_by == BoxReadBy::Admin)
        });
        if !stays {
            return Err(CmdError::invalid(
                "generate_recovery_key.remove_key_ids: the removal would leave no recovery key that the owner confirmed or this CLI printed",
            ));
        }
    }
    Ok(list)
}

// ----- the completion hook -------------------------------------------------------------------

fn key_hexes(ids: &[bytes::Bytes]) -> Vec<String> {
    ids.iter().map(|b| hex(b)).collect()
}

/// Runs in the job's slot (ipc.md decision 54). Returns the failure that turns a successful job
/// into a failed one: the key could not be sealed or recorded.
fn finish<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    boxes: &BoxStore,
    sealer: &RecipientSecretKey,
    job: KeyJob,
    f: &Finish<'_>,
) -> Option<Failure> {
    let KeyJob {
        desktop,
        job_hex,
        job_raw,
        init,
        adopt,
        key,
        to,
        removal,
    } = job;
    let keys = runner.keys();
    let env = runner.env();
    let now = env.now_unix();
    let fail = |what: &str| {
        env.audit(&format!(
            "backup job {job_hex}: the recovery key was not issued: {what}"
        ));
        boxes.put_failed(&desktop, &job_hex, false);
        Some(Failure::Internal(what.to_owned()))
    };
    let issue_args = |first: KeysRecord, new: &str, key: Zeroizing<Vec<u8>>| {
        issue(
            runner,
            boxes,
            sealer,
            &Issue {
                desktop: &desktop,
                job_hex: &job_hex,
                job_raw: &job_raw,
                to: &to,
                new,
                now,
            },
            first,
            key,
        )
    };

    // The worker's own report, also of a failed KEYS job.
    let worker = f.worker;
    let added = worker
        .map(|w| key_hexes(&w.added_key_ids))
        .unwrap_or_default();
    let removed = worker
        .map(|w| key_hexes(&w.removed_key_ids))
        .unwrap_or_default();

    if init {
        let r = match f.result {
            Ok(r) => r,
            Err(failure) => {
                boxes.put_failed(
                    &desktop,
                    &job_hex,
                    matches!(
                        failure,
                        Failure::WorkerFailed(WorkerError::RepositoryExists)
                    ),
                );
                return None;
            }
        };
        let [host, new] = r.key_ids.as_slice() else {
            return fail("the worker did not report the two keys of the new repository");
        };
        let (Ok(host), Ok(new)) = (
            <[u8; 32]>::try_from(host.as_ref()),
            <[u8; 32]>::try_from(new.as_ref()),
        ) else {
            return fail("the worker reported a malformed key id");
        };
        if host == new {
            return fail("the worker reported the same key twice for a new repository");
        }
        let mut rec = KeysRecord::new(&host, now);
        rec.add_orphan(&hex(&new));
        return issue_args(rec, &hex(&new), key);
    }

    if adopt {
        // Nothing of an adoption is written when it failed.
        let r = match f.result {
            Ok(r) => r,
            Err(_) => {
                boxes.put_failed(&desktop, &job_hex, false);
                return None;
            }
        };
        let Ok(opening) = <[u8; 32]>::try_from(r.opening_key_id.as_ref()) else {
            return fail("the worker did not report the key that opened the repository");
        };
        if r.existing_truncated {
            return fail(
                "the repository holds more than 16 other keys; remove keys by hand with stock rustic and adopt it again (the key this job added is still in the repository)",
            );
        }
        let [new] = added.as_slice() else {
            return fail("the worker did not report the key it added");
        };
        if *new == hex(&opening)
            || r.existing_key_ids
                .iter()
                .any(|e| e.as_ref() == &opening[..] || hex(e) == *new)
            || !removed.is_empty()
        {
            return fail("the worker's key report breaks the rules of an adoption");
        }
        let mut rec = KeysRecord::new(&opening, now);
        let others = key_hexes(&r.existing_key_ids);
        let _ = rec.add_unknown(&others, MAX_DISCOVERED);
        rec.add_orphan(new);
        return issue_args(rec, new, key);
    }

    // A regular KEYS job. The worker is untrusted: its report is checked against the record and
    // the job before anything is applied (decision 61).
    let ok = f.result.is_ok();
    let Some(rec0) = keys.load(&desktop).ok().flatten() else {
        return fail("the record of keys is gone");
    };
    let existing = worker
        .filter(|w| !w.opening_key_id.is_empty())
        .map(|w| key_hexes(&w.existing_key_ids))
        .unwrap_or_default();
    let broken = if added.len() > 1
        || added
            .iter()
            .any(|a| *a == rec0.host_key_id || rec0.knows(a))
        || removed.iter().any(|x| !removal.contains(x))
        || existing.contains(&rec0.host_key_id)
        || worker.is_some_and(|w| {
            !w.opening_key_id.is_empty() && hex(&w.opening_key_id) != rec0.host_key_id
        })
        // A successful job that asked for a listing must report who opened the repository:
        // leaving it out would switch discovery and reconciliation off (decision 61).
        || (ok && worker.is_none_or(|w| w.opening_key_id.is_empty()))
    {
        Some("the worker's key report breaks the rules of a KEYS job")
    } else {
        None
    };
    if let Some(what) = broken {
        // Nothing is applied: keys.json stays as it was.
        env.audit(&format!(
            "backup job {job_hex}: {what}; keys.json is unchanged"
        ));
        boxes.put_failed(&desktop, &job_hex, false);
        return if ok {
            Some(Failure::Internal(what.to_owned()))
        } else {
            None
        };
    }
    // First, before anything else, record what the worker did.
    let truncated = worker.is_some_and(|w| w.existing_truncated);
    let complete_listing = ok && !truncated && worker.is_some_and(|w| !w.opening_key_id.is_empty());
    let present: std::collections::HashSet<String> = worker
        .filter(|w| !w.opening_key_id.is_empty())
        .map(|w| {
            let mut set: std::collections::HashSet<String> = existing.iter().cloned().collect();
            set.insert(hex(&w.opening_key_id));
            set.extend(added.iter().cloned());
            // The listing was taken before the job's removals.
            for x in &removed {
                set.remove(x);
            }
            set
        })
        .unwrap_or_default();
    let step1 = keys.update(&desktop, |slot| {
        let rec = slot.as_mut()?;
        for a in &added {
            rec.add_orphan(a);
        }
        let left_out = rec.add_unknown(&existing, MAX_DISCOVERED);
        for x in &removed {
            rec.mark_removed(x);
        }
        let gone = if complete_listing {
            rec.reconcile(&present, &|j| boxes.holds(j))
        } else {
            Reconciled::default()
        };
        // A KEYS job that opened the repository proves that it is there (decision 63).
        let found_again = ok && std::mem::take(&mut rec.repository_missing);
        Some((left_out, gone, found_again))
    });
    match step1 {
        Ok(Some((left_out, gone, found_again))) => {
            if truncated {
                env.audit(&format!(
                    "backup job {job_hex}: the repository's key listing was cut at {MAX_DISCOVERED} ids; the rest are not recorded"
                ));
            }
            if left_out > 0 {
                env.audit(&format!(
                    "backup job {job_hex}: {left_out} other key ids found in the repository were not recorded"
                ));
            }
            for g in &gone.gone {
                env.audit(&format!(
                    "recovery key {g} is no longer in the repository; it was marked removed or forgotten"
                ));
            }
            for g in &gone.missing {
                env.audit(&format!(
                    "recovery key {g} is missing from the repository's listing; it stays recorded as it was"
                ));
            }
            for g in &gone.overflow {
                env.audit(&format!(
                    "recovery key {g} is listed again but the unknown-key list is full; it is not recorded"
                ));
            }
            for g in &gone.back {
                env.audit(&format!(
                    "recovery key {g} was recorded as removed and is listed again; it is now an unknown key"
                ));
            }
            if found_again {
                keys.clear_suspect(&desktop);
                env.audit(&format!(
                    "backup job {job_hex}: the repository was found again; repository_missing is cleared"
                ));
            }
        }
        Ok(None) => return fail("the record of keys is gone"),
        Err(e) => {
            log::warn(&format!("keys.json of {desktop}: {e}"));
            // The added key is unrecorded now; the next KEYS job finds it by its listing.
            if ok {
                return fail("the key could not be recorded");
            }
            boxes.put_failed(&desktop, &job_hex, false);
            return None;
        }
    }
    for x in &removed {
        env.audit(&format!("recovery key {x} removed"));
    }
    if !ok {
        boxes.put_failed(&desktop, &job_hex, false);
        return None;
    }
    let [new] = added.as_slice() else {
        return fail("the worker did not report the key it added");
    };
    let Some(rec) = keys.load(&desktop).ok().flatten() else {
        return fail("the record of keys is gone");
    };
    issue_args(rec, new, key)
}

/// The facts of one issue.
struct Issue<'a> {
    desktop: &'a str,
    job_hex: &'a str,
    job_raw: &'a [u8; 16],
    to: &'a OwnerPublicKey,
    new: &'a str,
    now: u64,
}

/// Seals `key` and records it. `first` (the record with `new` as an orphan, and for a new
/// repository the host key) is written first when there is no record yet, then the box is sealed,
/// the plaintext dropped, the orphan turned into an issued key and the box kept in memory.
fn issue<H: BackupHost, E: BackupEnv>(
    runner: &JobRunner<H, E>,
    boxes: &BoxStore,
    sealer: &RecipientSecretKey,
    i: &Issue<'_>,
    first: KeysRecord,
    key: Zeroizing<Vec<u8>>,
) -> Option<Failure> {
    let keys = runner.keys();
    let env = runner.env();
    let fail = |what: &str| {
        env.audit(&format!(
            "backup job {}: the recovery key was not issued: {what}",
            i.job_hex
        ));
        boxes.put_failed(i.desktop, i.job_hex, false);
        Some(Failure::Internal(what.to_owned()))
    };
    // 1. Whatever happens next, the key is known to privd: the orphan (and for a new repository
    //    the host key) is written first.
    let wrote = keys.update(i.desktop, |slot| {
        if slot.is_none() {
            *slot = Some(first);
        }
    });
    if let Err(e) = wrote {
        log::warn(&format!("keys.json of {}: {e}", i.desktop));
        return fail("the record of keys could not be written");
    }
    let Some(new_id) = parse_hex32(i.new) else {
        return fail("a malformed key id");
    };
    // 2. Seal; the plaintext is dropped at once.
    let sealed = if boxes.seal_fault() {
        None
    } else {
        seal_recovery_key(sealer, i.to, i.desktop, i.job_raw, &new_id, &key).ok()
    };
    drop(key);
    let Some(sealed) = sealed else {
        return fail("the key could not be sealed to the owner key");
    };
    // 3. The orphan becomes the issued key.
    let recorded = keys.update(i.desktop, |slot| {
        if let Some(rec) = slot {
            rec.issue(i.new, i.job_hex, i.now);
        }
    });
    if let Err(e) = recorded {
        log::warn(&format!("keys.json of {}: {e}", i.desktop));
        return fail("the issued key could not be recorded");
    }
    // 4. The box, in memory only.
    boxes.put_ready(
        i.desktop,
        i.job_hex,
        ReadyBox {
            rustic_key_id: new_id,
            recipient_key_id: i.to.key_id(),
            sealed,
        },
    );
    env.audit(&format!("recovery key {} issued", i.new));
    None
}

// ----- GetRecoveryKeyBox ---------------------------------------------------------------------

/// `GetRecoveryKeyBox` over the daemon.
pub async fn get_recovery_key_box<T: Transport + Clone + 'static>(
    d: &Daemon<T>,
    ctx: &mut Ctx,
    r: pb::GetRecoveryKeyBoxRequest,
) -> Result<Reply, CmdError> {
    get_box(
        &KeyEnv {
            runner: d.backups(),
            boxes: &d.keyboxes,
            recipient: &d.recipient,
            credentials_dir: d.cfg.credentials_dir.as_deref(),
            owner_key: &d.store.path("owner-key"),
            #[cfg(any(test, feature = "test-support"))]
            after_plan: None,
        },
        ctx,
        r,
    )
    .await
}

/// `GetRecoveryKeyBox` (class R, both roles).
pub async fn get_box<H: BackupHost, E: BackupEnv>(
    k: &KeyEnv<'_, H, E>,
    ctx: &mut Ctx,
    r: pb::GetRecoveryKeyBoxRequest,
) -> Result<Reply, CmdError> {
    let runner = k.runner;
    let desktop = r.desktop_id;
    if !runner.desktop_known(&desktop) {
        return Err(CmdError::not_found("unknown desktop"));
    }
    let job = job_hex(&r.job_id)?;
    match k.boxes.get(&desktop, &job) {
        Lookup::Ready(b) => {
            // The Admin CLI's throwaway-key box is the Admin's: a Gateway is told it is not there
            // (decision 65 a).
            if ctx.role != Role::Admin
                && recipient::read_owner_key(k.owner_key)
                    .key()
                    .map(|o| o.key_id())
                    != Some(b.recipient_key_id)
            {
                return Err(CmdError::not_found("no such recovery key box"));
            }
            let key_hex = hex(&b.rustic_key_id);
            let role = match ctx.role {
                Role::Admin => BoxReadBy::Admin,
                _ => BoxReadBy::Gateway,
            };
            // Under the record's mutex: a box is served only for a key that is still live and not
            // an orphan, so a read cannot deliver a key a KEYS job is about to remove.
            let served = runner
                .keys()
                .update(&desktop, |slot| {
                    let rec = slot.as_mut()?;
                    if rec.orphan_key_ids.contains(&key_hex) {
                        return None;
                    }
                    let k = rec
                        .recovery_keys
                        .iter_mut()
                        .find(|k| k.rustic_key_id == key_hex && k.job_id == job)?;
                    if k.removed {
                        return None;
                    }
                    if k.box_read_by == BoxReadBy::None {
                        k.box_read_by = role;
                    }
                    Some(())
                })
                .map_err(|e| record_err(&desktop, e))?;
            if served.is_none() {
                k.boxes.drop_box(&job);
                return Err(CmdError::not_found("no such recovery key box"));
            }
            Ok(response::Result::GetRecoveryKeyBox(
                pb::GetRecoveryKeyBoxResult {
                    rustic_key_id: bytes::Bytes::copy_from_slice(&b.rustic_key_id),
                    sealed: bytes::Bytes::from(b.sealed),
                    recipient_key_id: b.recipient_key_id,
                },
            ))
        }
        Lookup::RepositoryExists => Err(CmdError::precondition(
            ErrorDetail::RepositoryExists,
            "the repository already exists in Drive; an Administrator can adopt it (hx-agent backup recovery-key --adopt-existing)",
        )),
        Lookup::Failed => Err(CmdError::not_found("no such recovery key box")),
        Lookup::Missing => {
            if runner
                .current(&desktop)
                .is_some_and(|s| s.job_id == job && matches!(s.kind, JobKind::Init | JobKind::Keys))
            {
                let mut e = CmdError::unavailable("the recovery key is not ready yet");
                e.retryable = true;
                e.retry_after_ms = 2_000;
                Err(e)
            } else {
                Err(CmdError::not_found("no such recovery key box"))
            }
        }
    }
}

// ----- ConfirmRecoveryKey --------------------------------------------------------------------

/// `ConfirmRecoveryKey` (class A, both roles).
pub async fn confirm_recovery_key<T: Transport + Clone + 'static>(
    d: &Daemon<T>,
    ctx: &mut Ctx,
    r: pb::ConfirmRecoveryKeyRequest,
) -> Result<Reply, CmdError> {
    let desktop = r.desktop_id;
    if !d.backups().desktop_known(&desktop) {
        return Err(CmdError::not_found("unknown desktop"));
    }
    let job = job_hex(&r.job_id)?;
    let named: [u8; 32] = <[u8; 32]>::try_from(r.rustic_key_id.as_ref())
        .map_err(|_| CmdError::invalid("rustic_key_id: 32 bytes"))?;
    let slot = match ctx.slots.as_slice() {
        [s] if s.slot == 0 && s.kind == SecretKind::RecoveryAck as i32 && s.sealed => s.clone(),
        _ => {
            return Err(CmdError::invalid(
                "confirm_recovery_key: slot 0 must be the only slot and a sealed RECOVERY_ACK",
            ));
        }
    };
    let given = ctx
        .take_secret(0)
        .ok_or_else(|| CmdError::invalid("confirm_recovery_key: the secret is missing"))?;
    // The nonce is spent first; every failure of nonce, key id and open is the one denial.
    let value = open_sealed(
        d,
        ctx,
        &desktop,
        &slot,
        given.expose(),
        SealedKind::RecoveryAck,
    )?;
    drop(given);
    if value.as_slice() != named.as_slice() {
        return Err(CmdError::invalid(
            "confirm_recovery_key: the acknowledgement names another key",
        ));
    }
    let id = hex(&named);
    let outcome = d
        .backups()
        .keys()
        .update(&desktop, |slot| {
            let rec = slot.as_mut()?;
            let k = rec
                .recovery_keys
                .iter_mut()
                .find(|k| k.rustic_key_id == id && k.job_id == job && !k.removed)?;
            if k.box_read_by == BoxReadBy::None {
                return Some(false);
            }
            k.confirmed = true;
            Some(true)
        })
        .map_err(|e| record_err(&desktop, e))?;
    match outcome {
        None => Err(CmdError::not_found("no such live recovery key")),
        Some(false) => Err(CmdError::precondition(
            ErrorDetail::Unspecified,
            "the recovery key's box has not been read yet",
        )),
        Some(true) => {
            d.audit_notice(&format!(
                "recovery key {id} confirmed by {}",
                role_name(ctx.role)
            ));
            Ok(response::Result::ConfirmRecoveryKey(
                pb::ConfirmRecoveryKeyResult {},
            ))
        }
    }
}
