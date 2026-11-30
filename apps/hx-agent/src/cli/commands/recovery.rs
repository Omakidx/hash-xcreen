//! `hx-agent backup recovery-key` (docs/ipc.md 6.14, decisions 42 and 58).
//!
//! The Admin CLI makes a throwaway X25519 key pair, passes the public half to
//! `GenerateRecoveryKey` as `recipient_public_key`, waits for the job, fetches the sealed box
//! (`GetRecoveryKeyBox`, which records that the Admin read it), opens it with the throwaway secret
//! key and privd's recipient key (`GetRecipientKey`, over the root daemon's own socket) and shows
//! the key **on the controlling terminal only**: never on standard output or standard error, in an
//! argument, the environment, a file or a log. `--json` carries the ids and never the key.
//!
//! * `--remove <ids>`: the live keys and their `issued_unix`, `box_read_by` and `confirmed` are
//!   printed from `keys.json` first (the CLI is root and shares the record's code); the ids are
//!   resolved against it (a prefix of at least 8 hexadecimal digits is enough).
//! * `--adopt-existing`: the repository exists in Drive and the record is lost.
//! * `--new-repository`: the remedy for `NO_REPOSITORY`; moves the records of the old repository
//!   aside and generates a key for a new one.

use std::time::{Duration, Instant};

use hx_crypto::recovery_key;
use hx_crypto::sealed::{OwnerSecretKey, RecipientPublicKey, open_recovery_key};
use hx_ipc::privd::pb::{self, ErrorCode, request::Command, response::Result as R};
use serde_json::json;
use zeroize::Zeroizing;

use super::privd;
use crate::cli::error::CliError;
use crate::cli::privd::{PrivdConn, unexpected};
use crate::cli::{Env, Outcome};
use crate::privd::backup::keys::{BoxReadBy, KeysRecord, KeysStore};
use crate::privd::backup::slot::{BackupDirs, hex, parse_hex32};

/// How long the CLI waits for the key job (the `INIT` deadline of ipc.md 32 and a margin).
const WAIT: Duration = Duration::from_secs(35 * 60);
/// The records `--new-repository` moves aside (ipc.md 6.14).
const OLD_RECORDS: [&str; 4] = ["keys.json", "completed.json", "history.json", "resume.json"];

/// The arguments of `backup recovery-key`.
pub(crate) struct Args<'a> {
    pub id: &'a str,
    /// Lower-case hex, 8 to 64 digits each, at most 4.
    pub remove: &'a [String],
    pub adopt: bool,
    pub new_repository: bool,
}

fn store(env: &Env<'_>) -> KeysStore {
    KeysStore::new(
        BackupDirs::new(&env.config.state_dir),
        std::sync::Arc::new(crate::privd::backup::clock::SystemMono::new()),
    )
}

fn load(keys: &KeysStore, id: &str) -> Result<Option<KeysRecord>, CliError> {
    keys.load(id)
        .map_err(|e| CliError::failed(format!("the record of keys cannot be read: {e}")))
}

/// Prints the live keys and the unknown ids, before anything is removed.
fn print_keys(env: &mut Env<'_>, rec: &KeysRecord) {
    if env.json {
        return;
    }
    let mut out = String::from("keys of this repository (host key, never removed):\n");
    out.push_str(&format!("  host      {}\n", rec.host_key_id));
    for k in rec.live() {
        let read = match k.box_read_by {
            BoxReadBy::None => "not read",
            BoxReadBy::Gateway => "read by gateway",
            BoxReadBy::Admin => "read by admin",
        };
        out.push_str(&format!(
            "  recovery  {}  issued {}  {}  {}\n",
            k.rustic_key_id,
            k.issued_unix,
            read,
            if k.confirmed {
                "confirmed by the owner"
            } else {
                "not confirmed"
            }
        ));
    }
    for u in &rec.unknown_key_ids {
        out.push_str(&format!("  unknown   {u}\n"));
    }
    let _ = std::io::Write::write_all(env.out, out.as_bytes());
}

/// The live keys as JSON (`--json` carries the table that the human output prints).
fn keys_json(rec: &KeysRecord) -> serde_json::Value {
    json!({
        "host_key_id": rec.host_key_id,
        "recovery_keys": rec.live().map(|k| json!({
            "rustic_key_id": k.rustic_key_id,
            "issued_unix": k.issued_unix,
            "box_read_by": match k.box_read_by {
                BoxReadBy::None => "none",
                BoxReadBy::Gateway => "gateway",
                BoxReadBy::Admin => "admin",
            },
            "confirmed": k.confirmed,
        })).collect::<Vec<_>>(),
        "unknown_key_ids": rec.unknown_key_ids,
    })
}

/// The 32-byte ids `--remove` names: a full id or a unique prefix of a live recovery key or an
/// unknown key of the record. Two names for one key are refused (decision 65 f).
fn resolve(rec: &KeysRecord, named: &[String]) -> Result<Vec<[u8; 32]>, CliError> {
    let mut out: Vec<[u8; 32]> = Vec::new();
    for n in named {
        let mut hits: Vec<&str> = rec
            .live()
            .map(|k| k.rustic_key_id.as_str())
            .chain(rec.unknown_key_ids.iter().map(String::as_str))
            .filter(|id| id.starts_with(n.as_str()))
            .collect();
        hits.dedup();
        match hits.as_slice() {
            [one] => {
                let id = parse_hex32(one).ok_or_else(|| CliError::failed("a bad key id"))?;
                if out.contains(&id) {
                    return Err(CliError::Usage(
                        "two of the --remove ids name the same key".into(),
                    ));
                }
                out.push(id);
            }
            [] => {
                return Err(CliError::NotFound(
                    "no live recovery key or unknown key of this repository has that id".into(),
                ));
            }
            _ => {
                return Err(CliError::NotFound(
                    "that id is a prefix of more than one key; give more digits".into(),
                ));
            }
        }
    }
    Ok(out)
}

/// `--new-repository`: with no job running and the operator's confirmation, the records of the old
/// repository are moved to `*.old` (never over an existing `*.old`).
fn move_aside(env: &mut Env<'_>, p: &mut PrivdConn, id: &str) -> Result<Vec<String>, CliError> {
    match p.simple(Command::BackupStatus(pb::BackupStatusRequest {
        desktop_id: id.to_owned(),
        job_id: Default::default(),
        watch_s: 0,
    }))? {
        R::BackupStatus(s) if s.current.is_some() => {
            return Err(CliError::failed(
                "a backup job is running; wait for it or cancel it first",
            ));
        }
        R::BackupStatus(_) => {}
        _ => return Err(unexpected("BackupStatus")),
    }
    let dir = env.config.state_dir.join("backup").join(id);
    let present: Vec<&str> = OLD_RECORDS
        .into_iter()
        .filter(|n| std::fs::symlink_metadata(dir.join(n)).is_ok())
        .collect();
    for n in &present {
        if std::fs::symlink_metadata(dir.join(format!("{n}.old"))).is_ok() {
            return Err(CliError::failed(format!(
                "{n}.old already exists; remove or keep it by hand first (it is never overwritten)"
            )));
        }
    }
    super::confirm(
        env,
        "This sets the records of the old repository aside and makes a new repository with a new recovery key. The backups of the old one stay in Drive but are no longer used.",
        "yes",
        false,
    )?;
    let mut moved: Vec<String> = Vec::new();
    for n in present {
        if let Err(e) = do_rename(&dir, n, false) {
            // Put back what was moved: a half-moved record set is worse than none. A rollback
            // that fails is reported, and then the command does not claim that nothing changed.
            let stuck: Vec<&String> = moved
                .iter()
                .filter(|done| do_rename(&dir, done, true).is_err())
                .collect();
            return Err(CliError::failed(if stuck.is_empty() {
                format!("cannot move {n} aside: {}; nothing was changed", e.kind())
            } else {
                format!(
                    "cannot move {n} aside: {}; and these could not be moved back: {}. Move each *.old file in {} back to its name by hand",
                    e.kind(),
                    stuck
                        .iter()
                        .map(|d| format!("{d}.old"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    dir.display()
                )
            }));
        }
        moved.push(n.to_owned());
    }
    Ok(moved)
}

/// Test hooks (the `test-support` feature only): the forward rename of this record fails, and
/// every rollback rename fails. They are process-wide: tests that set them hold a lock and reset
/// them when they end (a guard), and still want a process of their own (nextest's default).
#[cfg(any(test, feature = "test-support"))]
pub static RENAME_FAULT: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);
/// See [`RENAME_FAULT`].
#[cfg(any(test, feature = "test-support"))]
pub static ROLLBACK_FAULT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Moves `name` to `name.old` in `dir` (or back, when `rollback`).
fn do_rename(dir: &std::path::Path, name: &str, rollback: bool) -> std::io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    {
        let fault = if rollback {
            ROLLBACK_FAULT.load(std::sync::atomic::Ordering::SeqCst)
        } else {
            RENAME_FAULT
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some_and(|n| n == name)
        };
        if fault {
            return Err(std::io::Error::other("injected rename failure"));
        }
    }
    let (from, to) = (dir.join(name), dir.join(format!("{name}.old")));
    if rollback {
        std::fs::rename(to, from)
    } else {
        std::fs::rename(from, to)
    }
}

/// Whether `--new-repository` may run: the record says the repository is missing, or it cannot be
/// read at all (a corrupt record must not block the remedy). It is read tolerantly (decision 63).
fn remedy_allowed(keys: &KeysStore, id: &str) -> Result<(), CliError> {
    match keys.load(id) {
        Ok(Some(rec)) if rec.repository_missing => Ok(()),
        Ok(Some(_)) => Err(CliError::failed(
            "this desktop's record says that its repository is there; --new-repository is the remedy for a missing repository (NO_REPOSITORY) and would abandon a working one",
        )),
        Ok(None) => Err(CliError::failed(
            "this desktop has no record of keys, so there is no repository to set aside; run backup recovery-key without --new-repository",
        )),
        // Unreadable or corrupt: allowed, the old files are only moved aside.
        Err(_) => Ok(()),
    }
}

/// Waits for the job's box, retrying `UNAVAILABLE` as the server says.
fn wait_for_box(
    p: &mut PrivdConn,
    id: &str,
    job: &[u8],
) -> Result<pb::GetRecoveryKeyBoxResult, CliError> {
    let until = Instant::now() + WAIT;
    loop {
        match p.simple(Command::GetRecoveryKeyBox(pb::GetRecoveryKeyBoxRequest {
            desktop_id: id.to_owned(),
            job_id: bytes::Bytes::copy_from_slice(job),
        })) {
            Ok(R::GetRecoveryKeyBox(b)) => return Ok(b),
            Ok(_) => return Err(unexpected("GetRecoveryKeyBox")),
            Err(CliError::Remote(r)) if r.code == ErrorCode::Unavailable && r.retryable => {
                if Instant::now() >= until {
                    return Err(CliError::Unavailable(
                        "the recovery key job did not finish in time; see: hx-agent logs --audit"
                            .into(),
                    ));
                }
                let ms = u64::from(r.retry_after_ms).clamp(50, 5_000);
                std::thread::sleep(Duration::from_millis(ms));
            }
            Err(e) => return Err(e),
        }
    }
}

/// `backup recovery-key`.
pub(super) fn recovery_key_cmd(env: &mut Env<'_>, a: Args<'_>) -> Result<Outcome, CliError> {
    // Connect first: a server that is down or a caller that is not root is told before anything
    // else. Then the terminal: no terminal, no key is generated.
    let mut p = privd(env)?;
    if !env.prompt.has_terminal() {
        return Err(CliError::Declined(
            "no controlling terminal: the recovery key is shown on the terminal only, and none was generated"
                .into(),
        ));
    }
    let keys = store(env);
    let mut record = if a.new_repository {
        remedy_allowed(&keys, a.id)?;
        None
    } else {
        load(&keys, a.id)?
    };
    let mut moved = Vec::new();
    if a.new_repository {
        moved = move_aside(env, &mut p, a.id)?;
        record = None;
    }
    let mut remove_ids: Vec<[u8; 32]> = Vec::new();
    let result = issue(env, &mut p, &a, &keys, record, &moved, &mut remove_ids);
    if let Err(e) = &result {
        report_failure(env, &keys, &a, &moved, &remove_ids, e);
    }
    result
}

/// After a failure: what happened to the requested removals, and, if the records were moved
/// aside, how to put them back (whatever the failure was).
fn report_failure(
    env: &mut Env<'_>,
    keys: &KeysStore,
    a: &Args<'_>,
    moved: &[String],
    remove_ids: &[[u8; 32]],
    e: &CliError,
) {
    let mut text = String::new();
    if !remove_ids.is_empty()
        && !matches!(e, CliError::Usage(_) | CliError::NotFound(_))
        && let Some(rec) = load(keys, a.id).ok().flatten()
    {
        {
            let (gone, live): (Vec<String>, Vec<String>) =
                remove_ids.iter().map(|i| hex(i)).partition(|id| {
                    !rec.live().any(|k| k.rustic_key_id == *id) && !rec.unknown_key_ids.contains(id)
                });
            text.push_str(&format!(
                "hx-agent: requested removals that happened: {}; still live: {}\n",
                if gone.is_empty() {
                    "none".into()
                } else {
                    gone.join(", ")
                },
                if live.is_empty() {
                    "none".into()
                } else {
                    live.join(", ")
                },
            ));
        }
    }
    if !moved.is_empty() {
        let dir = env.config.state_dir.join("backup").join(a.id);
        // Moving `keys.json.old` back would overwrite a new repository's record: the hint is for
        // a failure before the key job wrote one (decision 63).
        if std::fs::symlink_metadata(dir.join("keys.json")).is_err() {
            text.push_str(&format!(
                "hx-agent: the old records were moved aside; to put them back, move each *.old file in {} back to its name ({})\n",
                dir.display(),
                moved.join(", ")
            ));
        } else {
            text.push_str(&format!(
                "hx-agent: a new repository was (or may have been) created; the *.old files in {} belong to the old one and must not be moved back over the new records ({})\n",
                dir.display(),
                moved.join(", ")
            ));
        }
    }
    let _ = std::io::Write::write_all(env.err, text.as_bytes());
}

/// Generates the key, shows it and reports what happened.
fn issue(
    env: &mut Env<'_>,
    p: &mut PrivdConn,
    a: &Args<'_>,
    keys: &KeysStore,
    record: Option<KeysRecord>,
    moved: &[String],
    remove_ids: &mut Vec<[u8; 32]>,
) -> Result<Outcome, CliError> {
    if !a.remove.is_empty() {
        let Some(rec) = &record else {
            return Err(CliError::NotFound(
                "this desktop has no record of keys, so there is nothing to remove".into(),
            ));
        };
        print_keys(env, rec);
        *remove_ids = resolve(rec, a.remove)?;
    }

    // The throwaway key pair: the secret half lives in this process only, until the box is open.
    let sk = OwnerSecretKey::generate()
        .map_err(|_| CliError::failed("cannot make a key pair: no randomness"))?;
    let started = p.simple(Command::GenerateRecoveryKey(
        pb::GenerateRecoveryKeyRequest {
            desktop_id: a.id.to_owned(),
            recipient_public_key: Some(sk.public_key().as_bytes().to_vec().into()),
            remove_key_ids: remove_ids.iter().map(|i| i.to_vec().into()).collect(),
            adopt_existing: a.adopt.then_some(true),
        },
    ))?;
    let R::GenerateRecoveryKey(g) = started else {
        return Err(unexpected("GenerateRecoveryKey"));
    };
    let job: [u8; 16] = g
        .job_id
        .as_ref()
        .try_into()
        .map_err(|_| CliError::failed("hx-privd returned a malformed job id"))?;
    let b = wait_for_box(p, a.id, &job)?;
    let recipient = match p.simple(Command::GetRecipientKey(pb::GetRecipientKeyRequest {}))? {
        R::GetRecipientKey(k) => RecipientPublicKey::from_bytes(&k.public_key)
            .map_err(|_| CliError::failed("hx-privd returned a malformed recipient key"))?,
        _ => return Err(unexpected("GetRecipientKey")),
    };
    let rustic: [u8; 32] = b
        .rustic_key_id
        .as_ref()
        .try_into()
        .map_err(|_| CliError::failed("hx-privd returned a malformed key id"))?;
    // A box that does not open is never shown.
    let key = open_recovery_key(&sk, &recipient, a.id, &job, &rustic, &b.sealed)
        .map_err(|_| CliError::failed("the recovery key box did not open; nothing was shown"))?;
    drop(sk);
    let shown = recovery_key::display(&key)
        .ok_or_else(|| CliError::failed("the recovery key has an unexpected form"))?;
    drop(key);
    let short = &hex(&rustic)[..16];
    let text = Zeroizing::new(format!(
        "\nRecovery key for desktop {} (key {short}):\n\n    {}\n\nWrite it down and keep it safe. It is shown once, it is not stored on this server, and without it a backup cannot be restored onto another server.\n\n",
        a.id,
        shown.as_str()
    ));
    env.prompt.show_secret(&text)?;
    drop(shown);
    drop(text);
    let _ = env
        .prompt
        .line("Press Enter when you have written it down: ");
    // Best effort: take the key off the screen and out of the scrollback.
    let _ = env.prompt.show_secret("\x1b[2J\x1b[3J\x1b[H");

    let kind = if g.kind == pb::BackupJobKind::Init as i32 {
        "INIT"
    } else {
        "KEYS"
    };
    // What actually happened: the record is re-read after the job (decision 60). A requested id
    // that is still live is reported and makes the command fail.
    let after = load(keys, a.id).ok().flatten();
    let removed: Vec<String> = remove_ids
        .iter()
        .map(|i| hex(i))
        .filter(|id| {
            after.as_ref().is_some_and(|r| {
                !r.live().any(|k| k.rustic_key_id == *id) && !r.unknown_key_ids.contains(id)
            })
        })
        .collect();
    let still_live: Vec<String> = remove_ids
        .iter()
        .map(|i| hex(i))
        .filter(|id| !removed.contains(id))
        .collect();
    let table = after.as_ref().map(keys_json).unwrap_or(json!(null));
    let mut text =
        format!("a recovery key was issued (key {short}); it was shown on the terminal only\n");
    if !removed.is_empty() {
        text.push_str(&format!("removed: {}\n", removed.join(", ")));
    }
    if a.adopt
        && let Some(r) = &after
        && !r.unknown_key_ids.is_empty()
    {
        text.push_str(&format!(
            "{} other key(s) of the repository are recorded as unknown; they count against the app's limit of recovery keys until you remove them (hx-agent backup recovery-key --remove <id>)\n",
            r.unknown_key_ids.len()
        ));
    }
    if !moved.is_empty() {
        text.push_str(&format!(
            "the old records were moved aside: {}\n",
            moved.join(", ")
        ));
    }
    let data = json!({
        "issued": true,
        "desktop": a.id,
        "job_id": hex(&job),
        "kind": kind,
        "rustic_key_id": hex(&rustic),
        "removed": removed,
        "still_live": still_live,
        "moved_aside": moved,
        "keys": table,
    });
    if !still_live.is_empty() {
        text.push_str(&format!(
            "NOT removed (still live): {}\n",
            still_live.join(", ")
        ));
        return Ok(Outcome {
            text,
            data,
            exit: crate::cli::error::exit::FAILED,
        });
    }
    Ok(Outcome::ok(text, data))
}
