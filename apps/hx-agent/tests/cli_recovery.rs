//! `hx-agent backup recovery-key` (docs/ipc.md 6.14, decisions 42 and 58): the parser, the flow
//! against a stand-in privd that seals a real box to the throwaway key the CLI sends, the key shown
//! on the terminal only (never on standard output or error, never in argv, environment, JSON), the
//! refusals before anything is generated (no terminal, bad ids), `--remove` with the table of
//! `keys.json`, `--adopt-existing`, `--new-repository`, and the exit codes.

mod cli_common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cli_common::*;
use hx_agent::cli::args::{Cmd, parse};
use hx_agent::privd::backup::keys::{BoxReadBy, KeysRecord, KeysStore};
use hx_agent::privd::backup::slot::BackupDirs;
use hx_crypto::recovery_key;
use hx_crypto::sealed::{OwnerPublicKey, RecipientSecretKey, seal_recovery_key};
use hx_ipc::privd::pb::{self, request::Command, response::Result as R};

const JOB: [u8; 16] = [0x42; 16];
const REC: [u8; 32] = [0x21; 32];
const HOST: [u8; 32] = [0x11; 32];

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The key the stand-in "issues": fixed, so the tests can search for it everywhere.
fn the_key() -> String {
    String::from_utf8(recovery_key::from_entropy(&[0x5a; 19]).to_vec()).unwrap()
}

fn shown_form() -> String {
    recovery_key::display(the_key().as_bytes())
        .unwrap()
        .to_string()
}

// ----- the parser ------------------------------------------------------------------------------

#[test]
fn the_parser_takes_a_desktop_remove_ids_and_the_two_remedies() {
    let p = parse(&args(&["backup", "recovery-key"])).unwrap();
    assert_eq!(
        p.cmd,
        Cmd::BackupRecoveryKey {
            id: "main".into(),
            remove: vec![],
            adopt: false,
            new_repository: false
        }
    );
    let a = "ab".repeat(32);
    let b = "CD".repeat(4);
    let p = parse(&args(&[
        "backup",
        "recovery-key",
        "--desktop",
        "work",
        "--remove",
        &format!("{a},{b}"),
        "--json",
    ]))
    .unwrap();
    assert!(p.json);
    assert_eq!(
        p.cmd,
        Cmd::BackupRecoveryKey {
            id: "work".into(),
            remove: vec![a.clone(), b.to_ascii_lowercase()],
            adopt: false,
            new_repository: false
        }
    );
    let p = parse(&args(&["backup", "recovery-key", "--adopt-existing"])).unwrap();
    assert!(matches!(p.cmd, Cmd::BackupRecoveryKey { adopt: true, .. }));
    let p = parse(&args(&["backup", "recovery-key", "--new-repository"])).unwrap();
    assert!(matches!(
        p.cmd,
        Cmd::BackupRecoveryKey {
            new_repository: true,
            ..
        }
    ));
}

#[test]
fn the_parser_refuses_bad_ids_too_many_ids_and_combinations_without_echoing_them() {
    let canary = "zzzz-canary-id";
    let five = (1..=5)
        .map(|i| format!("{i}").repeat(8))
        .collect::<Vec<_>>()
        .join(",");
    let dup = "ab".repeat(4);
    for bad in [
        vec!["backup", "recovery-key", "--remove", canary],
        vec!["backup", "recovery-key", "--remove", "abcdef"],
        vec!["backup", "recovery-key", "--remove", &"a".repeat(65)],
        vec!["backup", "recovery-key", "--remove", &five],
        vec![
            "backup",
            "recovery-key",
            "--remove",
            &format!("{dup},{dup}"),
        ],
        vec!["backup", "recovery-key", "--remove", ""],
        vec!["backup", "recovery-key", "--remove"],
        vec![
            "backup",
            "recovery-key",
            "--new-repository",
            "--adopt-existing",
        ],
        vec![
            "backup",
            "recovery-key",
            "--new-repository",
            "--remove",
            &dup,
        ],
        vec![
            "backup",
            "recovery-key",
            "--adopt-existing",
            "--remove",
            &dup,
        ],
        vec!["backup", "recovery-key", "extra"],
        vec!["backup", "recovery-key", "--desktop", "Bad Id"],
        vec!["backup", "recovery-key", "--key", "x"],
    ] {
        let e = parse(&args(&bad)).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{bad:?}");
        assert!(!e.message().contains(canary), "{}", e.message());
    }
}

// ----- the stand-in privd --------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Knobs {
    /// How many `UNAVAILABLE` answers `GetRecoveryKeyBox` gives first.
    not_ready: usize,
    /// Seal the box with this recipient key instead of the one `GetRecipientKey` reports.
    wrong_sealer: bool,
    /// `GetRecoveryKeyBox` answers `REPOSITORY_EXISTS`.
    repository_exists: bool,
    /// `BackupStatus` reports a running job.
    job_running: bool,
    /// `GenerateRecoveryKey` does not apply the removals it was asked for.
    ignore_removals: bool,
    /// `GenerateRecoveryKey` writes the new repository's `keys.json`, as an INIT does.
    write_record: bool,
}

struct Stand {
    _dir: tempfile::TempDir,
    cfg: hx_agent::cli::Config,
    p: ScriptedPrivd,
}

async fn stand(knobs: Knobs) -> Stand {
    let dir = private_tempdir();
    let sealer = Arc::new(RecipientSecretKey::generate().unwrap());
    let other = Arc::new(RecipientSecretKey::generate().unwrap());
    let to: Arc<Mutex<Option<OwnerPublicKey>>> = Arc::default();
    let polls = Arc::new(AtomicUsize::new(0));
    let state = dir.path().join("state");
    let h: PrivdHandler = Arc::new(move |req, _s| {
        let state = state.clone();
        let (sealer, other, to, polls, knobs) = (
            sealer.clone(),
            other.clone(),
            to.clone(),
            polls.clone(),
            knobs.clone(),
        );
        Box::pin(async move {
            let r = match req.command {
                Some(Command::GenerateRecoveryKey(g)) => {
                    if let Some(pk) = &g.recipient_public_key {
                        *to.lock().unwrap() = Some(OwnerPublicKey::from_bytes(pk).unwrap());
                    }
                    if knobs.write_record {
                        let store = KeysStore::new(
                            BackupDirs::new(&state),
                            Arc::new(hx_agent::privd::backup::clock::ManualMono::new()),
                        );
                        store
                            .update("main", |r| {
                                let mut rec = KeysRecord::new(&HOST, 1_800_000_000);
                                rec.issue(&hex(&REC), &hex(&JOB), 1_800_000_001);
                                *r = Some(rec);
                            })
                            .unwrap();
                    }
                    // What the real job does to the record before the box exists.
                    if !g.remove_key_ids.is_empty() && !knobs.ignore_removals {
                        let store = KeysStore::new(
                            BackupDirs::new(&state),
                            Arc::new(hx_agent::privd::backup::clock::ManualMono::new()),
                        );
                        store
                            .update("main", |r| {
                                if let Some(rec) = r {
                                    for id in &g.remove_key_ids {
                                        rec.mark_removed(&hex(id));
                                    }
                                }
                            })
                            .unwrap();
                    }
                    R::GenerateRecoveryKey(pb::GenerateRecoveryKeyResult {
                        job_id: Bytes::copy_from_slice(&JOB),
                        kind: pb::BackupJobKind::Init as i32,
                    })
                }
                Some(Command::GetRecoveryKeyBox(_)) => {
                    if knobs.repository_exists {
                        R::Error(pb::Error {
                            code: pb::ErrorCode::FailedPrecondition as i32,
                            detail: pb::ErrorDetail::RepositoryExists as i32,
                            message: "the repository already exists in Drive".into(),
                            retryable: false,
                            retry_after_ms: 0,
                            stage: None,
                        })
                    } else if polls.fetch_add(1, Ordering::SeqCst) < knobs.not_ready {
                        R::Error(pb::Error {
                            code: pb::ErrorCode::Unavailable as i32,
                            detail: pb::ErrorDetail::Unspecified as i32,
                            message: "the recovery key is not ready yet".into(),
                            retryable: true,
                            retry_after_ms: 1,
                            stage: None,
                        })
                    } else {
                        let to = to.lock().unwrap().expect("generate came first");
                        let key = the_key();
                        let signer = if knobs.wrong_sealer { &other } else { &sealer };
                        let sealed =
                            seal_recovery_key(signer, &to, "main", &JOB, &REC, key.as_bytes())
                                .unwrap();
                        R::GetRecoveryKeyBox(pb::GetRecoveryKeyBoxResult {
                            rustic_key_id: Bytes::copy_from_slice(&REC),
                            sealed: sealed.into(),
                            recipient_key_id: to.key_id(),
                        })
                    }
                }
                Some(Command::GetRecipientKey(_)) => {
                    R::GetRecipientKey(pb::GetRecipientKeyResult {
                        key_id: sealer.public_key().key_id(),
                        public_key: Bytes::copy_from_slice(sealer.public_key().as_bytes()),
                        owner_key_enrolled: false,
                    })
                }
                Some(Command::BackupStatus(_)) => R::BackupStatus(pb::BackupStatusResult {
                    current: knobs.job_running.then(|| pb::BackupJob {
                        job_id: Bytes::from(vec![7u8; 16]),
                        kind: pb::BackupJobKind::Backup as i32,
                        state: pb::BackupJobState::Running as i32,
                        started_unix: 1_800_000_000,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                other => panic!("unexpected {other:?}"),
            };
            r.into()
        })
    });
    let p = ScriptedPrivd::start(dir.path(), "p.sock", PrivdOptions::default(), h).await;
    let mut cfg = unreachable_config(dir.path());
    cfg.privd_socket = p.path.clone();
    Stand { _dir: dir, cfg, p }
}

/// The fault switches of `--new-repository` are process-wide: the tests that move records hold
/// this lock (so threads of one `cargo test` process do not see each other's faults), and the
/// guard resets the switches when the test ends, even by a panic.
static MOVE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Faults;

impl Drop for Faults {
    fn drop(&mut self) {
        *hx_agent::cli::RENAME_FAULT.lock().unwrap() = None;
        hx_agent::cli::ROLLBACK_FAULT.store(false, Ordering::SeqCst);
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

// ----- the flow --------------------------------------------------------------------------------------

#[tokio::test]
async fn the_key_is_generated_for_a_throwaway_recipient_and_shown_on_the_terminal_only() {
    let s = stand(Knobs {
        not_ready: 2,
        ..Default::default()
    })
    .await;
    let (r, shown) = cli_tty(&s.cfg, &["backup", "recovery-key"], &[""]).await;
    assert_eq!(r.code, 0, "{r:?}");
    // The calls: generate, three polls (two not ready), the recipient key.
    assert_eq!(
        s.p.commands(),
        [
            "GenerateRecoveryKey",
            "GetRecoveryKeyBox",
            "GetRecoveryKeyBox",
            "GetRecoveryKeyBox",
            "GetRecipientKey"
        ]
    );
    let reqs = s.p.requests.lock().unwrap().clone();
    let Some(Command::GenerateRecoveryKey(g)) = &reqs[0].command else {
        panic!()
    };
    assert_eq!(g.desktop_id, "main");
    assert_eq!(g.recipient_public_key.as_ref().map(Bytes::len), Some(32));
    assert!(g.remove_key_ids.is_empty() && g.adopt_existing.is_none());
    assert!(
        reqs[0].secret_slots.is_empty(),
        "no secret travels to privd"
    );
    assert!(s.p.secrets.lock().unwrap().is_empty());
    // The key is on the terminal, in groups, and nowhere else.
    let on_tty = shown.join("");
    assert!(on_tty.contains(&shown_form()), "{on_tty}");
    let key = the_key();
    for text in [&r.stdout, &r.stderr] {
        assert!(
            !text.contains(&key) && !text.contains(&shown_form()),
            "{text}"
        );
    }
    assert!(
        r.asked
            .iter()
            .all(|q| !q.contains(&key) && !q.contains(&shown_form()))
    );
    for body in s.p.encoded.lock().unwrap().iter() {
        assert!(!contains(body, key.as_bytes()), "a request carries the key");
    }
    // The operator was asked to press Enter after writing it down.
    assert!(
        r.asked.iter().any(|q| q.starts_with("line: ")),
        "{:?}",
        r.asked
    );
    assert!(
        r.stdout.contains("shown on the terminal only"),
        "{}",
        r.stdout
    );
}

#[tokio::test]
async fn json_mode_carries_the_ids_and_never_the_key() {
    let s = stand(Knobs::default()).await;
    let (r, shown) = cli_tty(&s.cfg, &["backup", "recovery-key", "--json"], &[""]).await;
    assert_eq!(r.code, 0, "{r:?}");
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["command"], "backup recovery-key");
    assert_eq!(v["data"]["issued"], true);
    assert_eq!(v["data"]["kind"], "INIT");
    assert_eq!(v["data"]["job_id"], hex(&JOB));
    assert_eq!(v["data"]["rustic_key_id"], hex(&REC));
    assert_eq!(v["data"]["desktop"], "main");
    assert!(!r.stdout.contains(&the_key()) && !r.stdout.contains(&shown_form()));
    assert!(
        shown.join("").contains(&shown_form()),
        "still on the terminal"
    );
}

#[tokio::test]
async fn without_a_terminal_no_key_is_generated() {
    let s = stand(Knobs::default()).await;
    // The scripted prompter of `cli` has no terminal: exit 8, and nothing but the handshake.
    let r = cli(&s.cfg, &["backup", "recovery-key"], &[], &[]).await;
    assert_eq!(r.code, 8, "{r:?}");
    assert!(r.stderr.contains("terminal"), "{}", r.stderr);
    assert!(s.p.commands().is_empty(), "{:?}", s.p.commands());
}

#[tokio::test]
async fn a_box_that_does_not_open_is_never_shown() {
    let s = stand(Knobs {
        wrong_sealer: true,
        ..Default::default()
    })
    .await;
    let (r, shown) = cli_tty(&s.cfg, &["backup", "recovery-key"], &[""]).await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(shown.is_empty(), "nothing was shown: {shown:?}");
    assert!(!r.stderr.contains(&the_key()) && !r.stdout.contains(&the_key()));
}

#[tokio::test]
async fn an_init_that_found_the_repository_is_reported_with_its_remedy_and_shows_nothing() {
    let s = stand(Knobs {
        repository_exists: true,
        ..Default::default()
    })
    .await;
    let (r, shown) = cli_tty(&s.cfg, &["backup", "recovery-key"], &[""]).await;
    assert_eq!(r.code, 4, "{r:?}");
    assert!(shown.is_empty());
    assert!(r.stderr.contains("already exists"), "{}", r.stderr);
    assert_eq!(s.p.commands(), ["GenerateRecoveryKey", "GetRecoveryKeyBox"]);
}

#[tokio::test]
async fn adopt_existing_is_passed_through() {
    let s = stand(Knobs::default()).await;
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--adopt-existing"],
        &[""],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    let reqs = s.p.requests.lock().unwrap().clone();
    let Some(Command::GenerateRecoveryKey(g)) = &reqs[0].command else {
        panic!()
    };
    assert_eq!(g.adopt_existing, Some(true));
}

// ----- --remove and the table of keys.json -------------------------------------------------------

fn seed_keys(s: &Stand, f: impl FnOnce(&mut KeysRecord)) {
    let store = KeysStore::new(
        BackupDirs::new(&s.cfg.state_dir),
        Arc::new(hx_agent::privd::backup::clock::ManualMono::new()),
    );
    store
        .update("main", |r| {
            let mut rec = KeysRecord::new(&HOST, 1_800_000_000);
            f(&mut rec);
            *r = Some(rec);
        })
        .unwrap();
}

#[tokio::test]
async fn remove_prints_the_live_keys_first_and_resolves_a_prefix() {
    let s = stand(Knobs::default()).await;
    seed_keys(&s, |r| {
        r.issue(&hex(&[0xA1; 32]), &hex(&[1; 16]), 1_800_000_100);
        r.issue(&hex(&[0xB2; 32]), &hex(&[2; 16]), 1_800_000_200);
        r.recovery_keys[0].confirmed = true;
        r.recovery_keys[1].box_read_by = BoxReadBy::Gateway;
        r.unknown_key_ids.push(hex(&[0xC3; 32]));
    });
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--remove", "b2b2b2b2,c3c3c3c3c3"],
        &[""],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    // The table came before anything was sent, with the three facts of every live key.
    assert!(r.stdout.contains(&hex(&[0xA1; 32])), "{}", r.stdout);
    assert!(r.stdout.contains("issued 1800000100"));
    assert!(r.stdout.contains("confirmed by the owner") && r.stdout.contains("not confirmed"));
    assert!(r.stdout.contains("read by gateway") && r.stdout.contains("not read"));
    assert!(
        r.stdout.contains(&hex(&[0xC3; 32])),
        "the unknown key is listed too"
    );
    let reqs = s.p.requests.lock().unwrap().clone();
    let Some(Command::GenerateRecoveryKey(g)) = &reqs[0].command else {
        panic!()
    };
    assert_eq!(
        g.remove_key_ids,
        vec![
            Bytes::copy_from_slice(&[0xB2; 32]),
            Bytes::copy_from_slice(&[0xC3; 32])
        ]
    );
}

#[tokio::test]
async fn an_id_that_matches_nothing_or_two_keys_stops_before_anything_is_sent() {
    let s = stand(Knobs::default()).await;
    seed_keys(&s, |r| {
        r.issue(&hex(&[0xA1; 32]), &hex(&[1; 16]), 1);
        r.issue(&format!("a1{}", "00".repeat(31)), &hex(&[2; 16]), 2);
    });
    for (ids, code) in [
        ("deadbeef", 5), // nothing
        ("a1", 2),       // too short: a parse error
    ] {
        let (r, _) = cli_tty(&s.cfg, &["backup", "recovery-key", "--remove", ids], &[""]).await;
        assert_eq!(r.code, code, "{ids}: {r:?}");
    }
    // Two different keys, two different prefixes.
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--remove", "a1000000,a1a1a1a1"],
        &[""],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    // A prefix of both ("a1" is too short, so build two that share eight digits).
    let s2 = stand(Knobs::default()).await;
    seed_keys(&s2, |r| {
        r.issue(
            &format!("{}{}", "ab".repeat(4), "01".repeat(28)),
            &hex(&[1; 16]),
            1,
        );
        r.issue(
            &format!("{}{}", "ab".repeat(4), "02".repeat(28)),
            &hex(&[2; 16]),
            2,
        );
    });
    let (r, _) = cli_tty(
        &s2.cfg,
        &["backup", "recovery-key", "--remove", &"ab".repeat(4)],
        &[""],
    )
    .await;
    assert_eq!(r.code, 5, "ambiguous: {r:?}");
    assert!(s2.p.commands().is_empty());
    // No record at all: nothing to remove.
    let s3 = stand(Knobs::default()).await;
    let (r, _) = cli_tty(
        &s3.cfg,
        &["backup", "recovery-key", "--remove", &"ab".repeat(4)],
        &[""],
    )
    .await;
    assert_eq!(r.code, 5, "{r:?}");
    assert!(s3.p.commands().is_empty());
}

// ----- --new-repository ----------------------------------------------------------------------------

fn records_dir(s: &Stand) -> std::path::PathBuf {
    s.cfg.state_dir.join("backup/main")
}

fn seed_all_records(s: &Stand) {
    seed_keys(s, |r| {
        r.issue(&hex(&REC), &hex(&JOB), 1);
        r.repository_missing = true;
    });
    for n in ["completed.json", "history.json", "resume.json"] {
        std::fs::write(records_dir(s).join(n), b"{}").unwrap();
    }
}

#[tokio::test]
async fn new_repository_moves_the_old_records_aside_after_a_yes_and_then_generates() {
    let _lock = MOVE_LOCK.lock().await;
    let s = stand(Knobs::default()).await;
    seed_all_records(&s);
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository", "--json"],
        &["yes", ""],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    let d = records_dir(&s);
    for n in ["keys.json", "completed.json", "history.json", "resume.json"] {
        assert!(!d.join(n).exists(), "{n} was moved");
        assert!(d.join(format!("{n}.old")).exists(), "{n}.old");
    }
    assert_eq!(r.json()["data"]["moved_aside"].as_array().unwrap().len(), 4);
    assert_eq!(
        s.p.commands(),
        [
            "BackupStatus",
            "GenerateRecoveryKey",
            "GetRecoveryKeyBox",
            "GetRecipientKey"
        ]
    );
}

#[tokio::test]
async fn new_repository_needs_a_yes_no_job_and_no_earlier_old_file() {
    let _lock = MOVE_LOCK.lock().await;
    // Declined: nothing moves, nothing is generated.
    let s = stand(Knobs::default()).await;
    seed_all_records(&s);
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["no"],
    )
    .await;
    assert_eq!(r.code, 8, "{r:?}");
    assert!(records_dir(&s).join("keys.json").exists());
    assert_eq!(s.p.commands(), ["BackupStatus"]);
    // A job is running.
    let s = stand(Knobs {
        job_running: true,
        ..Default::default()
    })
    .await;
    seed_all_records(&s);
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes"],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(records_dir(&s).join("keys.json").exists());
    // An older .old file is never overwritten.
    let s = stand(Knobs::default()).await;
    seed_all_records(&s);
    std::fs::write(records_dir(&s).join("completed.json.old"), b"older").unwrap();
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes"],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(r.stderr.contains("already exists"), "{}", r.stderr);
    assert!(records_dir(&s).join("keys.json").exists(), "nothing moved");
    assert_eq!(
        std::fs::read(records_dir(&s).join("completed.json.old")).unwrap(),
        b"older"
    );
}

#[tokio::test]
async fn what_is_reported_is_what_happened_and_a_dropped_id_fails_the_command() {
    let keys = |s: &Stand| {
        seed_keys(s, |r| {
            r.issue(&hex(&[0xA1; 32]), &hex(&[1; 16]), 1);
            r.issue(&hex(&[0xB2; 32]), &hex(&[2; 16]), 2);
            r.recovery_keys[0].confirmed = true;
            r.unknown_key_ids.push(hex(&[0xC3; 32]));
        })
    };
    // Honoured: the ids are reported as removed, with the table in JSON.
    let s = stand(Knobs::default()).await;
    keys(&s);
    let (r, _) = cli_tty(
        &s.cfg,
        &[
            "backup",
            "recovery-key",
            "--remove",
            "b2b2b2b2,c3c3c3c3",
            "--json",
        ],
        &[""],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    let v = r.json();
    let removed = v["data"]["removed"].as_array().unwrap();
    assert_eq!(removed.len(), 2, "{v}");
    assert!(v["data"]["still_live"].as_array().unwrap().is_empty());
    assert_eq!(v["data"]["keys"]["host_key_id"], hex(&HOST));
    let live = v["data"]["keys"]["recovery_keys"].as_array().unwrap();
    assert_eq!(live.len(), 1, "only the first key is live now: {v}");
    assert_eq!(live[0]["confirmed"], true);
    assert!(
        v["data"]["keys"]["unknown_key_ids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(v["data"].get("removal_requested").is_none());
    // Not honoured (the job dropped them): exit 1 naming each id that is still live.
    let s = stand(Knobs {
        ignore_removals: true,
        ..Default::default()
    })
    .await;
    keys(&s);
    let (r, shown) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--remove", "b2b2b2b2"],
        &[""],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(
        r.stdout.contains("NOT removed (still live)"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains(&hex(&[0xB2; 32])));
    assert!(!r.stdout.contains("removed: "), "{}", r.stdout);
    assert!(
        shown.join("").contains(&shown_form()),
        "the key was still shown"
    );
}

#[tokio::test]
async fn two_prefixes_of_one_key_are_refused_before_anything_is_sent() {
    let s = stand(Knobs::default()).await;
    seed_keys(&s, |r| r.issue(&hex(&[0xA1; 32]), &hex(&[1; 16]), 1));
    let (r, _) = cli_tty(
        &s.cfg,
        &[
            "backup",
            "recovery-key",
            "--remove",
            "a1a1a1a1,a1a1a1a1a1a1",
        ],
        &[""],
    )
    .await;
    assert_eq!(r.code, 2, "{r:?}");
    assert!(s.p.commands().is_empty(), "{:?}", s.p.commands());
}

#[tokio::test]
async fn new_repository_is_refused_on_a_healthy_record_and_allowed_on_a_corrupt_one() {
    let _lock = MOVE_LOCK.lock().await;
    // A healthy record: the repository is there; nothing moves and nothing is sent.
    let s = stand(Knobs::default()).await;
    seed_keys(&s, |r| r.issue(&hex(&REC), &hex(&JOB), 1));
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes"],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(r.stderr.contains("repository is there"), "{}", r.stderr);
    assert!(records_dir(&s).join("keys.json").exists());
    assert!(s.p.commands().is_empty());
    // No record at all: nothing to set aside.
    let s = stand(Knobs::default()).await;
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes"],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(s.p.commands().is_empty());
    // A corrupt record cannot say anything: the remedy is allowed and moves it aside.
    let s = stand(Knobs::default()).await;
    std::fs::create_dir_all(records_dir(&s)).unwrap();
    std::fs::write(records_dir(&s).join("keys.json"), b"{ not json").unwrap();
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes", ""],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    assert!(records_dir(&s).join("keys.json.old").exists());
}

#[tokio::test]
async fn a_repository_that_exists_after_the_move_is_told_how_to_put_the_records_back() {
    let _lock = MOVE_LOCK.lock().await;
    let s = stand(Knobs {
        repository_exists: true,
        ..Default::default()
    })
    .await;
    seed_all_records(&s);
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes", ""],
    )
    .await;
    assert_eq!(r.code, 4, "{r:?}");
    assert!(r.stderr.contains("put them back"), "{}", r.stderr);
    assert!(r.stderr.contains("keys.json"), "{}", r.stderr);
    assert!(records_dir(&s).join("keys.json.old").exists());
}

#[tokio::test]
async fn a_failed_key_job_still_reports_which_removals_happened_and_the_way_back() {
    let _lock = MOVE_LOCK.lock().await;
    // The job removed the ids and then the box could not be had: the CLI says so.
    let s = stand(Knobs {
        repository_exists: true,
        ..Default::default()
    })
    .await;
    seed_keys(&s, |r| {
        r.issue(&hex(&[0xA1; 32]), &hex(&[1; 16]), 1);
        r.issue(&hex(&[0xB2; 32]), &hex(&[2; 16]), 2);
        r.recovery_keys[0].confirmed = true;
        r.repository_missing = true;
    });
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--remove", "b2b2b2b2"],
        &[""],
    )
    .await;
    assert_eq!(r.code, 4, "{r:?}");
    assert!(
        r.stderr.contains("requested removals that happened"),
        "{}",
        r.stderr
    );
    assert!(r.stderr.contains(&hex(&[0xB2; 32])), "{}", r.stderr);
    // Any failure after a move-aside says how to put the files back, not only REPOSITORY_EXISTS.
    let s = stand(Knobs {
        wrong_sealer: true,
        ..Default::default()
    })
    .await;
    seed_all_records(&s);
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes", ""],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(r.stderr.contains("put them back"), "{}", r.stderr);
}

#[tokio::test]
async fn a_move_aside_that_fails_is_rolled_back_and_a_failed_rollback_is_reported() {
    let _lock = MOVE_LOCK.lock().await;
    let _faults = Faults;
    // Each nextest test is its own process, so the switches do not reach other tests.
    // Rolled back: the third record cannot be moved, the first two are put back.
    let s = stand(Knobs::default()).await;
    seed_all_records(&s);
    *hx_agent::cli::RENAME_FAULT.lock().unwrap() = Some("history.json");
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes"],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(r.stderr.contains("nothing was changed"), "{}", r.stderr);
    for n in ["keys.json", "completed.json", "history.json", "resume.json"] {
        assert!(records_dir(&s).join(n).exists(), "{n} is back");
        assert!(!records_dir(&s).join(format!("{n}.old")).exists());
    }
    assert!(s.p.commands().len() <= 1, "no key was generated");
    // The rollback fails too: the command says what is stuck and never claims nothing changed.
    hx_agent::cli::ROLLBACK_FAULT.store(true, std::sync::atomic::Ordering::SeqCst);
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes"],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(r.stderr.contains("could not be moved back"), "{}", r.stderr);
    assert!(!r.stderr.contains("nothing was changed"), "{}", r.stderr);
    assert!(r.stderr.contains("completed.json.old"), "{}", r.stderr);
}

#[tokio::test]
async fn adopt_existing_tells_the_operator_that_unknown_keys_count_against_the_limit() {
    let s = stand(Knobs::default()).await;
    // The stand does not write a record; seed one with unknown keys as a real adoption would.
    seed_keys(&s, |r| r.unknown_key_ids.push(hex(&[0xC3; 32])));
    let (r, _) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--adopt-existing"],
        &[""],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    assert!(
        r.stdout.contains("count against the app's limit"),
        "{}",
        r.stdout
    );
}

#[tokio::test]
async fn once_a_new_repositorys_record_exists_the_old_files_are_not_to_be_moved_back() {
    let _lock = MOVE_LOCK.lock().await;
    // The INIT wrote the new keys.json, then the box did not open: moving keys.json.old back
    // would overwrite the new record.
    let s = stand(Knobs {
        write_record: true,
        wrong_sealer: true,
        ..Default::default()
    })
    .await;
    seed_all_records(&s);
    let (r, shown) = cli_tty(
        &s.cfg,
        &["backup", "recovery-key", "--new-repository"],
        &["yes", ""],
    )
    .await;
    assert_eq!(r.code, 1, "{r:?}");
    assert!(shown.is_empty());
    assert!(
        r.stderr
            .contains("must not be moved back over the new records"),
        "{}",
        r.stderr
    );
    assert!(!r.stderr.contains("put them back"), "{}", r.stderr);
    assert!(records_dir(&s).join("keys.json").exists());
    assert!(records_dir(&s).join("keys.json.old").exists());
}
