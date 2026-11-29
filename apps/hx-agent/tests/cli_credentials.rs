//! `hx-agent owner enrol` and `hx-agent backup drive-token` (docs/ipc.md 5.2, 6.13, 6.14; decision
//! 49): the argument parser (no secret in argv, no echo of what was typed), the hidden prompt
//! (scripted), what reaches privd (a plain `DRIVE_TOKEN` secret frame and nothing else), the error
//! mapping and exit codes, and the two commands against the real `Daemon`.

mod cli_common;

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;

use cli_common::*;
use hx_agent::cli::args::{Cmd, parse};
use hx_agent::privd::testing::{FakeIncus, FakeProbe, FakeRunner, Harness};
use hx_crypto::sealed::{OwnerSecretKey, key_id};
use hx_ipc::privd::pb::{self, request::Command, response::Result as R};

const TOKEN: &[u8] = b"1//0gFAKE-cli-refresh-token_value-9876";
const KEY: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00112233445566778899aabbccddeeff0";

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

fn hex_key(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ----- the parser --------------------------------------------------------------------------------

#[test]
fn owner_enrol_takes_one_public_key_in_hex_and_an_optional_replace() {
    let key = [0xabu8; 32];
    let text = hex_key(&key);
    let p = parse(&args(&["owner", "enrol", &text])).unwrap();
    assert_eq!(
        p.cmd,
        Cmd::OwnerEnrol {
            key,
            replace: false
        }
    );
    // Either case, the flag anywhere, --json anywhere.
    let p = parse(&args(&[
        "--json",
        "owner",
        "enrol",
        "--replace",
        &text.to_uppercase(),
    ]))
    .unwrap();
    assert!(p.json);
    assert_eq!(p.cmd, Cmd::OwnerEnrol { key, replace: true });
    let p = parse(&args(&["owner", "enrol", &text, "--replace"])).unwrap();
    assert_eq!(p.cmd, Cmd::OwnerEnrol { key, replace: true });
}

#[test]
fn owner_enrol_refuses_anything_that_is_not_64_hex_digits_without_echoing_it() {
    let canary = "zzzz-not-a-key-canary";
    for bad in [
        "",
        "abc",
        canary,
        &"g".repeat(64),
        &"a".repeat(63),
        &"a".repeat(65),
        &format!("0x{}", "a".repeat(62)),
        &format!("{} ", "a".repeat(63)),
    ] {
        let e = parse(&args(&["owner", "enrol", bad])).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{bad:?}");
        assert!(!e.message().contains(canary), "{}", e.message());
        assert!(!e.message().contains(bad) || bad.is_empty());
    }
    for bad in [
        &["owner", "enrol"][..],
        &["owner"],
        &["owner", "enrol", &"a".repeat(64), "extra"],
        &["owner", "enrol", &"a".repeat(64), "--force"],
        &["owner", "remove"],
    ] {
        assert_eq!(parse(&args(bad)).unwrap_err().exit_code(), 2, "{bad:?}");
    }
}

#[test]
fn drive_token_takes_only_a_desktop_option_and_refuses_every_way_to_pass_the_token() {
    let p = parse(&args(&["backup", "drive-token"])).unwrap();
    assert_eq!(p.cmd, Cmd::BackupDriveToken { id: "main".into() });
    let p = parse(&args(&["backup", "drive-token", "--desktop", "work"])).unwrap();
    assert_eq!(p.cmd, Cmd::BackupDriveToken { id: "work".into() });
    let p = parse(&args(&[
        "backup",
        "drive-token",
        "--desktop=work",
        "--json",
    ]))
    .unwrap();
    assert!(p.json);
    let canary = "1//0gCANARY-token-in-argv";
    for bad in [
        vec!["backup", "drive-token", "--token", canary],
        vec!["backup", "drive-token", &format!("--token={canary}")],
        vec!["backup", "drive-token", "--refresh-token", canary],
        vec!["backup", "drive-token", "--drive-token", canary],
        vec!["backup", "drive-token", "--stdin"],
        vec!["backup", "drive-token", "--file", "/tmp/x"],
        vec!["backup", "drive-token", "--from-file=/tmp/x"],
    ] {
        let e = parse(&args(&bad)).unwrap_err();
        assert_eq!(e.exit_code(), 2, "{bad:?}");
        assert!(e.message().contains("hidden prompt"), "{}", e.message());
        assert!(!e.message().contains(canary), "{}", e.message());
    }
    // A token typed as a positional argument is refused, and not repeated.
    let e = parse(&args(&["backup", "drive-token", canary])).unwrap_err();
    assert_eq!(e.exit_code(), 2);
    assert!(!e.message().contains(canary), "{}", e.message());
    for bad in [
        &["backup"][..],
        &["backup", "recovery-key"],
        &["backup", "drive-token", "--desktop", "Bad Id"],
        &["backup", "drive-token", "--desktop"],
    ] {
        assert_eq!(parse(&args(bad)).unwrap_err().exit_code(), 2, "{bad:?}");
    }
}

// ----- against a stand-in privd ---------------------------------------------------------------

async fn stack(
    answer: impl Fn(&pb::Request) -> pb::response::Result + Send + Sync + 'static,
) -> (tempfile::TempDir, hx_agent::cli::Config, ScriptedPrivd) {
    let dir = private_tempdir();
    let h: PrivdHandler = Arc::new(move |req, _s| {
        let r = answer(&req);
        Box::pin(async move { r.into() })
    });
    let p = ScriptedPrivd::start(dir.path(), "p.sock", PrivdOptions::default(), h).await;
    let mut cfg = unreachable_config(dir.path());
    cfg.privd_socket = p.path.clone();
    (dir, cfg, p)
}

fn set_ok(replaced: bool) -> impl Fn(&pb::Request) -> pb::response::Result + Send + Sync {
    move |_| R::SetBackupCredentials(pb::SetBackupCredentialsResult { replaced })
}

#[tokio::test]
async fn the_token_travels_only_as_a_plain_secret_frame_of_set_backup_credentials() {
    let (_d, cfg, p) = stack(set_ok(false)).await;
    let r = cli(&cfg, &["backup", "drive-token"], &[TOKEN], &[]).await;
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(r.stdout.trim(), "the drive token was stored");
    // One request, for the default desktop, with one plain DRIVE_TOKEN slot.
    assert_eq!(p.commands(), ["SetBackupCredentials"]);
    let reqs = p.requests.lock().unwrap().clone();
    let Some(Command::SetBackupCredentials(c)) = &reqs[0].command else {
        panic!("{reqs:?}")
    };
    assert_eq!(c.desktop_id, "main");
    assert_eq!(reqs[0].secret_slots.len(), 1);
    let slot = &reqs[0].secret_slots[0];
    assert_eq!(slot.kind, pb::SecretKind::DriveToken as i32);
    assert!(!slot.sealed);
    assert_eq!(slot.length as usize, TOKEN.len());
    assert!(slot.upload_nonce.is_empty() && slot.signer_key_id == 0);
    // Exactly the token as the frame; nowhere else.
    let secrets = p.secrets.lock().unwrap().clone();
    assert_eq!(secrets.len(), 1);
    assert_eq!((secrets[0].1, secrets[0].2.as_slice()), (0, TOKEN));
    for body in p.encoded.lock().unwrap().iter() {
        assert!(!contains(body, TOKEN), "a request body carries the token");
    }
    assert!(!contains(r.stdout.as_bytes(), TOKEN) && !contains(r.stderr.as_bytes(), TOKEN));
    assert!(r.asked.iter().all(|q| !contains(q.as_bytes(), TOKEN)));
    assert_eq!(
        r.asked.len(),
        1,
        "one hidden prompt, nothing else: {:?}",
        r.asked
    );
    assert!(r.asked[0].starts_with("secret: "));
    for f in ["/proc/self/cmdline", "/proc/self/environ"] {
        let data = std::fs::read(f).unwrap_or_default();
        assert!(!contains(&data, TOKEN), "{f} contains the token");
    }
}

#[tokio::test]
async fn the_json_envelope_says_stored_and_replaced_and_never_shows_the_token() {
    let (_d, cfg, _p) = stack(set_ok(true)).await;
    let r = cli(
        &cfg,
        &["backup", "drive-token", "--desktop", "main", "--json"],
        &[TOKEN],
        &[],
    )
    .await;
    assert_eq!(r.code, 0, "{r:?}");
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["command"], "backup drive-token");
    assert_eq!(v["data"]["stored"], true);
    assert_eq!(v["data"]["replaced"], true);
    assert_eq!(v["data"]["desktop"], "main");
    assert!(!r.stdout.contains("FAKE-cli"));
    let (_d, cfg, _p) = stack(set_ok(true)).await;
    let r = cli(&cfg, &["backup", "drive-token"], &[TOKEN], &[]).await;
    assert!(r.stdout.contains("replaced"), "{}", r.stdout);
}

#[tokio::test]
async fn a_value_that_is_not_a_token_is_refused_before_anything_is_sent() {
    for bad in [
        &b"short"[..],
        b"has a space in it, 16+ chars",
        br#"quote"in-the-middle-of-token"#,
        b"",
    ] {
        let (_d, cfg, p) = stack(set_ok(false)).await;
        let r = cli(&cfg, &["backup", "drive-token"], &[bad], &[]).await;
        assert_eq!(r.code, 2, "{bad:?}: {r:?}");
        assert!(p.commands().is_empty(), "nothing was sent");
        assert!(p.secrets.lock().unwrap().is_empty());
        assert!(!r.stderr.contains("has a space"), "{}", r.stderr);
    }
    // A token longer than 1024 bytes stops the prompt itself.
    let (_d, cfg, p) = stack(set_ok(false)).await;
    let long = vec![b'a'; 1025];
    let r = cli(&cfg, &["backup", "drive-token"], &[&long], &[]).await;
    assert_eq!(r.code, 2, "{r:?}");
    assert!(p.commands().is_empty());
}

#[tokio::test]
async fn without_a_terminal_nothing_is_asked_and_nothing_is_sent() {
    let (_d, cfg, p) = stack(set_ok(false)).await;
    // The scripted prompter has no answer: the same error as a missing /dev/tty (exit 8).
    let r = cli(&cfg, &["backup", "drive-token"], &[], &[]).await;
    assert_eq!(r.code, 8, "{r:?}");
    assert!(p.commands().is_empty());
}

#[tokio::test]
async fn refusals_of_privd_map_to_the_documented_exit_codes_and_texts() {
    for (code, msg, want_exit) in [
        (
            pb::ErrorCode::ResourceExhausted,
            "a BACKUP job is running; try again later",
            4,
        ),
        (
            pb::ErrorCode::FailedPrecondition,
            "the sealing unit is not set up on this server",
            4,
        ),
        (
            pb::ErrorCode::Unavailable,
            "the sealing unit did not seal",
            3,
        ),
        (pb::ErrorCode::NotFound, "unknown desktop", 5),
        (pb::ErrorCode::PermissionDenied, "no", 4),
    ] {
        let (_d, cfg, _p) = stack(move |_| privd_error(code, msg)).await;
        let r = cli(&cfg, &["backup", "drive-token"], &[TOKEN], &[]).await;
        assert_eq!(r.code, want_exit, "{code:?}: {r:?}");
        assert!(r.stderr.contains(msg), "{}", r.stderr);
        assert!(!contains(r.stderr.as_bytes(), TOKEN));
    }
}

#[tokio::test]
async fn an_unreachable_privd_and_a_non_root_caller_are_told_before_a_token_is_typed() {
    let d = private_tempdir();
    let cfg = unreachable_config(d.path());
    let r = cli(&cfg, &["backup", "drive-token"], &[TOKEN], &[]).await;
    assert_eq!(r.code, 3, "{r:?}");
    assert!(
        r.asked.is_empty(),
        "no prompt before the connection: {:?}",
        r.asked
    );
    let r = cli_as(&cfg, 1000, &["backup", "drive-token"], &[TOKEN], &[]).await;
    assert_eq!(r.code, 7, "{r:?}");
    assert!(r.asked.is_empty());
    let r = cli_as(&cfg, 1000, &["owner", "enrol", KEY], &[], &[]).await;
    assert_eq!(r.code, 7, "{r:?}");
}

#[tokio::test]
async fn owner_enrol_sends_the_key_and_prints_its_id() {
    let (_d, cfg, p) = stack(|_| R::EnrolOwnerKey(pb::EnrolOwnerKeyResult {})).await;
    let key = [0x42u8; 32];
    let text = hex_key(&key);
    let r = cli(&cfg, &["owner", "enrol", &text], &[], &[]).await;
    assert_eq!(r.code, 0, "{r:?}");
    let want = format!("{:08x}", key_id(&key));
    assert!(r.stdout.contains(&want), "{}", r.stdout);
    let reqs = p.requests.lock().unwrap().clone();
    let Some(Command::EnrolOwnerKey(e)) = &reqs[0].command else {
        panic!("{reqs:?}")
    };
    assert_eq!(e.public_key.as_ref(), &key[..]);
    assert!(!e.replace);
    assert!(
        reqs[0].secret_slots.is_empty(),
        "a public key is no secret frame"
    );
    let r = cli(
        &cfg,
        &["owner", "enrol", &text, "--replace", "--json"],
        &[],
        &[],
    )
    .await;
    let v = r.json();
    assert_eq!(v["data"]["key_id"], want);
    assert_eq!(v["data"]["enrolled"], true);
    let reqs = p.requests.lock().unwrap().clone();
    let Some(Command::EnrolOwnerKey(e)) = &reqs[1].command else {
        panic!()
    };
    assert!(e.replace);
}

// ----- the real daemon behind the CLI ------------------------------------------------------------

/// A sealing unit that answers every request with a fixed binary credential.
fn fake_credseal(path: &std::path::Path) {
    let l = UnixListener::bind(path).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let mut plain = Vec::new();
            let _ = s.read_to_end(&mut plain);
            let mut a: Vec<u8> = (0..120usize).map(|i| (i * 5) as u8).collect();
            a[16] = 0;
            let _ = s.write_all(&a);
        }
    });
}

async fn real_world() -> (
    Harness,
    tempfile::TempDir,
    hx_agent::cli::Config,
    ScriptedPrivd,
) {
    let h = Harness::start_custom(
        4_242,
        FakeProbe::default(),
        FakeIncus::new(),
        FakeRunner::new(),
        |cfg, _| std::fs::create_dir_all(&cfg.creds_dir).unwrap(),
    );
    fake_credseal(&h.daemon.cfg.credseal_socket);
    let call = |c: Command| {
        let d = h.daemon.clone();
        async move {
            let r = d
                .handle(
                    hx_agent::privd::testing::request(1, c),
                    hx_agent::privd::daemon::Ctx::new(pb::Role::Admin),
                )
                .await;
            assert!(!matches!(r.result, Some(R::Error(_))), "{r:?}");
        }
    };
    call(Command::BeginSetup(Default::default())).await;
    call(Command::FinishSetup(pb::FinishSetupRequest {
        force: Some(true),
    }))
    .await;
    h.incus
        .add_desktop("hx-main", "ubuntu-24.04-xfce-basic", "alice", true);
    h.daemon.register_desktop("main").unwrap();
    let dir = private_tempdir();
    let p = ScriptedPrivd::start(
        dir.path(),
        "p.sock",
        PrivdOptions::default(),
        daemon_handler(h.daemon.clone()),
    )
    .await;
    let mut cfg = unreachable_config(dir.path());
    cfg.privd_socket = p.path.clone();
    (h, dir, cfg, p)
}

#[tokio::test]
async fn the_cli_stores_a_token_in_the_real_daemon_and_a_second_run_replaces_it() {
    let (h, _d, cfg, _p) = real_world().await;
    let cred = h.daemon.cfg.creds_dir.join("drive-token.cred");
    let r = cli(&cfg, &["backup", "drive-token"], &[TOKEN], &[]).await;
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(r.stdout.trim(), "the drive token was stored");
    assert!(cred.is_file());
    let r = cli(&cfg, &["backup", "drive-token", "--json"], &[TOKEN], &[]).await;
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(r.json()["data"]["replaced"], true);
    assert!(cred.with_file_name("drive-token.cred.old").is_file());
    // The audit log names the role and the form, and never the token.
    let audit = h.audit.lines().join("\n");
    assert!(
        audit.contains("drive token replaced by admin (plain)"),
        "{audit}"
    );
    assert!(!audit.contains("FAKE-cli"));
    // Another desktop id is not found.
    let r = cli(
        &cfg,
        &["backup", "drive-token", "--desktop", "nosuch"],
        &[TOKEN],
        &[],
    )
    .await;
    assert_eq!(r.code, 5, "{r:?}");
}

#[tokio::test]
async fn owner_enrol_writes_the_typed_file_and_replace_is_needed_to_change_it() {
    let (h, _d, cfg, _p) = real_world().await;
    let file = h.daemon.cfg.state_dir.join("owner-key");
    let k1 = OwnerSecretKey::generate().unwrap().public_key();
    let k2 = OwnerSecretKey::generate().unwrap().public_key();
    let (t1, t2) = (hex_key(k1.as_bytes()), hex_key(k2.as_bytes()));
    let r = cli(&cfg, &["owner", "enrol", &t1], &[], &[]).await;
    assert_eq!(r.code, 0, "{r:?}");
    assert!(r.stdout.contains(&format!("{:08x}", k1.key_id())));
    let mut want = vec![1u8];
    want.extend_from_slice(k1.as_bytes());
    assert_eq!(std::fs::read(&file).unwrap(), want, "type byte and key");
    // A second key without --replace is refused (exit 4) and the file is unchanged.
    let r = cli(&cfg, &["owner", "enrol", &t2], &[], &[]).await;
    assert_eq!(r.code, 4, "{r:?}");
    assert!(r.stderr.contains("use replace"), "{}", r.stderr);
    assert_eq!(std::fs::read(&file).unwrap(), want);
    let r = cli(&cfg, &["owner", "enrol", &t2, "--replace"], &[], &[]).await;
    assert_eq!(r.code, 0, "{r:?}");
    assert_eq!(&std::fs::read(&file).unwrap()[1..], k2.as_bytes());
    // The all-zero key is a low-order point; privd refuses it.
    let r = cli(
        &cfg,
        &["owner", "enrol", &"0".repeat(64), "--replace"],
        &[],
        &[],
    )
    .await;
    assert_eq!(r.code, 4, "{r:?}");
    assert_eq!(&std::fs::read(&file).unwrap()[1..], k2.as_bytes());
}
