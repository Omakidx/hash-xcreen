//! W5c-2 on the install engine against a simulated host: the four sealed credentials (made through
//! the tool's stdin, 0600, never regenerated, covered by the done-check), the stage order, the
//! recipient key in the `--json` result, and the sockets the units stage enables (docs/ipc.md 2,
//! 2.2, 24, decisions 30 to 37). The fake `systemd-creds` records argv and stdin and stores the
//! plaintext as `FAKE-SEALED:<name>:<hex>`; no secret here is real.

mod install_engine_common;

use std::os::unix::fs::PermissionsExt;

use hx_agent::cli::text::hex;
use hx_agent::install::paths;
use hx_agent::install::runner::Tool;
use hx_agent::install::state::STAGES;
use hx_agent::install::testing::Machine;
use hx_crypto::sealed::RecipientSecretKey;
use install_engine_common::*;

const GOOD_CLIENT: &[u8] =
    b"{\"client_id\":\"fake-test-client-id.apps.invalid\",\"client_secret\":\"FAKE-TEST-SECRET-not-real\"}\n";

fn machine_with(drive_client: Option<&'static [u8]>) -> (Machine, std::path::PathBuf) {
    let mut m = Machine::new();
    let dir = release(
        &mut m,
        &Tamper {
            drive_client,
            ..Tamper::default()
        },
    );
    (m, dir)
}

fn installed_with(drive_client: Option<&'static [u8]>) -> (Machine, std::path::PathBuf) {
    let (mut m, dir) = machine_with(drive_client);
    let rc = full_install(&mut m, &dir);
    assert_eq!(rc, 0, "{}", String::from_utf8_lossy(&m.err));
    (m, dir)
}

fn rerun(m: &mut Machine) -> u8 {
    let mut a = ssh_args(std::path::Path::new("/nonexistent"), &[], &[]);
    a.bootstrap_dir = None;
    // The calls of this run only (the machine keeps every earlier one).
    m.runner.calls.clear();
    m.install(a, Some(frames(None, None)))
}

fn cred(name: &str) -> String {
    format!("/etc/hx/creds/{name}.cred")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// What the fake sealed under `name`.
fn plain(m: &Machine, name: &str) -> Vec<u8> {
    let text = m.read(&cred(name)).unwrap_or_else(|| panic!("{name}.cred"));
    let rest = text
        .strip_prefix(&format!("FAKE-SEALED:{name}:"))
        .unwrap_or_else(|| panic!("{name}.cred is not sealed under its own name"));
    unhex(rest.trim())
}

fn seal_by_hand(m: &Machine, name: &str, plain: &[u8]) {
    let p = path(m, &cred(name));
    std::fs::write(&p, format!("FAKE-SEALED:{name}:{}", hex(plain))).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn encrypts(m: &Machine) -> Vec<String> {
    m.runner
        .calls
        .iter()
        .filter(|c| c.tool == Tool::SystemdCreds && c.args[0] == "encrypt")
        .map(|c| c.args[1].clone())
        .collect()
}

fn stage_state(m: &Machine, id: &str) -> String {
    stage_lines(m)
        .into_iter()
        .rev()
        .find(|(i, _)| i == id)
        .map(|(_, s)| s)
        .unwrap_or_else(|| panic!("no stage line for {id}"))
}

fn warnings(m: &Machine) -> Vec<String> {
    m.json_lines()
        .iter()
        .filter(|v| v["t"] == "warn")
        .map(|v| {
            format!(
                "{}: {}",
                v["id"].as_str().unwrap(),
                v["message"].as_str().unwrap()
            )
        })
        .collect()
}

// ----- the four credentials ---------------------------------------------------------------------

#[test]
fn the_four_credentials_are_sealed_through_stdin_with_a_fixed_argv_and_0600() {
    let (m, _d) = installed_with(None);
    let calls: Vec<_> = m
        .runner
        .calls
        .iter()
        .filter(|c| c.tool == Tool::SystemdCreds && c.args[0] == "encrypt")
        .collect();
    let names: Vec<&str> = calls.iter().map(|c| c.args[1].as_str()).collect();
    assert_eq!(
        names,
        [
            "--name=pepper",
            "--name=identity",
            "--name=backup-key",
            "--name=privd-recipient"
        ]
    );
    for c in &calls {
        // encrypt --name=<n> - <tmp>: the secret is never an argument, and nothing is in the env.
        assert_eq!(c.args.len(), 4, "{:?}", c.args);
        assert_eq!(c.args[2], "-");
        assert!(c.args[3].ends_with(".cred.tmp"), "{:?}", c.args);
        assert!(c.env.is_empty());
        let stdin = c.stdin.as_ref().expect("the plaintext travels on stdin");
        let text = String::from_utf8_lossy(stdin).into_owned();
        for a in &c.args {
            assert!(!a.contains(&hex(stdin)) && !a.contains(&text), "{a}");
        }
    }
    // What each one holds, as the fake sealed it.
    assert_eq!(plain(&m, "pepper").len(), 32);
    assert_eq!(plain(&m, "identity").len(), 32);
    let backup = plain(&m, "backup-key");
    assert_eq!(backup.len(), 43, "base64url text of 32 bytes");
    assert!(
        backup
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'),
        "UTF-8 text, as rustic needs"
    );
    assert!(std::str::from_utf8(&backup).is_ok());
    assert_eq!(plain(&m, "privd-recipient").len(), 32);
    // 0600, no temporary left behind.
    for n in ["pepper", "identity", "backup-key", "privd-recipient"] {
        let mode = std::fs::metadata(path(&m, &cred(n)))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{n}");
        assert!(!exists(&m, &format!("{}.tmp", cred(n))), "{n}.tmp");
    }
    assert!(!exists(&m, "/var/lib/hx/pepper.key"));
}

#[test]
fn no_secret_reaches_the_log_the_state_or_the_output() {
    let (m, _d) = installed_with(None);
    let backup = String::from_utf8(plain(&m, "backup-key")).unwrap();
    let recipient = plain(&m, "privd-recipient");
    let mut haystack = String::new();
    haystack.push_str(&String::from_utf8_lossy(&m.out));
    haystack.push_str(&String::from_utf8_lossy(&m.err));
    haystack.push_str(&m.read("/var/lib/hx/install-state.json").unwrap());
    haystack.push_str(&m.read("/var/log/hx-install.log").unwrap());
    for c in &m.runner.calls {
        haystack.push_str(&c.line());
    }
    assert!(!haystack.contains(&backup), "the backup key");
    assert!(!haystack.contains(&hex(&recipient)), "the recipient secret");
    // The public half is meant to be there, and is not the secret.
    let public = RecipientSecretKey::from_bytes(&recipient)
        .unwrap()
        .public_key();
    assert!(haystack.contains(&hex(public.as_bytes())));
}

#[test]
fn the_result_carries_the_recipient_public_key_and_its_id() {
    let (m, _d) = installed_with(None);
    let want = RecipientSecretKey::from_bytes(&plain(&m, "privd-recipient"))
        .unwrap()
        .public_key();
    let r = m.result();
    assert_eq!(r["recipient_public_key"], hex(want.as_bytes()));
    assert_eq!(r["recipient_public_key"].as_str().unwrap().len(), 64);
    assert_eq!(r["key_id"].as_u64(), Some(u64::from(want.key_id())));
    assert_eq!(
        want.key_id(),
        hx_crypto::sealed::key_id(want.as_bytes()),
        "the id of docs/ipc.md 5.2"
    );
    let st = m.state().unwrap();
    assert_eq!(st.recipient_public_key, hex(want.as_bytes()));
    assert_eq!(st.recipient_key_id, want.key_id());
}

#[test]
fn an_existing_credential_is_never_regenerated() {
    let (mut m, _d) = installed_with(None);
    let before: Vec<Vec<u8>> = ["pepper", "identity", "backup-key", "privd-recipient"]
        .iter()
        .map(|n| std::fs::read(path(&m, &cred(n))).unwrap())
        .collect();
    let result_before = m.result();
    let enc_before = encrypts(&m).len();
    assert_eq!(enc_before, 4);

    // A re-run: the stage is skipped and nothing is sealed again.
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    assert_eq!(stage_state(&m, "credentials"), "skip");
    assert!(encrypts(&m).is_empty(), "{:?}", encrypts(&m));
    // The same run with the state forgotten: the stage runs, finds all four, and only checks them.
    std::fs::remove_file(path(&m, "/var/lib/hx/install-state.json")).unwrap();
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    assert_eq!(stage_state(&m, "credentials"), "done");
    assert!(encrypts(&m).is_empty(), "{:?}", encrypts(&m));
    for (i, n) in ["pepper", "identity", "backup-key", "privd-recipient"]
        .iter()
        .enumerate()
    {
        assert_eq!(std::fs::read(path(&m, &cred(n))).unwrap(), before[i], "{n}");
    }
    let r = m.result();
    for k in ["server_public_key", "recipient_public_key", "key_id"] {
        assert_eq!(r[k], result_before[k], "{k} changed on a re-run");
    }
}

#[test]
fn a_missing_credential_is_made_again_alone_and_the_others_stay() {
    for gone in ["backup-key", "privd-recipient"] {
        let (mut m, _d) = installed_with(None);
        let keep: Vec<(&str, Vec<u8>)> = ["pepper", "identity", "backup-key", "privd-recipient"]
            .iter()
            .filter(|n| **n != gone)
            .map(|n| (*n, std::fs::read(path(&m, &cred(n))).unwrap()))
            .collect();
        std::fs::remove_file(path(&m, &cred(gone))).unwrap();
        assert_eq!(
            rerun(&mut m),
            0,
            "{gone}: {}",
            String::from_utf8_lossy(&m.err)
        );
        assert_eq!(stage_state(&m, "credentials"), "done", "{gone}");
        assert_eq!(encrypts(&m), [format!("--name={gone}")]);
        assert!(exists(&m, &cred(gone)), "{gone}");
        for (n, bytes) in keep {
            assert_eq!(std::fs::read(path(&m, &cred(n))).unwrap(), bytes, "{n}");
        }
    }
}

#[test]
fn the_done_check_covers_all_four_credentials() {
    // Each of these breaks one credential; the stage must not be skipped.
    type Break = fn(&Machine);
    let cases: [(&str, Break); 4] = [
        ("backup-key", |m| {
            std::fs::remove_file(path(m, &cred("backup-key"))).unwrap()
        }),
        ("privd-recipient", |m| {
            std::fs::remove_file(path(m, &cred("privd-recipient"))).unwrap()
        }),
        ("backup-key loosened", |m| {
            std::fs::set_permissions(
                path(m, &cred("backup-key")),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap()
        }),
        ("privd-recipient loosened", |m| {
            std::fs::set_permissions(
                path(m, &cred("privd-recipient")),
                std::fs::Permissions::from_mode(0o640),
            )
            .unwrap()
        }),
    ];
    for (name, break_it) in cases {
        let (mut m, _d) = installed_with(None);
        break_it(&m);
        assert_eq!(
            rerun(&mut m),
            0,
            "{name}: {}",
            String::from_utf8_lossy(&m.err)
        );
        assert_eq!(
            stage_state(&m, "credentials"),
            "done",
            "{name}: not skipped"
        );
        for n in ["backup-key", "privd-recipient"] {
            let mode = std::fs::metadata(path(&m, &cred(n)))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name}: {n} is put back to 0600");
        }
    }
}

#[test]
fn an_existing_credential_that_is_not_what_it_should_be_fails_the_stage_and_is_left_alone() {
    // Never regenerated: a regenerated backup key orphans every backup, a regenerated recipient
    // key every client that pinned it. The operator must decide.
    for (name, bad) in [
        ("backup-key", b"not-the-base64url-text".to_vec()),
        ("backup-key", vec![b'+'; 43]),
        ("privd-recipient", vec![7u8; 31]),
        ("privd-recipient", vec![7u8; 33]),
    ] {
        let (mut m, _d) = installed_with(None);
        seal_by_hand(&m, name, &bad);
        let before = std::fs::read(path(&m, &cred(name))).unwrap();
        let rc = rerun(&mut m);
        assert_ne!(rc, 0, "{name}");
        let r = m.result();
        assert_eq!(r["ok"], false);
        assert_eq!(r["stage"], "credentials", "{name}");
        assert!(encrypts(&m).is_empty(), "{name}: nothing was sealed again");
        assert_eq!(std::fs::read(path(&m, &cred(name))).unwrap(), before);
        // The message names the rule, not the content.
        let msg = r["message"].as_str().unwrap().to_owned();
        assert!(msg.contains("never regenerated"), "{msg}");
        assert!(!msg.contains(&String::from_utf8_lossy(&bad).into_owned()));
    }
    // A credential that does not decrypt at all (a lost TPM state) fails the same way.
    let (mut m, _d) = installed_with(None);
    std::fs::write(path(&m, &cred("backup-key")), b"garbage").unwrap();
    std::fs::set_permissions(
        path(&m, &cred("backup-key")),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_ne!(rerun(&mut m), 0);
    assert_eq!(m.result()["stage"], "credentials");
    assert!(encrypts(&m).is_empty());
    assert_eq!(
        std::fs::read(path(&m, &cred("backup-key"))).unwrap(),
        b"garbage"
    );
}

// ----- order ------------------------------------------------------------------------------------

#[test]
fn the_credentials_stage_runs_before_the_units_stage() {
    let pos = |id: &str| STAGES.iter().position(|s| *s == id).unwrap();
    assert!(pos("credentials") < pos("config"), "{STAGES:?}");
    assert!(pos("credentials") < pos("units"), "{STAGES:?}");
    // And in a real run: every credential is sealed before any unit is installed or enabled.
    let (m, _d) = installed_with(None);
    let lines = stage_lines(&m);
    let at = |id: &str, state: &str| {
        lines
            .iter()
            .position(|(i, s)| i == id && s == state)
            .unwrap_or_else(|| panic!("{id} {state}: {lines:?}"))
    };
    assert!(at("credentials", "done") < at("units", "start"));
    let last_encrypt = m
        .runner
        .calls
        .iter()
        .rposition(|c| c.tool == Tool::SystemdCreds && c.args[0] == "encrypt")
        .unwrap();
    let first_unit = m
        .runner
        .calls
        .iter()
        .position(|c| c.tool == Tool::Systemctl && c.args.iter().any(|a| a == "hx-privd.service"))
        .unwrap();
    assert!(
        last_encrypt < first_unit,
        "a unit was touched before the last credential"
    );
}

#[test]
fn the_privd_unit_is_installed_with_both_new_credential_lines() {
    let (m, _d) = installed_with(None);
    let unit = m
        .read("/usr/local/lib/systemd/system/hx-privd.service")
        .unwrap();
    for line in [
        "LoadCredentialEncrypted=pepper:/etc/hx/creds/pepper.cred",
        "LoadCredentialEncrypted=backup-key:/etc/hx/creds/backup-key.cred",
        "LoadCredentialEncrypted=privd-recipient:/etc/hx/creds/privd-recipient.cred",
    ] {
        assert!(unit.lines().any(|l| l == line), "{line}");
    }
}

// ----- the sockets the units stage enables ------------------------------------------------------

#[test]
fn both_sockets_are_enabled_with_a_valid_client_file_and_no_service_is() {
    let (m, _d) = installed_with(Some(GOOD_CLIENT));
    for s in ["hx-credseal.socket", "hx-drive.socket"] {
        assert!(m.runner.enabled.contains(s), "{s} is enabled");
        assert!(m.runner.active.contains(s), "{s} is started");
    }
    for s in ["hx-drive.service", "hx-credseal@.service"] {
        assert!(!m.runner.enabled.contains(s), "{s} is never enabled");
        assert!(!m.runner.active.contains(s), "{s} is started by its socket");
    }
    assert!(
        warnings(&m).iter().all(|w| !w.contains("drive-client")),
        "{:?}",
        warnings(&m)
    );
    // The client file is the release's, at the path the Drive helper reads.
    assert!(exists(&m, paths::DRIVE_CLIENT));
}

#[test]
fn without_a_client_file_the_drive_socket_is_skipped_with_a_warning_and_the_sealing_socket_is_not()
{
    let (m, _d) = installed_with(None);
    assert!(
        m.runner.enabled.contains("hx-credseal.socket"),
        "always enabled"
    );
    assert!(m.runner.active.contains("hx-credseal.socket"));
    assert!(!m.runner.enabled.contains("hx-drive.socket"));
    assert!(!m.runner.active.contains("hx-drive.socket"));
    // The units are still installed (they are inert) and the install still succeeded.
    assert!(unit_dir(&m).join("hx-drive.socket").exists());
    assert!(unit_dir(&m).join("hx-drive.service").exists());
    let w = warnings(&m);
    assert!(
        w.iter().any(|w| w.starts_with("units:")
            && w.contains("hx-drive.socket")
            && w.contains("no drive-client.json")),
        "{w:?}"
    );
    assert_eq!(m.result()["ok"], true);
}

#[test]
fn an_invalid_client_file_is_skipped_with_a_warning_that_names_the_rule_not_the_content() {
    let bad: [&'static [u8]; 6] = [
        b"{\"client_id\":\"HIDDENID\"}",
        b"{\"client_id\":\"HIDDENID\",\"client_secret\":\"HIDDEN\\\"SECRET\"}",
        b"{\"client_id\":\"HIDDENID\",\"client_secret\":\"has space\"}",
        b"{\"client_id\":\"HIDDENID\",\"client_secret\":\"S\",\"extra\":\"x\"}",
        b"HIDDENID not json",
        b"",
    ];
    for content in bad {
        let (m, _d) = installed_with(Some(content));
        assert!(
            !m.runner.enabled.contains("hx-drive.socket"),
            "{:?}",
            String::from_utf8_lossy(content)
        );
        assert!(m.runner.enabled.contains("hx-credseal.socket"));
        let w = warnings(&m);
        assert!(
            w.iter()
                .any(|w| w.contains("hx-drive.socket") && w.contains("not valid")),
            "{w:?}"
        );
        let all = format!("{w:?}{}", String::from_utf8_lossy(&m.err));
        assert!(!all.contains("HIDDEN"), "{all}");
    }
    // Larger than 4 KiB.
    let big: &'static [u8] = Box::leak(vec![b' '; 5000].into_boxed_slice());
    let (m, _d) = installed_with(Some(big));
    assert!(!m.runner.enabled.contains("hx-drive.socket"));
}

#[test]
fn the_drive_socket_is_enabled_by_a_re_run_once_the_client_file_is_there() {
    let (mut m, _d) = installed_with(None);
    assert!(!m.runner.enabled.contains("hx-drive.socket"));
    // A later release brings the file (here: put into the current release directory).
    let p = path(&m, paths::DRIVE_CLIENT);
    std::fs::write(&p, GOOD_CLIENT).unwrap();
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    assert_eq!(
        stage_state(&m, "units"),
        "done",
        "the units stage was not skipped"
    );
    assert!(m.runner.enabled.contains("hx-drive.socket"));
    assert!(m.runner.active.contains("hx-drive.socket"));
    assert!(!m.runner.enabled.contains("hx-drive.service"));
    // And a re-run after that changes nothing.
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(stage_state(&m, "units"), "skip");
}

#[test]
fn a_drive_socket_that_was_stopped_is_started_again_when_the_client_file_is_valid() {
    let (mut m, _d) = installed_with(Some(GOOD_CLIENT));
    m.runner.active.remove("hx-drive.socket");
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    assert_eq!(stage_state(&m, "units"), "done");
    assert!(m.runner.active.contains("hx-drive.socket"));
}

// ----- review round 1 ---------------------------------------------------------------------------

fn privd_restarts(m: &Machine) -> usize {
    m.runner
        .calls
        .iter()
        .filter(|c| {
            c.tool == Tool::Systemctl
                && matches!(
                    c.args.first().map(String::as_str),
                    Some("restart" | "try-restart")
                )
                && c.args.iter().any(|a| a == "hx-privd.service")
        })
        .count()
}

fn call_index(m: &Machine, line: &str) -> usize {
    m.runner
        .calls
        .iter()
        .position(|c| c.line() == line)
        .unwrap_or_else(|| panic!("no call `{line}`"))
}

#[test]
fn a_phase_1_host_rerun_restarts_privd_after_the_new_unit_and_credentials_are_written() {
    let (mut m, _d) = installed_with(None);
    // Make it look like a Phase 1 host: the old unit text without the two new lines, a running
    // privd, no recipient key in the state, and neither new credential on disk.
    let unit_path = path(&m, "/usr/local/lib/systemd/system/hx-privd.service");
    let old: String = std::fs::read_to_string(&unit_path)
        .unwrap()
        .lines()
        .filter(|l| {
            !l.starts_with("LoadCredentialEncrypted=backup-key:")
                && !l.starts_with("LoadCredentialEncrypted=privd-recipient:")
        })
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&unit_path, old).unwrap();
    for n in ["backup-key", "privd-recipient"] {
        std::fs::remove_file(path(&m, &cred(n))).unwrap();
    }
    let sp = path(&m, "/var/lib/hx/install-state.json");
    let mut st: serde_json::Value = serde_json::from_slice(&std::fs::read(&sp).unwrap()).unwrap();
    st.as_object_mut().unwrap().remove("recipient_public_key");
    st.as_object_mut().unwrap().remove("recipient_key_id");
    std::fs::write(&sp, serde_json::to_vec(&st).unwrap()).unwrap();
    assert!(m.runner.active.contains("hx-privd.service"));

    let restarts_before = m.runner.shared.borrow().privd_restarts;
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    assert_eq!(
        encrypts(&m),
        ["--name=backup-key", "--name=privd-recipient"]
    );
    assert_eq!(
        m.runner.shared.borrow().privd_restarts,
        restarts_before + 1,
        "a running privd is restarted so that it loads the new credentials"
    );
    // After the unit was written and systemd reloaded, and before the run ends.
    let reload = call_index(&m, "systemctl daemon-reload");
    let restart = call_index(&m, "systemctl try-restart hx-privd.service");
    assert!(reload < restart);
    // The flag is cleared, and the new unit is in place with both lines.
    let st = m.state().unwrap();
    assert!(!st.privd_restart_needed);
    assert!(!st.recipient_public_key.is_empty());
    let unit = std::fs::read_to_string(&unit_path).unwrap();
    assert!(unit.contains("LoadCredentialEncrypted=privd-recipient:"));
    // The result and the credential agree.
    let want = RecipientSecretKey::from_bytes(&plain(&m, "privd-recipient"))
        .unwrap()
        .public_key();
    assert_eq!(m.result()["recipient_public_key"], hex(want.as_bytes()));
}

#[test]
fn a_regenerated_credential_alone_restarts_privd_and_an_unchanged_host_does_not() {
    let (mut m, _d) = installed_with(None);
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(privd_restarts(&m), 0, "nothing changed: no restart");
    assert!(
        m.runner
            .calls
            .iter()
            .all(|c| c.args.first().map(String::as_str) != Some("try-restart"))
    );
    // A credential regenerated after a loss: the running privd still has the old key.
    std::fs::remove_file(path(&m, &cred("privd-recipient"))).unwrap();
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(encrypts(&m), ["--name=privd-recipient"]);
    assert_eq!(privd_restarts(&m), 1);
    assert!(!m.state().unwrap().privd_restart_needed);
    // And the run after that changes nothing again.
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(privd_restarts(&m), 0);
}

#[test]
fn only_a_clean_absence_lets_a_credential_be_generated() {
    for name in ["backup-key", "privd-recipient"] {
        let (mut m, _d) = installed_with(None);
        let p = path(&m, &cred(name));
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink("/nonexistent/elsewhere", &p).unwrap();
        assert_ne!(rerun(&mut m), 0, "{name}: a dangling link");
        assert_eq!(m.result()["stage"], "credentials");
        assert!(encrypts(&m).is_empty(), "{name}: nothing was generated");
        assert!(
            std::fs::symlink_metadata(&p)
                .unwrap()
                .file_type()
                .is_symlink(),
            "{name}: the link is left alone"
        );
        assert!(!exists(&m, &format!("{}.tmp", cred(name))));
        // A directory at the path is not absence either.
        std::fs::remove_file(&p).unwrap();
        std::fs::create_dir(&p).unwrap();
        assert_ne!(rerun(&mut m), 0, "{name}: a directory");
        assert!(encrypts(&m).is_empty());
    }
}

#[test]
fn a_missing_backup_key_is_never_made_again_while_a_repository_may_exist() {
    for (what, make) in [
        ("keys.json", "/var/lib/hx/backup/main/keys.json"),
        ("drive-token.cred", "/etc/hx/creds/drive-token.cred"),
    ] {
        let (mut m, _d) = installed_with(None);
        let p = path(&m, make);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, b"{}").unwrap();
        std::fs::remove_file(path(&m, &cred("backup-key"))).unwrap();
        assert_ne!(rerun(&mut m), 0, "{what}");
        let r = m.result();
        assert_eq!(r["stage"], "credentials", "{what}");
        let msg = r["message"].as_str().unwrap();
        assert!(
            msg.contains("recovery key") && msg.contains("repository"),
            "{msg}"
        );
        assert!(encrypts(&m).is_empty(), "{what}: nothing was generated");
        assert!(
            !exists(&m, &cred("backup-key")),
            "{what}: nothing was created"
        );
        // The other credentials are untouched.
        assert!(exists(&m, &cred("privd-recipient")));
    }
    // Without any sign of a repository the missing key is made (a Phase 1 host).
    let (mut m, _d) = installed_with(None);
    std::fs::remove_file(path(&m, &cred("backup-key"))).unwrap();
    assert_eq!(rerun(&mut m), 0);
    assert!(exists(&m, &cred("backup-key")));
}

#[test]
fn the_drive_socket_follows_the_client_file_in_both_directions_on_every_run() {
    let (mut m, _d) = installed_with(Some(GOOD_CLIENT));
    assert!(m.runner.enabled.contains("hx-drive.socket"));
    // The file becomes invalid (a bad release): the socket is turned off and the run warns.
    let p = path(&m, paths::DRIVE_CLIENT);
    std::fs::write(&p, b"{\"client_id\":\"x\"}").unwrap();
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    assert_eq!(stage_state(&m, "units"), "done");
    assert!(!m.runner.enabled.contains("hx-drive.socket"));
    assert!(!m.runner.active.contains("hx-drive.socket"));
    assert!(
        warnings(&m)
            .iter()
            .any(|w| w.contains("hx-drive.socket") && w.contains("not valid"))
    );
    // And it warns on every later run, with the stage skipped.
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(stage_state(&m, "units"), "skip");
    assert!(
        warnings(&m)
            .iter()
            .any(|w| w.contains("hx-drive.socket") && w.contains("not valid")),
        "{:?}",
        warnings(&m)
    );
    // A valid file turns it on again.
    std::fs::write(&p, GOOD_CLIENT).unwrap();
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(stage_state(&m, "units"), "done");
    assert!(
        m.runner.enabled.contains("hx-drive.socket") && m.runner.active.contains("hx-drive.socket")
    );
    assert!(warnings(&m).iter().all(|w| !w.contains("hx-drive.socket")));
}

// ----- review round 2 ---------------------------------------------------------------------------

fn drive_warnings(m: &Machine) -> Vec<String> {
    warnings(m)
        .into_iter()
        .filter(|w| w.contains("hx-drive.socket"))
        .collect()
}

#[test]
fn the_restart_flag_survives_a_crash_between_sealing_and_the_end_of_the_stage() {
    let (mut m, _d) = installed_with(None);
    for n in ["backup-key", "privd-recipient"] {
        std::fs::remove_file(path(&m, &cred(n))).unwrap();
    }
    // backup-key is sealed and renamed into place; sealing privd-recipient then fails.
    m.runner
        .fail_on(Tool::SystemdCreds, "--name=privd-recipient", 1, Some(1));
    assert_ne!(rerun(&mut m), 0);
    assert_eq!(m.result()["stage"], "credentials");
    assert!(
        exists(&m, &cred("backup-key")),
        "the new credential is in place"
    );
    assert!(
        m.state().unwrap().privd_restart_needed,
        "and the flag was on disk before it was"
    );
    // The operator repairs the other credential by hand; the next run seals nothing at all, and
    // still restarts privd because of the flag that was saved.
    let sk = RecipientSecretKey::generate().unwrap();
    seal_by_hand(&m, "privd-recipient", &sk.to_bytes()[..]);
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    assert!(encrypts(&m).is_empty(), "{:?}", encrypts(&m));
    assert_eq!(privd_restarts(&m), 1);
    assert!(!m.state().unwrap().privd_restart_needed);
}

#[test]
fn a_drive_token_copy_kept_as_old_also_blocks_a_new_backup_key() {
    let (mut m, _d) = installed_with(None);
    std::fs::write(path(&m, "/etc/hx/creds/drive-token.cred.old"), b"sealed").unwrap();
    std::fs::remove_file(path(&m, &cred("backup-key"))).unwrap();
    assert_ne!(rerun(&mut m), 0);
    let msg = m.result()["message"].as_str().unwrap().to_owned();
    assert!(
        msg.contains("drive-token.cred.old") && msg.contains("recovery key"),
        "{msg}"
    );
    assert!(!exists(&m, &cred("backup-key")));
}

#[test]
fn the_drive_socket_warning_is_printed_once_per_run() {
    // Socket off, file missing: the stage is skipped and the warning comes from the check.
    let (mut m, _d) = installed_with(None);
    assert_eq!(drive_warnings(&m).len(), 1, "{:?}", warnings(&m));
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(stage_state(&m, "units"), "skip");
    assert_eq!(drive_warnings(&m).len(), 1, "{:?}", warnings(&m));
    // Another reason for the stage to run (a regenerated credential): the check's warning is held
    // back and the run prints it, once.
    std::fs::remove_file(path(&m, &cred("privd-recipient"))).unwrap();
    assert_eq!(rerun(&mut m), 0);
    assert_eq!(stage_state(&m, "units"), "done");
    assert_eq!(drive_warnings(&m).len(), 1, "{:?}", warnings(&m));
}

#[test]
fn a_drive_socket_that_cannot_be_disabled_is_reported() {
    let (mut m, _d) = installed_with(Some(GOOD_CLIENT));
    std::fs::write(path(&m, paths::DRIVE_CLIENT), b"{}").unwrap();
    m.runner
        .fail_on(Tool::Systemctl, "disable --now hx-drive.socket", 1, None);
    assert_eq!(rerun(&mut m), 0, "{}", String::from_utf8_lossy(&m.err));
    let w = drive_warnings(&m);
    assert!(
        w.iter().any(|w| w.contains("could not be disabled")),
        "{w:?}"
    );
    assert!(w.iter().any(|w| w.contains("not valid")), "{w:?}");
}
