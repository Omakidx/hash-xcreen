//! `BeginSecretUpload` and `SetBackupCredentials` (docs/ipc.md 5.2, 6.14; W5c-3) on the daemon
//! in-process: the nonce store, the sealed and the plain forms, the single `PERMISSION_DENIED` of
//! every opening failure with the nonce spent, the job-slot refusal, the sealing unit's answers (a
//! fake `hx-credseal` on a unix socket), the `.old` rule, the helper stop, `DRIVE_RECONNECT`, the
//! audit line and the rate limits. No secret is real: the "token" is a fixed fake string whose
//! canary is searched for everywhere a leak could land.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hx_agent::privd::backup::clock::ManualMono;
use hx_agent::privd::clock::Clock;
use hx_agent::privd::daemon::Ctx;
use hx_agent::privd::runner::Tool;
use hx_agent::privd::state::Flag;
use hx_agent::privd::testing::{FakeIncus, FakeProbe, FakeRunner, Harness, error_of, request};
use hx_crypto::sealed::{OwnerSecretKey, RecipientSecretKey, SealedKind, seal_secret};
use hx_ipc::privd::pb::{
    self, ErrorCode, ErrorDetail, Role, SecretKind, request::Command, response::Result as R,
};
use hx_ipc::secret::Secret;

const GW: u32 = 4_242;
const TOKEN: &[u8] = b"1//0gFAKE-refresh-token_value-1234";
const CANARY: &str = "FAKE-refresh-token";
const DENIED: &str = "the sealed secret was not accepted";

// ----- the fake sealing unit ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// A binary answer.
    Good,
    /// An error message, as text.
    Text,
    /// The plaintext, behind a binary header.
    Echo,
    /// Closes at once.
    Close,
    /// More than 8 KiB.
    Oversized,
}

struct FakeSeal {
    mode: Arc<Mutex<Mode>>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
}

impl FakeSeal {
    fn start(socket: &Path) -> Self {
        let listener = UnixListener::bind(socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let me = Self {
            mode: Arc::new(Mutex::new(Mode::Good)),
            seen: Arc::new(Mutex::new(Vec::new())),
            stop: Arc::new(AtomicBool::new(false)),
        };
        let (mode, seen, stop) = (me.mode.clone(), me.seen.clone(), me.stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        s.set_nonblocking(false).unwrap();
                        let mut plain = Vec::new();
                        let _ = s.read_to_end(&mut plain);
                        let n = {
                            let mut g = seen.lock().unwrap();
                            g.push(plain.clone());
                            g.len()
                        };
                        match *mode.lock().unwrap() {
                            Mode::Good => {
                                let _ = s.write_all(&binary_answer(n));
                            }
                            Mode::Text => {
                                let _ = s.write_all(
                                    b"systemd-creds: no usable key could be found on this machine, giving up\n",
                                );
                            }
                            Mode::Echo => {
                                let mut a = vec![0u8; 20];
                                a.extend_from_slice(&plain);
                                let _ = s.write_all(&a);
                            }
                            Mode::Close => {}
                            Mode::Oversized => {
                                let _ = s.write_all(&vec![0x80u8; 9_000]);
                            }
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        me
    }

    fn set(&self, m: Mode) {
        *self.mode.lock().unwrap() = m;
    }

    fn plaintexts(&self) -> Vec<Vec<u8>> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeSeal {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// What the fake unit answers on its `n`th call: binary (a NUL in the header), distinct per call.
fn binary_answer(n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = (0..140usize).map(|i| (i * 11 + n) as u8).collect();
    v[16] = 0;
    v[17] = n as u8;
    v
}

// ----- the harness ----------------------------------------------------------------------------

struct Rig {
    h: Harness,
    owner: OwnerSecretKey,
    recipient: RecipientSecretKey,
    seal: FakeSeal,
    mono: Arc<ManualMono>,
}

fn rig_with(recipient_file: bool, enrol: bool) -> Rig {
    let recipient = RecipientSecretKey::generate().unwrap();
    let owner = OwnerSecretKey::generate().unwrap();
    let bytes = recipient.to_bytes();
    let h = Harness::start_custom(
        GW,
        FakeProbe::default(),
        FakeIncus::new(),
        FakeRunner::new(),
        move |cfg, dir| {
            std::fs::create_dir_all(&cfg.creds_dir).unwrap();
            if recipient_file {
                let cred = dir.join("cred-in");
                std::fs::create_dir(&cred).unwrap();
                let f = cred.join("privd-recipient");
                std::fs::write(&f, &bytes[..]).unwrap();
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
                cfg.credentials_dir = Some(cred);
            }
        },
    );
    let mono = Arc::new(ManualMono::new());
    h.daemon.nonce_store().set_clock(mono.clone());
    let seal = FakeSeal::start(&h.daemon.cfg.credseal_socket);
    let rig = Rig {
        h,
        owner,
        recipient,
        seal,
        mono,
    };
    if enrol {
        rig.enrol_owner(&rig.owner.public_key());
    }
    rig
}

fn rig() -> Rig {
    rig_with(true, true)
}

impl Rig {
    fn enrol_owner(&self, key: &hx_crypto::sealed::OwnerPublicKey) {
        let f = self.h.daemon.cfg.state_dir.join("owner-key");
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(key.as_bytes());
        std::fs::write(f, bytes).unwrap();
    }

    fn cred(&self) -> std::path::PathBuf {
        self.h.daemon.cfg.creds_dir.join("drive-token.cred")
    }

    fn now(&self) -> u64 {
        self.h.clock.unix_secs()
    }
}

async fn call(h: &Harness, role: Role, req: pb::Request, secrets: Vec<Vec<u8>>) -> pb::Response {
    let mut ctx = Ctx::new(role);
    ctx.secrets = secrets.into_iter().map(|s| Some(Secret::new(s))).collect();
    h.daemon.handle(req, ctx).await
}

async fn simple(h: &Harness, role: Role, command: Command) -> pb::Response {
    call(h, role, request(1, command), vec![]).await
}

fn ok(r: pb::Response) -> R {
    match r.result {
        Some(R::Error(e)) => panic!("{:?} {:?}: {}", e.code(), e.detail(), e.message),
        Some(v) => v,
        None => panic!("empty response"),
    }
}

fn err(r: &pb::Response) -> pb::Error {
    error_of(r)
        .unwrap_or_else(|| panic!("expected an error, got {r:?}"))
        .clone()
}

async fn make_ready(r: &Rig) {
    ok(simple(&r.h, Role::Admin, Command::BeginSetup(Default::default())).await);
    ok(simple(
        &r.h,
        Role::Admin,
        Command::FinishSetup(pb::FinishSetupRequest { force: Some(true) }),
    )
    .await);
    r.h.incus
        .add_desktop("hx-main", "ubuntu-24.04-xfce-basic", "alice", true);
    r.h.daemon.register_desktop("main").unwrap();
}

async fn begin_kind(r: &Rig, role: Role, kind: SecretKind, desktop: &str) -> pb::Response {
    simple(
        &r.h,
        role,
        Command::BeginSecretUpload(pb::BeginSecretUploadRequest {
            kind: kind as i32,
            desktop_id: desktop.into(),
        }),
    )
    .await
}

async fn begin(r: &Rig, role: Role) -> ([u8; 16], u64) {
    match ok(begin_kind(r, role, SecretKind::DriveToken, "main").await) {
        R::BeginSecretUpload(b) => {
            assert_eq!(b.expires_in_s, 600);
            (
                b.upload_nonce.as_ref().try_into().expect("16 bytes"),
                b.server_time_unix,
            )
        }
        other => panic!("{other:?}"),
    }
}

fn set_request(desktop: &str, sealed: bool, len: usize, nonce: &[u8], signer: u32) -> pb::Request {
    let mut req = request(
        1,
        Command::SetBackupCredentials(pb::SetBackupCredentialsRequest {
            desktop_id: desktop.into(),
        }),
    );
    req.secret_slots = vec![pb::SecretSlot {
        slot: 0,
        kind: SecretKind::DriveToken as i32,
        sealed,
        length: len as u32,
        upload_nonce: nonce.to_vec().into(),
        signer_key_id: signer,
    }];
    req
}

/// A sealed upload with everything chosen by the caller.
async fn set_sealed(
    r: &Rig,
    role: Role,
    desktop: &str,
    nonce: &[u8; 16],
    signer: u32,
    boxed: Vec<u8>,
) -> pb::Response {
    call(
        &r.h,
        role,
        set_request(desktop, true, boxed.len(), nonce, signer),
        vec![boxed],
    )
    .await
}

fn seal(
    owner: &OwnerSecretKey,
    recipient: &hx_crypto::sealed::RecipientPublicKey,
    desktop: &str,
    nonce: &[u8; 16],
    not_after: u64,
    value: &[u8],
) -> Vec<u8> {
    seal_secret(
        owner,
        recipient,
        desktop,
        SealedKind::DriveToken,
        nonce,
        not_after,
        value,
    )
    .unwrap()
}

/// The good sealed upload: nonce from privd, `not_after` from privd's clock, the enrolled key.
async fn good_upload(r: &Rig, role: Role, value: &[u8]) -> pb::Response {
    let (nonce, t) = begin(r, role).await;
    let boxed = seal(
        &r.owner,
        &r.recipient.public_key(),
        "main",
        &nonce,
        t + 600,
        value,
    );
    set_sealed(
        r,
        role,
        "main",
        &nonce,
        r.owner.public_key().key_id(),
        boxed,
    )
    .await
}

fn replaced(r: pb::Response) -> bool {
    match ok(r) {
        R::SetBackupCredentials(s) => s.replaced,
        other => panic!("{other:?}"),
    }
}

fn audit_text(r: &Rig) -> String {
    r.h.audit.lines().join("\n")
}

fn stops(r: &Rig) -> usize {
    r.h.runner
        .calls()
        .iter()
        .filter(|p| p.tool == Tool::Systemctl && p.args == ["stop", "hx-drive.service"])
        .count()
}

fn plain_request(desktop: &str, len: usize) -> pb::Request {
    set_request(desktop, false, len, &[], 0)
}

// ----- BeginSecretUpload -----------------------------------------------------------------------

#[tokio::test]
async fn begin_issues_a_nonce_with_privds_clock_to_both_roles_for_both_kinds() {
    let r = rig();
    make_ready(&r).await;
    for role in [Role::Gateway, Role::Admin] {
        for kind in [SecretKind::DriveToken, SecretKind::RecoveryAck] {
            let R::BeginSecretUpload(b) = ok(begin_kind(&r, role, kind, "main").await) else {
                panic!()
            };
            assert_eq!(b.upload_nonce.len(), 16);
            assert_ne!(b.upload_nonce.as_ref(), &[0u8; 16]);
            assert_eq!(b.expires_in_s, 600);
            assert_eq!(
                b.server_time_unix,
                r.now(),
                "privd's clock, not the client's"
            );
        }
    }
    // No owner key and no recipient key are needed: a client asks before it checks them.
    let bare = rig_with(false, false);
    make_ready(&bare).await;
    ok(begin_kind(&bare, Role::Gateway, SecretKind::DriveToken, "main").await);
}

#[tokio::test]
async fn begin_refuses_other_kinds_and_unknown_desktops() {
    let r = rig();
    make_ready(&r).await;
    for kind in [
        SecretKind::Unspecified,
        SecretKind::UserPassword,
        SecretKind::MacInput,
        SecretKind::BackupKey,
        SecretKind::RecoveryKey,
    ] {
        let resp = begin_kind(&r, Role::Gateway, kind, "main").await;
        assert_eq!(err(&resp).code(), ErrorCode::InvalidArgument, "{kind:?}");
    }
    for id in ["nosuch", "", "../x"] {
        let resp = begin_kind(&r, Role::Gateway, SecretKind::DriveToken, id).await;
        assert_eq!(err(&resp).code(), ErrorCode::NotFound, "{id:?}");
    }
    // Nothing was issued by the refusals.
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 0);
}

#[tokio::test]
async fn begin_is_refused_to_a_gateway_before_setup_and_leaves_the_stores_empty() {
    let r = rig();
    let resp = begin_kind(&r, Role::Gateway, SecretKind::DriveToken, "main").await;
    let e = err(&resp);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::SetupWindowClosed
        )
    );
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 0);
}

#[tokio::test]
async fn each_role_has_its_own_store_of_12_and_4_and_a_full_store_says_when_to_retry() {
    let r = rig();
    make_ready(&r).await;
    for _ in 0..12 {
        begin(&r, Role::Gateway).await;
    }
    let resp = begin_kind(&r, Role::Gateway, SecretKind::DriveToken, "main").await;
    let e = err(&resp);
    assert_eq!(e.code(), ErrorCode::ResourceExhausted);
    assert!(e.retryable);
    assert!(
        (1..=600_000).contains(&e.retry_after_ms),
        "{}",
        e.retry_after_ms
    );
    // Gateway being full does not starve Admin, which has 4.
    for _ in 0..4 {
        begin(&r, Role::Admin).await;
    }
    let resp = begin_kind(&r, Role::Admin, SecretKind::DriveToken, "main").await;
    assert_eq!(err(&resp).code(), ErrorCode::ResourceExhausted);
    // Expiry frees the store: after 10 minutes both can issue again.
    r.mono.advance_secs(600);
    begin(&r, Role::Gateway).await;
    begin(&r, Role::Admin).await;
}

#[tokio::test]
async fn begin_is_limited_to_30_an_hour_per_role_and_desktop() {
    let r = rig();
    make_ready(&r).await;
    // 12 are issued, the next 18 are refused by the store (they still count against the rate).
    // The per-minute cap of 30 across Gateway commands is passed by moving the clock halfway.
    for i in 0..30 {
        if i == 15 {
            r.h.clock.advance_secs(61);
        }
        let resp = begin_kind(&r, Role::Gateway, SecretKind::DriveToken, "main").await;
        if i < 12 {
            assert!(matches!(resp.result, Some(R::BeginSecretUpload(_))), "{i}");
        } else {
            assert!(err(&resp).message.contains("nonces"), "{i}: {resp:?}");
        }
    }
    let resp = begin_kind(&r, Role::Gateway, SecretKind::DriveToken, "main").await;
    let e = err(&resp);
    assert_eq!(e.code(), ErrorCode::ResourceExhausted);
    assert!(e.message.contains("rate limited"), "{}", e.message);
    // Admin's bucket is its own.
    ok(begin_kind(&r, Role::Admin, SecretKind::DriveToken, "main").await);
}

// ----- SetBackupCredentials, sealed ------------------------------------------------------------

#[tokio::test]
async fn a_sealed_token_from_gateway_is_stored_sealed_and_the_helper_is_stopped() {
    let r = rig();
    make_ready(&r).await;
    r.h.daemon.set_flag(None, Flag::DriveReconnect, true);
    assert!(
        !replaced(good_upload(&r, Role::Gateway, TOKEN).await),
        "the first token"
    );
    // What the sealing unit was given: exactly the hand-built JSON.
    let seen = r.seal.plaintexts();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0],
        [
            br#"{"refresh_token": ""#.as_slice(),
            TOKEN,
            br#""}"#.as_slice()
        ]
        .concat()
    );
    // What was stored: the unit's answer, 0600, no plaintext, no leftovers.
    assert_eq!(std::fs::read(r.cred()).unwrap(), binary_answer(1));
    assert_eq!(
        std::fs::metadata(r.cred()).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let names: Vec<_> = std::fs::read_dir(&r.h.daemon.cfg.creds_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["drive-token.cred"]);
    // The helper was stopped and DRIVE_RECONNECT cleared.
    assert_eq!(stops(&r), 1);
    assert!(!r.h.daemon.flags_for("main").contains(&Flag::DriveReconnect));
    // One audit line for the replacement, naming the role and the form and nothing else.
    let audit = audit_text(&r);
    assert!(
        audit.contains("drive token replaced by gateway (sealed)"),
        "{audit}"
    );
    assert!(audit.contains("DRIVE_RECONNECT cleared"));
    assert!(!audit.contains(CANARY), "the token reached the audit log");
}

#[tokio::test]
async fn a_replacement_reports_replaced_and_follows_the_old_rule() {
    let r = rig();
    make_ready(&r).await;
    assert!(!replaced(good_upload(&r, Role::Gateway, TOKEN).await));
    let old = r.cred().with_file_name("drive-token.cred.old");
    assert!(!old.exists());
    // The second token replaces the first and the first is kept as .old.
    assert!(replaced(
        good_upload(&r, Role::Gateway, b"1//0gFAKE-second-token-0001").await
    ));
    assert_eq!(std::fs::read(r.cred()).unwrap(), binary_answer(2));
    assert_eq!(std::fs::read(&old).unwrap(), binary_answer(1));
    // The third finds an .old and keeps it: it is the last token that was proven.
    assert!(replaced(
        good_upload(&r, Role::Gateway, b"1//0gFAKE-third-token-00002").await
    ));
    assert_eq!(std::fs::read(r.cred()).unwrap(), binary_answer(3));
    assert_eq!(std::fs::read(&old).unwrap(), binary_answer(1));
    assert_eq!(stops(&r), 3);
}

#[tokio::test]
async fn the_nonce_is_single_use_and_a_replayed_box_is_the_one_permission_denied() {
    let r = rig();
    make_ready(&r).await;
    let (nonce, t) = begin(&r, Role::Gateway).await;
    let boxed = seal(
        &r.owner,
        &r.recipient.public_key(),
        "main",
        &nonce,
        t + 600,
        TOKEN,
    );
    let id = r.owner.public_key().key_id();
    ok(set_sealed(&r, Role::Gateway, "main", &nonce, id, boxed.clone()).await);
    let again = set_sealed(&r, Role::Gateway, "main", &nonce, id, boxed).await;
    let e = err(&again);
    assert_eq!(
        (e.code(), e.message.as_str()),
        (ErrorCode::PermissionDenied, DENIED)
    );
    assert_eq!(
        r.seal.plaintexts().len(),
        1,
        "the replay reached no sealing"
    );
}

#[tokio::test]
async fn every_failure_to_open_is_the_same_denial_and_spends_the_nonce() {
    let r = rig();
    make_ready(&r).await;
    let other_owner = OwnerSecretKey::generate().unwrap();
    let other_recipient = RecipientSecretKey::generate().unwrap();
    let id = r.owner.public_key().key_id();
    let pk = r.recipient.public_key();
    type Case = (
        &'static str,
        Box<dyn Fn(&[u8; 16], u64) -> (u32, Vec<u8>, &'static str, Role)>,
    );
    let cases: Vec<Case> = vec![
        ("wrong owner key", {
            let o = other_owner.public_key().key_id();
            let (ok_, pk) = (other_owner, pk);
            Box::new(move |n, t| {
                (
                    o,
                    seal(&ok_, &pk, "main", n, t + 600, TOKEN),
                    "main",
                    Role::Gateway,
                )
            })
        }),
        ("wrong recipient key", {
            let (o, pk2) = (
                OwnerSecretKey::from_bytes(&r.owner.to_bytes()[..]).unwrap(),
                other_recipient.public_key(),
            );
            Box::new(move |n, t| {
                (
                    id,
                    seal(&o, &pk2, "main", n, t + 600, TOKEN),
                    "main",
                    Role::Gateway,
                )
            })
        }),
        ("wrong signer key id", {
            let o = OwnerSecretKey::from_bytes(&r.owner.to_bytes()[..]).unwrap();
            Box::new(move |n, t| {
                (
                    id ^ 1,
                    seal(&o, &pk, "main", n, t + 600, TOKEN),
                    "main",
                    Role::Gateway,
                )
            })
        }),
        ("expired", {
            let o = OwnerSecretKey::from_bytes(&r.owner.to_bytes()[..]).unwrap();
            Box::new(move |n, t| {
                (
                    id,
                    seal(&o, &pk, "main", n, t - 1, TOKEN),
                    "main",
                    Role::Gateway,
                )
            })
        }),
        ("not_after too far", {
            let o = OwnerSecretKey::from_bytes(&r.owner.to_bytes()[..]).unwrap();
            Box::new(move |n, t| {
                (
                    id,
                    seal(&o, &pk, "main", n, t + 901, TOKEN),
                    "main",
                    Role::Gateway,
                )
            })
        }),
        ("sealed for another desktop", {
            let o = OwnerSecretKey::from_bytes(&r.owner.to_bytes()[..]).unwrap();
            Box::new(move |n, t| {
                (
                    id,
                    seal(&o, &pk, "other", n, t + 600, TOKEN),
                    "main",
                    Role::Gateway,
                )
            })
        }),
        ("a corrupted box", {
            let o = OwnerSecretKey::from_bytes(&r.owner.to_bytes()[..]).unwrap();
            Box::new(move |n, t| {
                let mut b = seal(&o, &pk, "main", n, t + 600, TOKEN);
                let last = b.len() - 1;
                b[last] ^= 1;
                (id, b, "main", Role::Gateway)
            })
        }),
    ];
    for (name, make) in cases {
        // Each attempt is its own rate window (6 an hour per role and desktop).
        r.h.clock.advance_secs(601);
        let (nonce, t) = begin(&r, Role::Gateway).await;
        let (signer, boxed, desktop, role) = make(&nonce, t);
        assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 1);
        let resp = set_sealed(&r, role, desktop, &nonce, signer, boxed.clone()).await;
        let e = err(&resp);
        assert_eq!(
            (e.code(), e.detail(), e.message.as_str()),
            (
                ErrorCode::PermissionDenied,
                ErrorDetail::Unspecified,
                DENIED
            ),
            "{name}"
        );
        assert!(!e.retryable);
        assert_eq!(
            r.h.daemon.nonce_store().outstanding(Role::Gateway),
            0,
            "{name}: the nonce is spent"
        );
        // The same nonce cannot be tried again, not even with a good box.
        let good = seal(&r.owner, &pk, "main", &nonce, t + 600, TOKEN);
        let resp = set_sealed(&r, role, "main", &nonce, id, good).await;
        assert_eq!(err(&resp).message, DENIED, "{name}: replay");
        r.h.clock.advance_secs(601);
    }
    // Nothing was ever sealed, written or stopped.
    assert!(r.seal.plaintexts().is_empty());
    assert!(!r.cred().exists());
    assert_eq!(stops(&r), 0);
    assert!(!audit_text(&r).contains("drive token replaced"));
}

#[tokio::test]
async fn an_unknown_or_foreign_nonce_is_denied_and_a_nonce_of_the_other_role_does_not_work() {
    let r = rig();
    make_ready(&r).await;
    let t = r.now();
    let pk = r.recipient.public_key();
    let id = r.owner.public_key().key_id();
    // A nonce privd never issued.
    let fake = [9u8; 16];
    let boxed = seal(&r.owner, &pk, "main", &fake, t + 600, TOKEN);
    assert_eq!(
        err(&set_sealed(&r, Role::Gateway, "main", &fake, id, boxed).await).message,
        DENIED
    );
    // A nonce an Admin asked for cannot be used by the Gateway, and stays outstanding.
    r.h.clock.advance_secs(601);
    let (n, t) = begin(&r, Role::Admin).await;
    let boxed = seal(&r.owner, &pk, "main", &n, t + 600, TOKEN);
    assert_eq!(
        err(&set_sealed(&r, Role::Gateway, "main", &n, id, boxed.clone()).await).message,
        DENIED
    );
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Admin), 1);
    // The same box works for the Admin that asked.
    ok(set_sealed(&r, Role::Admin, "main", &n, id, boxed).await);
    // An expired nonce (10 minutes on privd's monotonic clock).
    r.h.clock.advance_secs(601);
    let (n, t) = begin(&r, Role::Gateway).await;
    r.mono.advance_secs(600);
    let boxed = seal(&r.owner, &pk, "main", &n, t + 600, TOKEN);
    assert_eq!(
        err(&set_sealed(&r, Role::Gateway, "main", &n, id, boxed).await).message,
        DENIED
    );
}

#[tokio::test]
async fn a_nonce_for_another_kind_or_desktop_is_not_matched_and_stays() {
    let r = rig();
    make_ready(&r).await;
    // A RECOVERY_ACK nonce is no DRIVE_TOKEN nonce.
    let R::BeginSecretUpload(b) =
        ok(begin_kind(&r, Role::Gateway, SecretKind::RecoveryAck, "main").await)
    else {
        panic!()
    };
    let nonce: [u8; 16] = b.upload_nonce.as_ref().try_into().unwrap();
    let boxed = seal(
        &r.owner,
        &r.recipient.public_key(),
        "main",
        &nonce,
        b.server_time_unix + 600,
        TOKEN,
    );
    let id = r.owner.public_key().key_id();
    assert_eq!(
        err(&set_sealed(&r, Role::Gateway, "main", &nonce, id, boxed).await).message,
        DENIED
    );
    assert_eq!(
        r.h.daemon.nonce_store().outstanding(Role::Gateway),
        1,
        "it stays"
    );
}

#[tokio::test]
async fn without_an_owner_key_a_sealed_upload_says_so_after_spending_its_nonce() {
    let r = rig_with(true, false);
    make_ready(&r).await;
    let resp = good_upload(&r, Role::Gateway, TOKEN).await;
    let e = err(&resp);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::OwnerKeyNotEnrolled
        )
    );
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 0);
    assert!(!r.cred().exists() && r.seal.plaintexts().is_empty());
    // An invalid owner-key file counts as not enrolled.
    std::fs::write(r.h.daemon.cfg.state_dir.join("owner-key"), [0u8; 33]).unwrap();
    r.h.clock.advance_secs(601);
    let e = err(&good_upload(&r, Role::Gateway, TOKEN).await);
    assert_eq!(e.detail(), ErrorDetail::OwnerKeyNotEnrolled);
}

#[tokio::test]
async fn without_a_recipient_key_a_sealed_upload_is_backup_not_configured() {
    let r = rig_with(false, true);
    make_ready(&r).await;
    let (nonce, t) = begin(&r, Role::Gateway).await;
    let boxed = seal(
        &r.owner,
        &r.recipient.public_key(),
        "main",
        &nonce,
        t + 600,
        TOKEN,
    );
    let id = r.owner.public_key().key_id();
    let resp = set_sealed(&r, Role::Gateway, "main", &nonce, id, boxed).await;
    let e = err(&resp);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 0);
    assert!(!r.cred().exists());
}

#[tokio::test]
async fn an_old_32_byte_owner_key_file_still_works() {
    let r = rig();
    make_ready(&r).await;
    // The file of W5c-2: the raw key, no type byte.
    std::fs::write(
        r.h.daemon.cfg.state_dir.join("owner-key"),
        r.owner.public_key().as_bytes(),
    )
    .unwrap();
    assert!(!replaced(good_upload(&r, Role::Gateway, TOKEN).await));
}

#[tokio::test]
async fn an_opened_value_that_breaks_the_character_rule_is_invalid_not_denied() {
    let r = rig();
    make_ready(&r).await;
    for (i, bad) in [
        &b"has a space in it, 16+"[..],
        br#"quote"inside-the-token-ok"#,
        b"back\\slash-in-the-token-1",
        b"short",
        &[b'a'; 1025][..],
    ]
    .into_iter()
    .enumerate()
    {
        r.h.clock.advance_secs(601);
        let e = err(&good_upload(&r, Role::Gateway, bad).await);
        assert_eq!(e.code(), ErrorCode::InvalidArgument, "{i}");
        assert!(!e.message.contains("space in it"), "{}", e.message);
    }
    assert!(!r.cred().exists() && r.seal.plaintexts().is_empty());
}

#[tokio::test]
async fn a_running_job_refuses_and_nothing_is_written_but_the_nonce_is_spent() {
    let r = rig();
    make_ready(&r).await;
    ok(good_upload(&r, Role::Gateway, TOKEN).await);
    let before = std::fs::read(r.cred()).unwrap();
    // A job holds the desktop's slot (the same table the job runner admits through).
    let held = r.h.daemon.backups().take_all_slots().unwrap();
    r.h.clock.advance_secs(601);
    let (nonce, t) = begin(&r, Role::Gateway).await;
    let boxed = seal(
        &r.owner,
        &r.recipient.public_key(),
        "main",
        &nonce,
        t + 600,
        b"1//0gFAKE-new-token-value-00",
    );
    let id = r.owner.public_key().key_id();
    let resp = set_sealed(&r, Role::Gateway, "main", &nonce, id, boxed).await;
    let e = err(&resp);
    assert_eq!(
        (e.code(), e.detail(), e.retryable, e.retry_after_ms),
        (
            ErrorCode::ResourceExhausted,
            ErrorDetail::JobRunning,
            true,
            0
        )
    );
    assert_eq!(std::fs::read(r.cred()).unwrap(), before, "nothing written");
    assert_eq!(r.seal.plaintexts().len(), 1, "nothing sealed");
    assert_eq!(stops(&r), 1, "the helper was not stopped again");
    assert_eq!(
        r.h.daemon.nonce_store().outstanding(Role::Gateway),
        0,
        "spent"
    );
    // The plain Admin form is refused the same way, before the sealing unit is asked.
    let resp = call(
        &r.h,
        Role::Admin,
        plain_request("main", TOKEN.len()),
        vec![TOKEN.to_vec()],
    )
    .await;
    assert_eq!(err(&resp).detail(), ErrorDetail::JobRunning);
    // Once the job is gone a fresh nonce works.
    drop(held);
    r.h.clock.advance_secs(601);
    assert!(replaced(good_upload(&r, Role::Gateway, TOKEN).await));
}

// ----- SetBackupCredentials, plain -------------------------------------------------------------

#[tokio::test]
async fn a_plain_token_from_gateway_is_permission_denied_and_spends_no_nonce() {
    let r = rig();
    make_ready(&r).await;
    begin(&r, Role::Gateway).await;
    let resp = call(
        &r.h,
        Role::Gateway,
        plain_request("main", TOKEN.len()),
        vec![TOKEN.to_vec()],
    )
    .await;
    assert_eq!(err(&resp).code(), ErrorCode::PermissionDenied);
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 1);
    assert!(!r.cred().exists() && r.seal.plaintexts().is_empty());
}

#[tokio::test]
async fn a_plain_token_from_admin_needs_no_owner_key_no_recipient_key_and_no_nonce() {
    let r = rig_with(false, false);
    make_ready(&r).await;
    r.h.daemon.set_flag(None, Flag::DriveReconnect, true);
    let resp = call(
        &r.h,
        Role::Admin,
        plain_request("main", TOKEN.len()),
        vec![TOKEN.to_vec()],
    )
    .await;
    assert!(!replaced(resp));
    assert_eq!(std::fs::read(r.cred()).unwrap(), binary_answer(1));
    assert_eq!(stops(&r), 1);
    assert!(!r.h.daemon.flags_for("main").contains(&Flag::DriveReconnect));
    let audit = audit_text(&r);
    assert!(
        audit.contains("drive token replaced by admin (plain)"),
        "{audit}"
    );
    assert!(!audit.contains(CANARY));
    // A plain token with a forbidden character is refused before anything is sealed.
    for bad in [
        &b"has a space in it, 16+"[..],
        b"short",
        br#"a"b-token-token-token"#,
    ] {
        let resp = call(
            &r.h,
            Role::Admin,
            plain_request("main", bad.len()),
            vec![bad.to_vec()],
        )
        .await;
        assert_eq!(err(&resp).code(), ErrorCode::InvalidArgument);
    }
    assert_eq!(r.seal.plaintexts().len(), 1);
}

#[tokio::test]
async fn the_slot_layout_and_the_desktop_are_checked() {
    let r = rig();
    make_ready(&r).await;
    // An unknown desktop is NOT_FOUND and spends no nonce: a sealed slot with a valid Admin nonce
    // (issued for `main`) is sent to `nosuch`, and the nonce is still usable for `main` after.
    let (nonce, t) = begin(&r, Role::Admin).await;
    let id = r.owner.public_key().key_id();
    let pk = r.recipient.public_key();
    let boxed = seal(&r.owner, &pk, "nosuch", &nonce, t + 600, TOKEN);
    let resp = set_sealed(&r, Role::Admin, "nosuch", &nonce, id, boxed).await;
    assert_eq!(err(&resp).code(), ErrorCode::NotFound);
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Admin), 1);
    let boxed = seal(&r.owner, &pk, "main", &nonce, t + 600, TOKEN);
    ok(set_sealed(&r, Role::Admin, "main", &nonce, id, boxed).await);
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Admin), 0);
    // No slot, two slots, or a slot of another kind.
    let mut none = plain_request("main", 0);
    none.secret_slots.clear();
    assert_eq!(
        err(&call(&r.h, Role::Admin, none, vec![]).await).code(),
        ErrorCode::InvalidArgument
    );
    let mut two = plain_request("main", TOKEN.len());
    two.secret_slots.push(two.secret_slots[0].clone());
    assert_eq!(
        err(&call(&r.h, Role::Admin, two, vec![TOKEN.to_vec(), TOKEN.to_vec()]).await).code(),
        ErrorCode::InvalidArgument
    );
    let mut kind = plain_request("main", TOKEN.len());
    kind.secret_slots[0].kind = SecretKind::MacInput as i32;
    assert_eq!(
        err(&call(&r.h, Role::Admin, kind, vec![TOKEN.to_vec()]).await).code(),
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn sealed_slots_of_other_commands_stay_unimplemented() {
    let r = rig();
    make_ready(&r).await;
    let mut req = request(
        1,
        Command::SetUserPassword(pb::SetUserPasswordRequest {
            desktop_id: "main".into(),
        }),
    );
    req.secret_slots = vec![pb::SecretSlot {
        slot: 0,
        kind: SecretKind::UserPassword as i32,
        sealed: true,
        length: 100,
        upload_nonce: vec![0; 16].into(),
        ..Default::default()
    }];
    // (Admin only: a Gateway's SetUserPassword outside the setup window is refused earlier, for
    // want of the current password.)
    let resp = call(&r.h, Role::Admin, req, vec![vec![0u8; 100]]).await;
    assert_eq!(err(&resp).code(), ErrorCode::Unimplemented);
    // And a sealed DRIVE_TOKEN is not served by any other command.
    let mut req = request(
        1,
        Command::BackupRun(pb::BackupRunRequest {
            desktop_id: "main".into(),
        }),
    );
    req.secret_slots = vec![pb::SecretSlot {
        slot: 0,
        kind: SecretKind::DriveToken as i32,
        sealed: true,
        length: 100,
        upload_nonce: vec![0; 16].into(),
        ..Default::default()
    }];
    for role in [Role::Gateway, Role::Admin] {
        let resp = call(&r.h, role, req.clone(), vec![vec![0u8; 100]]).await;
        assert_eq!(err(&resp).code(), ErrorCode::Unimplemented, "{role:?}");
    }
}

// ----- the sealing unit ------------------------------------------------------------------------

#[tokio::test]
async fn a_bad_answer_from_the_sealing_unit_leaves_everything_as_it_was() {
    let r = rig();
    make_ready(&r).await;
    assert!(!replaced(good_upload(&r, Role::Gateway, TOKEN).await));
    let before = std::fs::read(r.cred()).unwrap();
    r.h.daemon.set_flag(None, Flag::DriveReconnect, true);
    for mode in [Mode::Text, Mode::Echo, Mode::Close, Mode::Oversized] {
        r.seal.set(mode);
        r.h.clock.advance_secs(601);
        let resp = good_upload(&r, Role::Gateway, b"1//0gFAKE-second-token-0001").await;
        let e = err(&resp);
        assert_eq!(e.code(), ErrorCode::Unavailable, "{mode:?}: {e:?}");
        assert!(e.retryable, "{mode:?}");
        assert_eq!(e.retry_after_ms, 5_000);
        assert!(!e.message.contains(CANARY));
        assert_eq!(std::fs::read(r.cred()).unwrap(), before, "{mode:?}: kept");
        assert!(!r.cred().with_file_name("drive-token.cred.old").exists());
    }
    assert_eq!(stops(&r), 1, "a failed seal does not stop the helper");
    assert!(
        r.h.daemon.flags_for("main").contains(&Flag::DriveReconnect),
        "and does not clear the flag"
    );
    // The unit recovers and the next try works.
    r.seal.set(Mode::Good);
    r.h.clock.advance_secs(601);
    assert!(replaced(good_upload(&r, Role::Gateway, TOKEN).await));
    assert!(!audit_text(&r).contains(CANARY));
}

#[tokio::test]
async fn a_missing_sealing_unit_is_backup_not_configured() {
    let r = rig();
    make_ready(&r).await;
    std::fs::remove_file(&r.h.daemon.cfg.credseal_socket).unwrap();
    let resp = call(
        &r.h,
        Role::Admin,
        plain_request("main", TOKEN.len()),
        vec![TOKEN.to_vec()],
    )
    .await;
    let e = err(&resp);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );
    assert!(!r.cred().exists());
    assert_eq!(stops(&r), 0);
}

#[tokio::test]
async fn a_failed_stop_of_the_helper_is_not_an_error() {
    let recipient = RecipientSecretKey::generate().unwrap();
    let _ = recipient;
    let runner = FakeRunner::with(|_| hx_agent::privd::runner::RunOutput {
        code: Some(1),
        ..Default::default()
    });
    let h = Harness::start_custom(
        GW,
        FakeProbe::default(),
        FakeIncus::new(),
        runner,
        |cfg, _| std::fs::create_dir_all(&cfg.creds_dir).unwrap(),
    );
    let seal = FakeSeal::start(&h.daemon.cfg.credseal_socket);
    let r = Rig {
        h,
        owner: OwnerSecretKey::generate().unwrap(),
        recipient,
        seal,
        mono: Arc::new(ManualMono::new()),
    };
    make_ready(&r).await;
    let resp = call(
        &r.h,
        Role::Admin,
        plain_request("main", TOKEN.len()),
        vec![TOKEN.to_vec()],
    )
    .await;
    assert!(!replaced(resp), "the credential was written");
    assert_eq!(stops(&r), 1);
    // The failed stop marks the helper stale (decision 52).
    assert!(r.h.daemon.backups().helper_may_be_stale());
}

fn replaced_lines(r: &Rig) -> usize {
    r.h.audit
        .lines()
        .iter()
        .filter(|l| l.contains("drive token replaced by"))
        .count()
}

async fn add_desktop(r: &Rig, id: &str) {
    r.h.incus.add_desktop(
        &format!("hx-{id}"),
        "ubuntu-24.04-xfce-basic",
        "alice",
        true,
    );
    r.h.daemon.register_desktop(id).unwrap();
}

#[tokio::test]
async fn after_a_set_the_reconnect_flag_is_cleared_and_exactly_one_audit_line_is_written() {
    let r = rig();
    make_ready(&r).await;
    r.h.daemon.set_flag(None, Flag::DriveReconnect, true);
    ok(good_upload(&r, Role::Gateway, TOKEN).await);
    assert!(!r.h.daemon.flags_for("main").contains(&Flag::DriveReconnect));
    assert_eq!(replaced_lines(&r), 1, "{}", audit_text(&r));
    assert!(
        !r.h.daemon.backups().helper_may_be_stale(),
        "the stop worked"
    );
}

#[tokio::test]
async fn a_failed_directory_sync_after_the_rename_is_a_warning_and_the_command_goes_on() {
    let r = rig();
    make_ready(&r).await;
    r.h.daemon.set_flag(None, Flag::DriveReconnect, true);
    r.h.daemon.set_dir_sync_fault(true);
    // Success: the credential is in place, the helper was stopped, the flag cleared, one audit line.
    assert!(!replaced(good_upload(&r, Role::Gateway, TOKEN).await));
    assert_eq!(std::fs::read(r.cred()).unwrap(), binary_answer(1));
    assert_eq!(stops(&r), 1);
    assert!(!r.h.daemon.flags_for("main").contains(&Flag::DriveReconnect));
    assert_eq!(replaced_lines(&r), 1, "{}", audit_text(&r));
    // A second one replaces it, with the .old rule, still under the fault.
    r.h.clock.advance_secs(601);
    assert!(replaced(good_upload(&r, Role::Gateway, TOKEN).await));
    assert_eq!(replaced_lines(&r), 2);
}

#[tokio::test]
async fn a_nonce_for_another_desktop_is_refused_and_stays_usable_for_its_own() {
    let r = rig();
    make_ready(&r).await;
    add_desktop(&r, "other").await;
    let R::BeginSecretUpload(b) =
        ok(begin_kind(&r, Role::Gateway, SecretKind::DriveToken, "other").await)
    else {
        panic!()
    };
    let nonce: [u8; 16] = b.upload_nonce.as_ref().try_into().unwrap();
    let t = b.server_time_unix;
    let id = r.owner.public_key().key_id();
    let pk = r.recipient.public_key();
    // Presented for `main`: refused (a box sealed for `main`, so only the nonce can be at fault).
    let boxed = seal(&r.owner, &pk, "main", &nonce, t + 600, TOKEN);
    let resp = set_sealed(&r, Role::Gateway, "main", &nonce, id, boxed).await;
    assert_eq!(err(&resp).message, DENIED);
    assert_eq!(
        r.h.daemon.nonce_store().outstanding(Role::Gateway),
        1,
        "it stays"
    );
    // Still good for `other`.
    let boxed = seal(&r.owner, &pk, "other", &nonce, t + 600, TOKEN);
    ok(set_sealed(&r, Role::Gateway, "other", &nonce, id, boxed).await);
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 0);
}

#[tokio::test]
async fn a_cancel_or_deadline_before_the_write_refuses_and_nothing_is_written() {
    use hx_agent::privd::cancel::CancelReason;
    let r = rig();
    make_ready(&r).await;
    for reason in [CancelReason::Cancelled, CancelReason::Deadline] {
        let mut ctx = Ctx::new(Role::Admin);
        ctx.secrets = vec![Some(Secret::new(TOKEN.to_vec()))];
        ctx.cancel.cancel(reason);
        let resp =
            r.h.daemon
                .handle(plain_request("main", TOKEN.len()), ctx)
                .await;
        assert!(
            matches!(
                err(&resp).code(),
                ErrorCode::Cancelled | ErrorCode::DeadlineExceeded
            ),
            "{resp:?}"
        );
    }
    assert!(!r.cred().exists() && r.seal.plaintexts().is_empty());
    assert_eq!(stops(&r), 0);
    assert_eq!(replaced_lines(&r), 0);
    // The slots were released: they can all be taken again.
    drop(
        r.h.daemon
            .backups()
            .take_all_slots()
            .expect("slots are free"),
    );
}

#[tokio::test]
async fn a_second_set_waits_for_the_desktop_lock_and_then_runs() {
    let r = rig();
    make_ready(&r).await;
    let held =
        r.h.daemon
            .lock_desktop(&Ctx::new(Role::Admin), "main", true)
            .await
            .unwrap();
    let d = r.h.daemon.clone();
    let task = tokio::spawn(async move {
        let mut ctx = Ctx::new(Role::Admin);
        ctx.secrets = vec![Some(Secret::new(TOKEN.to_vec()))];
        d.handle(plain_request("main", TOKEN.len()), ctx).await
    });
    // Proof that the second call is waiting on the desktop lock: the lock reports one waiter. No
    // fixed sleep decides it; the loop ends when the waiter appears (or fails at 30 s).
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while r.h.daemon.desktop_lock_waiters("main") != 1 {
        assert!(std::time::Instant::now() < until, "the call never waited");
        assert!(
            !task.is_finished(),
            "it must not finish while the lock is held"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!task.is_finished(), "it waits for the lock");
    assert!(!r.cred().exists() && r.seal.plaintexts().is_empty());
    drop(held);
    let resp = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("it ran once the lock was free")
        .unwrap();
    assert!(!replaced(resp));
    assert_eq!(replaced_lines(&r), 1);
}

#[tokio::test]
async fn partly_taken_slots_are_released_when_one_desktop_is_busy() {
    let r = rig();
    make_ready(&r).await;
    for id in ["alpha", "gamma"] {
        add_desktop(&r, id).await;
    }
    let mut all = r.h.daemon.backups().take_all_slots().expect("all free");
    assert_eq!(all.len(), 3, "alpha, gamma and main (in that order)");
    // Keep only the middle one (gamma) busy, as a running job of it would.
    let busy = all.remove(1);
    drop(all);
    // alpha is taken first, then gamma fails: alpha must not stay taken.
    assert_eq!(r.h.daemon.backups().take_all_slots().unwrap_err(), "gamma");
    drop(busy);
    drop(
        r.h.daemon
            .backups()
            .take_all_slots()
            .expect("nothing leaked"),
    );
}

#[tokio::test]
async fn a_leftover_old_credential_marks_the_helper_stale_at_start() {
    let r = rig();
    make_ready(&r).await;
    assert!(!r.h.daemon.backups().helper_may_be_stale());
    ok(good_upload(&r, Role::Gateway, TOKEN).await);
    r.h.clock.advance_secs(601);
    assert!(replaced(good_upload(&r, Role::Gateway, TOKEN).await));
    assert!(r.cred().with_file_name("drive-token.cred.old").exists());
    // A privd that starts now (a crash between the write and the stop is the case) is stale
    // until a stop succeeds.
    assert!(r.h.restart_daemon().backups().helper_may_be_stale());
}

// ----- rate limits and hygiene ----------------------------------------------------------------

#[tokio::test]
async fn set_is_limited_to_six_an_hour_per_role_and_desktop_also_for_admin() {
    let r = rig();
    make_ready(&r).await;
    for i in 0..6 {
        let resp = call(
            &r.h,
            Role::Admin,
            plain_request("main", TOKEN.len()),
            vec![TOKEN.to_vec()],
        )
        .await;
        assert!(
            matches!(resp.result, Some(R::SetBackupCredentials(_))),
            "{i}: {resp:?}"
        );
    }
    let resp = call(
        &r.h,
        Role::Admin,
        plain_request("main", TOKEN.len()),
        vec![TOKEN.to_vec()],
    )
    .await;
    let e = err(&resp);
    assert_eq!(e.code(), ErrorCode::ResourceExhausted);
    assert!(e.message.contains("rate limited"));
    // A request refused by the rate limit does not consume its nonce (ipc.md 5.2): the Admin
    // bucket is spent, so a sealed upload with an Admin nonce is refused before the nonce is
    // looked at, and the nonce is still outstanding.
    let (nonce, t) = begin(&r, Role::Admin).await;
    let boxed = seal(
        &r.owner,
        &r.recipient.public_key(),
        "main",
        &nonce,
        t + 600,
        TOKEN,
    );
    let id = r.owner.public_key().key_id();
    let resp = set_sealed(&r, Role::Admin, "main", &nonce, id, boxed).await;
    assert!(err(&resp).message.contains("rate limited"), "{resp:?}");
    assert_eq!(
        r.h.daemon.nonce_store().outstanding(Role::Admin),
        1,
        "a rate-limit refusal does not consume the nonce"
    );
    // Another role has its own bucket: Gateway is not affected.
    assert!(replaced(good_upload(&r, Role::Gateway, TOKEN).await));
}

#[tokio::test]
async fn nothing_secret_is_in_the_audit_log_errors_or_the_sealing_unit_beyond_the_json() {
    let r = rig();
    make_ready(&r).await;
    let mut all_text = String::new();
    ok(good_upload(&r, Role::Gateway, TOKEN).await);
    for bad in [&b"has a space in it, 16+ FAKE-refresh-token"[..]] {
        r.h.clock.advance_secs(601);
        all_text.push_str(&format!("{:?}", good_upload(&r, Role::Gateway, bad).await));
    }
    r.h.clock.advance_secs(601);
    r.seal.set(Mode::Echo);
    all_text.push_str(&format!(
        "{:?}",
        good_upload(&r, Role::Gateway, TOKEN).await
    ));
    r.seal.set(Mode::Good);
    all_text.push_str(&audit_text(&r));
    assert!(!all_text.contains(CANARY), "{all_text}");
    // The only thing the unit ever sees is the credential JSON (and the echo case's own).
    let seen = r.seal.plaintexts();
    assert!(
        seen.iter()
            .all(|p| p.starts_with(br#"{"refresh_token": ""#))
    );
    // The stored file is the unit's answer, never the plaintext.
    let stored = std::fs::read(r.cred()).unwrap();
    assert!(!stored.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()));
}
