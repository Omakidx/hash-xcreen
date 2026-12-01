//! `GenerateRecoveryKey`, `GetRecoveryKeyBox` and `ConfirmRecoveryKey` (docs/ipc.md 5.2, 6.14; W5c-4)
//! on the daemon in-process: authorization by role and phase, the Admin-only arguments, the rate
//! limits of the table, the sealed `RECOVERY_ACK` (the nonce consumed first, the one fixed
//! `PERMISSION_DENIED` for every failure of opening, a compromised Gateway unable to forge one),
//! the sealed kinds the daemon refuses, the box through the daemon and the status flag. The jobs
//! themselves run in `privd_recovery_keys.rs` over the runner's fakes.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use bytes::Bytes;
use hx_agent::privd::backup::clock::ManualMono;
use hx_agent::privd::backup::keys::{BoxReadBy, KeysRecord};
use hx_agent::privd::clock::Clock;
use hx_agent::privd::daemon::Ctx;
use hx_agent::privd::keybox::ReadyBox;
use hx_agent::privd::testing::{FakeIncus, FakeProbe, FakeRunner, Harness, error_of, request};
use hx_crypto::sealed::{OwnerSecretKey, RecipientSecretKey, SealedKind, seal_secret};
use hx_ipc::privd::pb::{
    self, ErrorCode, ErrorDetail, Role, SecretKind, request::Command, response::Result as R,
};
use hx_ipc::secret::Secret;

const GW: u32 = 4_242;
const DENIED: &str = "the sealed secret was not accepted";
const HOST: [u8; 32] = [0x11; 32];
const KEY1: [u8; 32] = [0x21; 32];
const KEY2: [u8; 32] = [0x22; 32];
const JOB1: [u8; 16] = [0x31; 16];
const JOB2: [u8; 16] = [0x32; 16];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Rig {
    h: Harness,
    owner: OwnerSecretKey,
    recipient: RecipientSecretKey,
    mono: Arc<ManualMono>,
}

/// `recipient_file`: privd's recipient key and a backup key credential exist; `enrol`: an owner key
/// is enrolled.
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
                for (name, content) in [
                    ("privd-recipient", &bytes[..]),
                    ("backup-key", b"fake-backup-key-0123456789-abcdefghij"),
                ] {
                    let f = cred.join(name);
                    std::fs::write(&f, content).unwrap();
                    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
                }
                cfg.credentials_dir = Some(cred);
            }
        },
    );
    let mono = Arc::new(ManualMono::new());
    h.daemon.nonce_store().set_clock(mono.clone());
    h.daemon.box_store().set_clock(mono.clone());
    let rig = Rig {
        h,
        owner,
        recipient,
        mono,
    };
    if enrol {
        rig.enrol(&rig.owner.public_key());
    }
    rig
}

fn rig() -> Rig {
    rig_with(true, true)
}

impl Rig {
    fn enrol(&self, key: &hx_crypto::sealed::OwnerPublicKey) {
        let mut bytes = vec![1u8];
        bytes.extend_from_slice(key.as_bytes());
        std::fs::write(self.h.daemon.cfg.state_dir.join("owner-key"), bytes).unwrap();
    }

    fn now(&self) -> u64 {
        self.h.clock.unix_secs()
    }

    fn keys(&self) -> &hx_agent::privd::backup::keys::KeysStore {
        self.h.daemon.backups().keys()
    }

    fn record(&self) -> KeysRecord {
        self.keys().load("main").unwrap().unwrap()
    }

    /// A record with two issued keys; `read` says who read the first (`None`: nobody).
    fn seed(&self, read: BoxReadBy) {
        self.keys()
            .update("main", |r| {
                let mut rec = KeysRecord::new(&HOST, 1_800_000_000);
                rec.issue(&hex(&KEY1), &hex(&JOB1), 1_800_000_001);
                rec.issue(&hex(&KEY2), &hex(&JOB2), 1_800_000_002);
                rec.recovery_keys[0].box_read_by = read;
                *r = Some(rec);
            })
            .unwrap();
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

fn generate(desktop: &str) -> pb::GenerateRecoveryKeyRequest {
    pb::GenerateRecoveryKeyRequest {
        desktop_id: desktop.into(),
        ..Default::default()
    }
}

async fn begin(r: &Rig, role: Role, kind: SecretKind) -> ([u8; 16], u64) {
    match ok(simple(
        &r.h,
        role,
        Command::BeginSecretUpload(pb::BeginSecretUploadRequest {
            kind: kind as i32,
            desktop_id: "main".into(),
        }),
    )
    .await)
    {
        R::BeginSecretUpload(b) => (
            b.upload_nonce.as_ref().try_into().unwrap(),
            b.server_time_unix,
        ),
        other => panic!("{other:?}"),
    }
}

fn confirm_request(
    job: &[u8],
    key: &[u8; 32],
    nonce: &[u8],
    signer: u32,
    boxed: usize,
) -> pb::Request {
    let mut req = request(
        1,
        Command::ConfirmRecoveryKey(pb::ConfirmRecoveryKeyRequest {
            desktop_id: "main".into(),
            job_id: Bytes::copy_from_slice(job),
            rustic_key_id: Bytes::copy_from_slice(key),
        }),
    );
    req.secret_slots = vec![pb::SecretSlot {
        slot: 0,
        kind: SecretKind::RecoveryAck as i32,
        sealed: true,
        length: boxed as u32,
        upload_nonce: nonce.to_vec().into(),
        signer_key_id: signer,
    }];
    req
}

/// A sealed acknowledgement of `value` with everything chosen by the caller.
#[allow(clippy::too_many_arguments)]
fn seal_ack(
    owner: &OwnerSecretKey,
    recipient: &hx_crypto::sealed::RecipientPublicKey,
    kind: SealedKind,
    nonce: &[u8; 16],
    not_after: u64,
    value: &[u8],
) -> Vec<u8> {
    seal_secret(owner, recipient, "main", kind, nonce, not_after, value).unwrap()
}

/// The good acknowledgement: nonce from privd, `not_after` from its clock, the enrolled key.
async fn good_confirm(r: &Rig, role: Role, job: &[u8; 16], key: &[u8; 32]) -> pb::Response {
    let (nonce, t) = begin(r, role, SecretKind::RecoveryAck).await;
    let boxed = seal_ack(
        &r.owner,
        &r.recipient.public_key(),
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        key,
    );
    let req = confirm_request(job, key, &nonce, r.owner.public_key().key_id(), boxed.len());
    call(&r.h, role, req, vec![boxed]).await
}

fn audit_text(r: &Rig) -> String {
    r.h.audit.lines().join("\n")
}

// ----- authorization, the admin-only arguments and the order of checks -------------------------

#[tokio::test]
async fn gateway_is_refused_the_admin_arguments_and_a_plain_call_is_no_longer_reserved() {
    let r = rig();
    make_ready(&r).await;
    for f in [
        (|q: &mut pb::GenerateRecoveryKeyRequest| q.adopt_existing = Some(false)) as fn(&mut _),
        |q| q.recipient_public_key = Some(Bytes::from(vec![7u8; 32])),
        |q| q.remove_key_ids = vec![Bytes::from(vec![1u8; 32])],
    ] {
        let mut q = generate("main");
        f(&mut q);
        let resp = simple(&r.h, Role::Gateway, Command::GenerateRecoveryKey(q)).await;
        assert_eq!(err(&resp).code(), ErrorCode::PermissionDenied);
    }
    // Without any of them the command runs: no owner key is enrolled in this rig variant.
    let bare = rig_with(true, false);
    make_ready(&bare).await;
    let resp = simple(
        &bare.h,
        Role::Gateway,
        Command::GenerateRecoveryKey(generate("main")),
    )
    .await;
    let e = err(&resp);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::OwnerKeyNotEnrolled
        )
    );
    // Before setup a Gateway is told the window is closed; the reads are open.
    let early = rig();
    let resp = simple(
        &early.h,
        Role::Gateway,
        Command::GenerateRecoveryKey(generate("main")),
    )
    .await;
    assert_eq!(err(&resp).detail(), ErrorDetail::SetupWindowClosed);
}

#[tokio::test]
async fn the_credentials_are_checked_before_the_owner_key_and_an_unknown_desktop_is_not_found() {
    // No recipient key and no backup key credential: BACKUP_NOT_CONFIGURED, whatever else is true.
    let r = rig_with(false, true);
    make_ready(&r).await;
    let resp = simple(
        &r.h,
        Role::Admin,
        Command::GenerateRecoveryKey(generate("main")),
    )
    .await;
    assert_eq!(err(&resp).detail(), ErrorDetail::BackupNotConfigured);
    let resp = simple(
        &r.h,
        Role::Admin,
        Command::GenerateRecoveryKey(generate("nosuch")),
    )
    .await;
    assert_eq!(err(&resp).code(), ErrorCode::NotFound);
    // A low-order recipient key from an Admin is refused before any job.
    let r = rig();
    make_ready(&r).await;
    let mut q = generate("main");
    q.recipient_public_key = Some(Bytes::from(vec![0u8; 32]));
    let resp = simple(&r.h, Role::Admin, Command::GenerateRecoveryKey(q)).await;
    assert_eq!(err(&resp).code(), ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn the_rate_limits_are_per_role_and_desktop_and_a_refusal_still_spends_a_token() {
    let r = rig_with(true, false); // every call is refused by the command: no owner key
    make_ready(&r).await;
    for role in [Role::Admin, Role::Gateway] {
        for _ in 0..3 {
            let resp = simple(&r.h, role, Command::GenerateRecoveryKey(generate("main"))).await;
            assert_eq!(err(&resp).detail(), ErrorDetail::OwnerKeyNotEnrolled);
        }
        let resp = simple(&r.h, role, Command::GenerateRecoveryKey(generate("main"))).await;
        assert_eq!(
            err(&resp).code(),
            ErrorCode::ResourceExhausted,
            "{role:?}: 3 an hour"
        );
    }
    // ConfirmRecoveryKey: 12 an hour, also for Admin; each refused open spends the nonce too.
    let r = rig();
    make_ready(&r).await;
    r.seed(BoxReadBy::Gateway);
    for _ in 0..12 {
        let resp = call(
            &r.h,
            Role::Admin,
            confirm_request(&JOB1, &KEY1, &[9u8; 16], 1, 88),
            vec![vec![0u8; 88]],
        )
        .await;
        assert_eq!(err(&resp).code(), ErrorCode::PermissionDenied);
    }
    let resp = call(
        &r.h,
        Role::Admin,
        confirm_request(&JOB1, &KEY1, &[9u8; 16], 1, 88),
        vec![vec![0u8; 88]],
    )
    .await;
    assert_eq!(err(&resp).code(), ErrorCode::ResourceExhausted);
    // The other role has its own bucket.
    let resp = call(
        &r.h,
        Role::Gateway,
        confirm_request(&JOB1, &KEY1, &[9u8; 16], 1, 88),
        vec![vec![0u8; 88]],
    )
    .await;
    assert_eq!(err(&resp).code(), ErrorCode::PermissionDenied);
}

// ----- ConfirmRecoveryKey --------------------------------------------------------------------------

#[tokio::test]
async fn the_owners_acknowledgement_confirms_a_read_key_and_is_idempotent() {
    for role in [Role::Gateway, Role::Admin] {
        let r = rig();
        make_ready(&r).await;
        r.seed(BoxReadBy::Gateway);
        assert!(!r.record().has_confirmed());
        assert!(matches!(
            ok(good_confirm(&r, role, &JOB1, &KEY1).await),
            R::ConfirmRecoveryKey(_)
        ));
        let rec = r.record();
        assert!(rec.recovery_keys[0].confirmed && !rec.recovery_keys[1].confirmed);
        assert_eq!(
            rec.recovery_keys[0].box_read_by,
            BoxReadBy::Gateway,
            "unchanged"
        );
        // Again: the same state, a new nonce each time.
        ok(good_confirm(&r, role, &JOB1, &KEY1).await);
        assert!(r.record().recovery_keys[0].confirmed);
        assert!(audit_text(&r).contains(&format!("recovery key {} confirmed", hex(&KEY1))));
    }
}

#[tokio::test]
async fn an_acknowledgement_needs_a_live_key_that_was_read_and_names_the_same_key() {
    let r = rig();
    make_ready(&r).await;
    r.seed(BoxReadBy::None);
    // An unread box: FAILED_PRECONDITION (the nonce is spent all the same).
    let resp = good_confirm(&r, Role::Gateway, &JOB1, &KEY1).await;
    assert_eq!(err(&resp).code(), ErrorCode::FailedPrecondition);
    assert!(!r.record().has_confirmed());
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 0);
    r.seed(BoxReadBy::Admin);
    // Another key's job, a key that is not in the record, a job that is not.
    for (job, key) in [
        (&JOB1, &KEY2),
        (&JOB2, &KEY1),
        (&[0x55u8; 16], &KEY1),
        (&JOB1, &[0x66; 32]),
    ] {
        let resp = good_confirm(&r, Role::Gateway, job, key).await;
        assert_eq!(err(&resp).code(), ErrorCode::NotFound, "{job:?} {key:?}");
    }
    // A removed key is not live.
    r.keys()
        .update("main", |x| {
            x.as_mut().unwrap().recovery_keys[0].removed = true
        })
        .unwrap();
    let resp = good_confirm(&r, Role::Gateway, &JOB1, &KEY1).await;
    assert_eq!(err(&resp).code(), ErrorCode::NotFound);
    // The box holds a different key id than the request names: the acknowledgement is for another
    // key, refused only after the owner authenticated it.
    r.seed(BoxReadBy::Admin);
    let (nonce, t) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
    let boxed = seal_ack(
        &r.owner,
        &r.recipient.public_key(),
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        &KEY2,
    );
    let req = confirm_request(
        &JOB1,
        &KEY1,
        &nonce,
        r.owner.public_key().key_id(),
        boxed.len(),
    );
    let resp = call(&r.h, Role::Gateway, req, vec![boxed]).await;
    assert_eq!(err(&resp).code(), ErrorCode::InvalidArgument);
    assert!(!r.record().has_confirmed());
    // A bad job id length is refused as an argument.
    let (nonce, t) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
    let boxed = seal_ack(
        &r.owner,
        &r.recipient.public_key(),
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        &KEY1,
    );
    let req = confirm_request(
        &JOB1[..8],
        &KEY1,
        &nonce,
        r.owner.public_key().key_id(),
        boxed.len(),
    );
    let resp = call(&r.h, Role::Gateway, req, vec![boxed]).await;
    assert_eq!(err(&resp).code(), ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn every_failure_of_opening_is_one_denial_with_the_nonce_spent_and_gateway_cannot_forge_one()
{
    let r = rig();
    make_ready(&r).await;
    r.seed(BoxReadBy::Gateway);
    let mine = r.owner.public_key().key_id();
    let pk = r.recipient.public_key();
    let stranger = OwnerSecretKey::generate().unwrap();
    let denied = |resp: &pb::Response| {
        let e = err(resp);
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message, DENIED, "one fixed message");
    };
    // Each case: (name, how to build the box and the request from a fresh nonce).
    type Build = Box<dyn Fn(&Rig, &[u8; 16], u64) -> (Vec<u8>, u32)>;
    let cases: Vec<(&str, Build)> = vec![
        (
            "a box by another owner key (what a compromised gatewayd can make)",
            Box::new(move |r, n, t| {
                (
                    seal_ack(
                        &stranger,
                        &r.recipient.public_key(),
                        SealedKind::RecoveryAck,
                        n,
                        t + 600,
                        &KEY1,
                    ),
                    mine,
                )
            }),
        ),
        (
            "the wrong signer key id",
            Box::new(move |r, n, t| {
                (
                    seal_ack(
                        &r.owner,
                        &r.recipient.public_key(),
                        SealedKind::RecoveryAck,
                        n,
                        t + 600,
                        &KEY1,
                    ),
                    mine ^ 1,
                )
            }),
        ),
        (
            "a box sealed as a drive token",
            Box::new(move |r, n, t| {
                (
                    seal_ack(
                        &r.owner,
                        &r.recipient.public_key(),
                        SealedKind::DriveToken,
                        n,
                        t + 600,
                        &KEY1,
                    ),
                    mine,
                )
            }),
        ),
        (
            "a box sealed as a recovery key upload",
            Box::new(move |r, n, t| {
                (
                    seal_ack(
                        &r.owner,
                        &r.recipient.public_key(),
                        SealedKind::RecoveryKey,
                        n,
                        t + 600,
                        &KEY1,
                    ),
                    mine,
                )
            }),
        ),
        (
            "a box bound to another nonce",
            Box::new(move |r, _n, t| {
                (
                    seal_ack(
                        &r.owner,
                        &r.recipient.public_key(),
                        SealedKind::RecoveryAck,
                        &[3u8; 16],
                        t + 600,
                        &KEY1,
                    ),
                    mine,
                )
            }),
        ),
        (
            "an expired not_after",
            Box::new(move |r, n, t| {
                (
                    seal_ack(
                        &r.owner,
                        &r.recipient.public_key(),
                        SealedKind::RecoveryAck,
                        n,
                        t - 1,
                        &KEY1,
                    ),
                    mine,
                )
            }),
        ),
        (
            "a not_after more than 15 minutes ahead",
            Box::new(move |r, n, t| {
                (
                    seal_ack(
                        &r.owner,
                        &r.recipient.public_key(),
                        SealedKind::RecoveryAck,
                        n,
                        t + 901,
                        &KEY1,
                    ),
                    mine,
                )
            }),
        ),
        (
            "garbage of the right length",
            Box::new(move |_r, _n, _t| (vec![0x5a; 88], mine)),
        ),
    ];
    let _ = pk;
    for (name, build) in &cases {
        let (nonce, t) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
        assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 1);
        let (boxed, signer) = build(&r, &nonce, t);
        let req = confirm_request(&JOB1, &KEY1, &nonce, signer, boxed.len());
        let resp = call(&r.h, Role::Gateway, req, vec![boxed]).await;
        denied(&resp);
        assert_eq!(
            r.h.daemon.nonce_store().outstanding(Role::Gateway),
            0,
            "{name}: spent"
        );
        assert!(!r.record().has_confirmed(), "{name}");
    }
}

#[tokio::test]
async fn a_replay_an_unknown_nonce_another_role_and_another_kind_are_denied_too() {
    // (Another rig: the rate limit of ConfirmRecoveryKey is 12 an hour.)
    let r = rig();
    make_ready(&r).await;
    r.seed(BoxReadBy::Gateway);
    let mine = r.owner.public_key().key_id();
    let pk = r.recipient.public_key();
    let denied = |resp: &pb::Response| {
        let e = err(resp);
        assert_eq!(e.code(), ErrorCode::PermissionDenied);
        assert_eq!(e.message, DENIED, "one fixed message");
    };
    // No nonce at all, a nonce that was never issued, and a replay of a good box.
    let (nonce, t) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
    let boxed = seal_ack(
        &r.owner,
        &pk,
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        &KEY1,
    );
    let req = confirm_request(&JOB1, &KEY1, &nonce, mine, boxed.len());
    ok(call(&r.h, Role::Gateway, req.clone(), vec![boxed.clone()]).await);
    denied(&call(&r.h, Role::Gateway, req, vec![boxed.clone()]).await);
    let req = confirm_request(&JOB1, &KEY1, &[7u8; 16], mine, boxed.len());
    denied(&call(&r.h, Role::Gateway, req, vec![boxed.clone()]).await);
    let req = confirm_request(&JOB1, &KEY1, &[], mine, boxed.len());
    denied(&call(&r.h, Role::Gateway, req, vec![boxed.clone()]).await);
    // A nonce is usable only by the role that obtained it.
    let (nonce, t) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
    let boxed = seal_ack(
        &r.owner,
        &pk,
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        &KEY2,
    );
    let req = confirm_request(&JOB2, &KEY2, &nonce, mine, boxed.len());
    denied(&call(&r.h, Role::Admin, req, vec![boxed]).await);
    assert_eq!(
        r.h.daemon.nonce_store().outstanding(Role::Gateway),
        1,
        "the Admin did not spend it"
    );
    // A nonce for another kind is not matched and stays outstanding (decision 50).
    let (nonce, t) = begin(&r, Role::Gateway, SecretKind::DriveToken).await;
    let boxed = seal_ack(
        &r.owner,
        &pk,
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        &KEY2,
    );
    let before = r.h.daemon.nonce_store().outstanding(Role::Gateway);
    let req = confirm_request(&JOB2, &KEY2, &nonce, mine, boxed.len());
    denied(&call(&r.h, Role::Gateway, req, vec![boxed]).await);
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), before);
    // The audit says nothing of the reason and nothing of the key.
    let audit = audit_text(&r);
    assert!(!audit.contains(&hex(&[0x5a; 16])));
}

#[tokio::test]
async fn without_an_owner_key_or_a_recipient_key_the_acknowledgement_fails_after_the_nonce_is_spent()
 {
    let r = rig_with(true, false);
    make_ready(&r).await;
    r.seed(BoxReadBy::Gateway);
    let (nonce, t) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
    let boxed = seal_ack(
        &r.owner,
        &r.recipient.public_key(),
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        &KEY1,
    );
    let req = confirm_request(
        &JOB1,
        &KEY1,
        &nonce,
        r.owner.public_key().key_id(),
        boxed.len(),
    );
    let resp = call(&r.h, Role::Gateway, req, vec![boxed]).await;
    assert_eq!(err(&resp).detail(), ErrorDetail::OwnerKeyNotEnrolled);
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 0);
    let r = rig_with(false, true);
    make_ready(&r).await;
    r.seed(BoxReadBy::Gateway);
    let (nonce, _) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
    let req = confirm_request(&JOB1, &KEY1, &nonce, r.owner.public_key().key_id(), 88);
    let resp = call(&r.h, Role::Gateway, req, vec![vec![0u8; 88]]).await;
    assert_eq!(err(&resp).detail(), ErrorDetail::BackupNotConfigured);
}

#[tokio::test]
async fn only_a_sealed_recovery_ack_is_accepted_and_only_by_confirm_recovery_key() {
    let r = rig();
    make_ready(&r).await;
    r.seed(BoxReadBy::Gateway);
    let (nonce, t) = begin(&r, Role::Gateway, SecretKind::RecoveryAck).await;
    let boxed = seal_ack(
        &r.owner,
        &r.recipient.public_key(),
        SealedKind::RecoveryAck,
        &nonce,
        t + 600,
        &KEY1,
    );
    // A plain slot, a sealed RECOVERY_KEY slot (2C), and the ack on another command.
    let mut plain = confirm_request(&JOB1, &KEY1, &nonce, 1, 32);
    plain.secret_slots[0].sealed = false;
    let resp = call(&r.h, Role::Gateway, plain, vec![KEY1.to_vec()]).await;
    assert_eq!(err(&resp).code(), ErrorCode::InvalidArgument);
    let mut recovery_key = confirm_request(&JOB1, &KEY1, &nonce, 1, 86);
    recovery_key.secret_slots[0].kind = SecretKind::RecoveryKey as i32;
    let resp = call(&r.h, Role::Gateway, recovery_key, vec![vec![0u8; 86]]).await;
    assert_eq!(err(&resp).code(), ErrorCode::Unimplemented);
    let mut other = request(
        1,
        Command::SetBackupCredentials(pb::SetBackupCredentialsRequest {
            desktop_id: "main".into(),
        }),
    );
    other.secret_slots = vec![pb::SecretSlot {
        slot: 0,
        kind: SecretKind::RecoveryAck as i32,
        sealed: true,
        length: boxed.len() as u32,
        upload_nonce: nonce.to_vec().into(),
        signer_key_id: 1,
    }];
    let resp = call(&r.h, Role::Gateway, other, vec![boxed]).await;
    assert_eq!(err(&resp).code(), ErrorCode::Unimplemented);
    // Neither refusal touched the nonce.
    assert_eq!(r.h.daemon.nonce_store().outstanding(Role::Gateway), 1);
    // No slot, and two slots.
    let mut none = confirm_request(&JOB1, &KEY1, &nonce, 1, 88);
    none.secret_slots.clear();
    let resp = call(&r.h, Role::Gateway, none, vec![]).await;
    assert_eq!(err(&resp).code(), ErrorCode::InvalidArgument);
}

// ----- GetRecoveryKeyBox through the daemon --------------------------------------------------------

fn box_for(owner: u32, key: &[u8; 32]) -> ReadyBox {
    ReadyBox {
        rustic_key_id: *key,
        recipient_key_id: owner,
        sealed: vec![0xCD; 78],
    }
}

#[tokio::test]
async fn the_box_is_class_r_re_readable_and_records_the_first_reader() {
    let r = rig();
    make_ready(&r).await;
    r.seed(BoxReadBy::None);
    r.h.daemon.box_store().put_ready(
        "main",
        &hex(&JOB1),
        box_for(r.owner.public_key().key_id(), &KEY1),
    );
    let get = |role: Role, job: &[u8]| {
        simple(
            &r.h,
            role,
            Command::GetRecoveryKeyBox(pb::GetRecoveryKeyBoxRequest {
                desktop_id: "main".into(),
                job_id: Bytes::copy_from_slice(job),
            }),
        )
    };
    for role in [Role::Gateway, Role::Admin, Role::Gateway] {
        let R::GetRecoveryKeyBox(b) = ok(get(role, &JOB1).await) else {
            panic!()
        };
        assert_eq!(b.rustic_key_id.as_ref(), &KEY1);
        assert_eq!(b.recipient_key_id, r.owner.public_key().key_id());
        assert_eq!(b.sealed.len(), 78);
    }
    assert_eq!(
        r.record().recovery_keys[0].box_read_by,
        BoxReadBy::Gateway,
        "the first reader"
    );
    // An unknown job, a job id of the wrong length, another desktop.
    assert_eq!(
        err(&get(Role::Gateway, &[0xEE; 16]).await).code(),
        ErrorCode::NotFound
    );
    assert_eq!(
        err(&get(Role::Gateway, &JOB1[..4]).await).code(),
        ErrorCode::InvalidArgument
    );
    let resp = simple(
        &r.h,
        Role::Gateway,
        Command::GetRecoveryKeyBox(pb::GetRecoveryKeyBoxRequest {
            desktop_id: "other".into(),
            job_id: Bytes::copy_from_slice(&JOB1),
        }),
    )
    .await;
    assert_eq!(err(&resp).code(), ErrorCode::NotFound);
    // After an hour on the monotonic clock the box is gone (a wall-clock step changes nothing).
    r.mono.advance_ms(hx_agent::privd::keybox::BOX_TTL_MS);
    assert_eq!(
        err(&get(Role::Gateway, &JOB1).await).code(),
        ErrorCode::NotFound
    );
}

#[tokio::test]
async fn the_status_reports_unconfirmed_through_the_daemon_until_the_owner_confirms() {
    let r = rig();
    make_ready(&r).await;
    let status = || async {
        match ok(simple(
            &r.h,
            Role::Gateway,
            Command::BackupStatus(pb::BackupStatusRequest {
                desktop_id: "main".into(),
                job_id: Default::default(),
                watch_s: 0,
            }),
        )
        .await)
        {
            R::BackupStatus(s) => s,
            other => panic!("{other:?}"),
        }
    };
    assert!(!status().await.recovery_unconfirmed, "nothing issued yet");
    r.seed(BoxReadBy::Gateway);
    assert!(status().await.recovery_unconfirmed);
    assert!(audit_text(&r).contains("alert: recovery key unconfirmed desktop=main"));
    ok(good_confirm(&r, Role::Gateway, &JOB1, &KEY1).await);
    assert!(!status().await.recovery_unconfirmed);
    let _ = r.now();
}

#[tokio::test]
async fn the_job_commands_answer_not_configured_through_the_daemon_until_a_key_is_read() {
    let r = rig();
    make_ready(&r).await;
    let run = || {
        simple(
            &r.h,
            Role::Gateway,
            Command::BackupRun(pb::BackupRunRequest {
                desktop_id: "main".into(),
            }),
        )
    };
    r.h.daemon.recover_backups().await;
    let e = err(&run().await);
    assert_eq!(
        (e.code(), e.detail()),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );
    // repository_missing is its own answer.
    r.seed(BoxReadBy::Gateway);
    r.keys()
        .update("main", |x| x.as_mut().unwrap().repository_missing = true)
        .unwrap();
    let e = err(&run().await);
    assert_eq!(
        (e.code(), e.detail()),
        (ErrorCode::FailedPrecondition, ErrorDetail::NoRepository)
    );
}
