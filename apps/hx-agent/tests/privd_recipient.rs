//! privd's sealing key and the owner key (docs/ipc.md 2, 6.2, 6.13; W5c-2): `GetRecipientKey` with a
//! test credentials directory (present, missing, malformed), the `EnrolOwnerKey` refusals of
//! low-order and non-canonical keys, and the start-time check of an owner-key file that was enrolled
//! before the check existed. The daemon runs in-process on fakes; no secret is real.

use std::os::unix::fs::PermissionsExt;

use hx_agent::privd::daemon::Ctx;
use hx_agent::privd::testing::{FakeIncus, FakeProbe, FakeRunner, Harness, error_of, request};
use hx_crypto::sealed::{OwnerSecretKey, RecipientSecretKey, key_id};
use hx_ipc::privd::pb::{
    self, ErrorCode, ErrorDetail, Role, request::Command, response::Result as R,
};

const GW: u32 = 4_242;

async fn run(h: &Harness, role: Role, command: Command) -> pb::Response {
    h.daemon.handle(request(1, command), Ctx::new(role)).await
}

fn err(r: &pb::Response) -> (ErrorCode, ErrorDetail, String) {
    let e = error_of(r).unwrap_or_else(|| panic!("expected an error, got {r:?}"));
    (e.code(), e.detail(), e.message.clone())
}

fn recipient_key(r: pb::Response) -> pb::GetRecipientKeyResult {
    match r.result {
        Some(R::GetRecipientKey(k)) => k,
        other => panic!("expected GetRecipientKey, got {other:?}"),
    }
}

fn get() -> Command {
    Command::GetRecipientKey(Default::default())
}

fn enrol(key: &[u8], replace: bool) -> Command {
    Command::EnrolOwnerKey(pb::EnrolOwnerKeyRequest {
        public_key: key.to_vec().into(),
        replace,
    })
}

fn put(path: &std::path::Path, content: &[u8], mode: u32) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A harness whose credentials directory holds `content` as `privd-recipient` (or nothing).
fn with_credential(content: Option<(&[u8], u32)>) -> Harness {
    Harness::start_custom(
        GW,
        FakeProbe::default(),
        FakeIncus::new(),
        FakeRunner::new(),
        |cfg, dir| {
            let creds = dir.join("creds");
            std::fs::create_dir(&creds).unwrap();
            if let Some((bytes, mode)) = content {
                put(&creds.join("privd-recipient"), bytes, mode);
            }
            cfg.credentials_dir = Some(creds);
        },
    )
}

#[tokio::test]
async fn get_recipient_key_returns_the_public_half_of_the_credential_to_both_roles() {
    let sk = RecipientSecretKey::generate().unwrap();
    let want = sk.public_key();
    let h = with_credential(Some((&sk.to_bytes()[..], 0o400)));
    for role in [Role::Gateway, Role::Admin] {
        let k = recipient_key(run(&h, role, get()).await);
        assert_eq!(k.public_key.as_ref(), &want.as_bytes()[..], "{role:?}");
        assert_eq!(k.key_id, want.key_id());
        assert_eq!(k.key_id, key_id(want.as_bytes()), "the id of ipc.md 5.2");
        assert!(!k.owner_key_enrolled);
    }
    // The secret half is not in the answer.
    let raw = format!("{:?}", recipient_key(run(&h, Role::Gateway, get()).await));
    assert!(!raw.contains(&format!("{:?}", &sk.to_bytes()[..])));
}

#[tokio::test]
async fn get_recipient_key_says_when_an_owner_key_is_enrolled() {
    let sk = RecipientSecretKey::generate().unwrap();
    let h = with_credential(Some((&sk.to_bytes()[..], 0o400)));
    let owner = OwnerSecretKey::generate().unwrap().public_key();
    let r = run(&h, Role::Admin, enrol(owner.as_bytes(), false)).await;
    assert!(matches!(r.result, Some(R::EnrolOwnerKey(_))), "{r:?}");
    assert!(recipient_key(run(&h, Role::Gateway, get()).await).owner_key_enrolled);
}

#[tokio::test]
async fn without_a_credential_the_answer_is_backup_not_configured() {
    let none = Harness::start(GW);
    let empty_dir = with_credential(None);
    for h in [&none, &empty_dir] {
        for role in [Role::Gateway, Role::Admin] {
            let r = run(h, role, get()).await;
            let (code, detail, _) = err(&r);
            assert_eq!(code, ErrorCode::FailedPrecondition, "{r:?}");
            assert_eq!(detail, ErrorDetail::BackupNotConfigured);
        }
    }
}

#[tokio::test]
async fn a_malformed_credential_is_refused_without_its_content() {
    let canary = [0xc7u8; 31];
    for (bytes, mode) in [
        (&canary[..], 0o400),       // 31 bytes
        (&[0xc7u8; 33][..], 0o400), // 33 bytes
        (&[][..], 0o400),           // empty
        (&[0xc7u8; 32][..], 0o644), // readable by others
        (&[0xc7u8; 32][..], 0o440), // readable by the group
    ] {
        let h = with_credential(Some((bytes, mode)));
        let r = run(&h, Role::Admin, get()).await;
        let (code, detail, message) = err(&r);
        assert_eq!(
            code,
            ErrorCode::FailedPrecondition,
            "{} bytes, {mode:o}",
            bytes.len()
        );
        assert_eq!(detail, ErrorDetail::BackupNotConfigured);
        assert!(
            !message.contains("c7") && !message.contains("199"),
            "{message}"
        );
    }
    // A link in place of the file.
    let h = Harness::start_custom(
        GW,
        FakeProbe::default(),
        FakeIncus::new(),
        FakeRunner::new(),
        |cfg, dir| {
            let creds = dir.join("creds");
            std::fs::create_dir(&creds).unwrap();
            put(&dir.join("elsewhere"), &[7u8; 32], 0o400);
            std::os::unix::fs::symlink(dir.join("elsewhere"), creds.join("privd-recipient"))
                .unwrap();
            cfg.credentials_dir = Some(creds);
        },
    );
    let (code, detail, _) = err(&run(&h, Role::Gateway, get()).await);
    assert_eq!(
        (code, detail),
        (
            ErrorCode::FailedPrecondition,
            ErrorDetail::BackupNotConfigured
        )
    );
}

/// Low-order points of Curve25519 (the 8 of RFC 7748 and the encodings that reduce to them) and
/// non-canonical encodings, each 32 bytes.
fn bad_owner_keys() -> Vec<(&'static str, Vec<u8>)> {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let mut p = vec![0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    let mut p_minus_1 = p.clone();
    p_minus_1[0] = 0xec;
    let mut p_plus_1 = p.clone();
    p_plus_1[0] = 0xee;
    let mut zero_high = vec![0u8; 32];
    zero_high[31] = 0x80;
    let mut high_bit = OwnerSecretKey::generate()
        .unwrap()
        .public_key()
        .as_bytes()
        .to_vec();
    high_bit[31] |= 0x80;
    vec![
        ("u = 0", vec![0; 32]),
        ("u = 1", {
            let mut v = vec![0; 32];
            v[0] = 1;
            v
        }),
        (
            "order 8 (a)",
            hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        ),
        (
            "order 8 (b)",
            hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        ),
        ("u = p - 1", p_minus_1),
        ("u = p (non-canonical 0)", p),
        ("u = p + 1 (non-canonical 1)", p_plus_1),
        ("bit 255 set on 0", zero_high),
        ("bit 255 set on a good key", high_bit),
    ]
}

#[tokio::test]
async fn enrol_owner_key_refuses_low_order_and_non_canonical_keys() {
    let h = Harness::start(GW);
    for (name, key) in bad_owner_keys() {
        let r = run(&h, Role::Admin, enrol(&key, false)).await;
        let (code, _, message) = err(&r);
        assert_eq!(code, ErrorCode::InvalidArgument, "{name}: {r:?}");
        assert!(message.contains("public_key"), "{name}: {message}");
        // A non-canonical encoding is not called a low-order point, and the other way round.
        assert_eq!(
            message.contains("low-order"),
            !name.contains("non-canonical") && !name.contains("bit 255"),
            "{name}: {message}"
        );
        assert!(
            !h.dir.path().join("state/owner-key").exists(),
            "{name}: a refused key must not be written"
        );
    }
    // Wrong lengths are refused too.
    for len in [0usize, 31, 33, 64] {
        let r = run(&h, Role::Admin, enrol(&vec![9u8; len], false)).await;
        assert_eq!(err(&r).0, ErrorCode::InvalidArgument, "{len} bytes");
    }
    // `replace` does not turn a bad key into a good one.
    let (code, _, _) = err(&run(&h, Role::Admin, enrol(&[0u8; 32], true)).await);
    assert_eq!(code, ErrorCode::InvalidArgument);
    // A refusal is not an audit event of an enrolment.
    assert!(
        !h.audit
            .lines()
            .iter()
            .any(|l| l.contains("owner key enrolled")),
        "{:?}",
        h.audit.lines()
    );
    // A good key is accepted and written as the type byte 0x01 and its 32 raw bytes (decision 48).
    let good = OwnerSecretKey::generate().unwrap().public_key();
    let r = run(&h, Role::Admin, enrol(good.as_bytes(), false)).await;
    assert!(matches!(r.result, Some(R::EnrolOwnerKey(_))), "{r:?}");
    let mut want = vec![1u8];
    want.extend_from_slice(good.as_bytes());
    assert_eq!(
        std::fs::read(h.dir.path().join("state/owner-key")).unwrap(),
        want
    );
    // Gateway still cannot enrol anything, good or bad.
    let (code, _, _) = err(&run(&h, Role::Gateway, enrol(good.as_bytes(), true)).await);
    assert_eq!(code, ErrorCode::PermissionDenied);
}

/// A harness whose `state/owner-key` already holds `content` when privd starts.
fn with_owner_file(content: &[u8]) -> Harness {
    let sk = RecipientSecretKey::generate().unwrap();
    Harness::start_custom(
        GW,
        FakeProbe::default(),
        FakeIncus::new(),
        FakeRunner::new(),
        |cfg, dir| {
            let creds = dir.join("creds");
            std::fs::create_dir(&creds).unwrap();
            put(&creds.join("privd-recipient"), &sk.to_bytes()[..], 0o400);
            cfg.credentials_dir = Some(creds);
            let state = dir.join("state");
            std::fs::create_dir(&state).unwrap();
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
            put(&state.join("owner-key"), content, 0o644);
        },
    )
}

#[tokio::test]
async fn an_invalid_enrolled_key_at_start_is_treated_as_not_enrolled_and_can_be_repaired() {
    for (name, bad) in bad_owner_keys() {
        let h = with_owner_file(&bad);
        let k = recipient_key(run(&h, Role::Gateway, get()).await);
        assert!(
            !k.owner_key_enrolled,
            "{name}: an invalid file is not an enrolment"
        );
        // privd keeps running; the file is still there, so enrolling needs `replace`...
        let good = OwnerSecretKey::generate().unwrap().public_key();
        let r = run(&h, Role::Admin, enrol(good.as_bytes(), false)).await;
        let (code, _, message) = err(&r);
        assert_eq!(code, ErrorCode::FailedPrecondition, "{name}");
        assert!(
            message.contains("owner-key file exists") && message.contains("use replace"),
            "{message}"
        );
        // ...which repairs it.
        let r = run(&h, Role::Admin, enrol(good.as_bytes(), true)).await;
        assert!(
            matches!(r.result, Some(R::EnrolOwnerKey(_))),
            "{name}: {r:?}"
        );
        assert!(recipient_key(run(&h, Role::Gateway, get()).await).owner_key_enrolled);
    }
    // A file of the wrong length is the same.
    let h = with_owner_file(&[1u8; 20]);
    assert!(!recipient_key(run(&h, Role::Gateway, get()).await).owner_key_enrolled);
}

#[tokio::test]
async fn the_typed_owner_key_file_and_the_old_raw_one_are_both_enrolled_and_other_types_are_not() {
    let good = OwnerSecretKey::generate().unwrap().public_key();
    // The current format: the type byte and the key.
    let typed = hx_agent::privd::recipient::owner_key_file(&good);
    let h = with_owner_file(&typed);
    assert!(recipient_key(run(&h, Role::Gateway, get()).await).owner_key_enrolled);
    // An unknown type byte is not X25519 and is not enrolled, whatever follows.
    for ty in [0u8, 2, 0xff] {
        let mut f = typed;
        f[0] = ty;
        let h = with_owner_file(&f);
        assert!(
            !recipient_key(run(&h, Role::Gateway, get()).await).owner_key_enrolled,
            "type {ty}"
        );
    }
    // A key enrolled by W5c-2 (32 raw bytes) keeps working and is not rewritten.
    let h = with_owner_file(good.as_bytes());
    assert!(recipient_key(run(&h, Role::Gateway, get()).await).owner_key_enrolled);
    assert_eq!(
        std::fs::read(h.dir.path().join("state/owner-key")).unwrap(),
        good.as_bytes()
    );
}

#[tokio::test]
async fn a_valid_enrolled_key_at_start_is_enrolled() {
    let good = OwnerSecretKey::generate().unwrap().public_key();
    let h = with_owner_file(good.as_bytes());
    assert!(recipient_key(run(&h, Role::Gateway, get()).await).owner_key_enrolled);
    // A restart reads it again from disk.
    let again = h.restart_daemon();
    let r = again
        .handle(request(2, get()), Ctx::new(Role::Gateway))
        .await;
    assert!(recipient_key(r).owner_key_enrolled);
}
