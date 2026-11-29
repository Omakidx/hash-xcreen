//! Unit tests of the public API of `hx_crypto::sealed` (the properties are also run with
//! generated inputs in `tests/sealed.rs`).

use super::*;
use crate::encoding::{hex_decode, hex_encode};

const DESKTOP: &str = "main";
const NONCE: [u8; NONCE_LEN] = [3; NONCE_LEN];

fn keys() -> (
    OwnerSecretKey,
    OwnerPublicKey,
    RecipientSecretKey,
    RecipientPublicKey,
) {
    let o = OwnerSecretKey::generate().unwrap();
    let op = o.public_key();
    let r = RecipientSecretKey::generate().unwrap();
    let rp = r.public_key();
    (o, op, r, rp)
}

#[test]
fn secret_round_trip_and_layout() {
    let (o, op, r, rp) = keys();
    let value = b"1//0gExampleRefreshToken-_";
    let boxed = seal_secret(
        &o,
        &rp,
        DESKTOP,
        SealedKind::DriveToken,
        &NONCE,
        2_000,
        value,
    )
    .unwrap();
    assert_eq!(boxed.len(), BOX_OVERHEAD + value.len());
    let opened = open_secret(
        &r,
        &op,
        DESKTOP,
        SealedKind::DriveToken,
        &NONCE,
        &boxed,
        1_500,
    )
    .unwrap();
    assert_eq!(&opened[..], value);
}

#[test]
fn expiry_is_inclusive_and_checked_after_authentication() {
    let (o, op, r, rp) = keys();
    let boxed = seal_secret(&o, &rp, DESKTOP, SealedKind::DriveToken, &NONCE, 500, b"v").unwrap();
    assert!(
        open_secret(
            &r,
            &op,
            DESKTOP,
            SealedKind::DriveToken,
            &NONCE,
            &boxed,
            500
        )
        .is_ok()
    );
    assert_eq!(
        open_secret(
            &r,
            &op,
            DESKTOP,
            SealedKind::DriveToken,
            &NONCE,
            &boxed,
            501
        )
        .unwrap_err(),
        SealedError::Expired
    );
    // A forged box is Rejected even when "expired": expiry is not an oracle.
    let mut bad = boxed.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(
        open_secret(
            &r,
            &op,
            DESKTOP,
            SealedKind::DriveToken,
            &NONCE,
            &bad,
            10_000
        )
        .unwrap_err(),
        SealedError::Rejected
    );
}

const JOB: [u8; JOB_ID_LEN] = [9; JOB_ID_LEN];

#[test]
fn recovery_key_round_trip_and_bindings() {
    let (o, op, r, rp) = keys();
    let id = [5u8; RUSTIC_KEY_ID_LEN];
    let key = b"0123456789ABCDEFGHJKMNPQRSTVWX";
    let boxed = seal_recovery_key(&r, &op, DESKTOP, &JOB, &id, key).unwrap();
    assert_eq!(boxed.len(), 78);
    let opened = open_recovery_key(&o, &rp, DESKTOP, &JOB, &id, &boxed).unwrap();
    assert_eq!(&opened[..], key);
    // Another desktop, job, rustic key id, sender (pinned privd key) or owner key fails.
    assert!(open_recovery_key(&o, &rp, "other", &JOB, &id, &boxed).is_err());
    assert!(open_recovery_key(&o, &rp, DESKTOP, &[8; JOB_ID_LEN], &id, &boxed).is_err());
    assert!(open_recovery_key(&o, &rp, DESKTOP, &JOB, &[6u8; 32], &boxed).is_err());
    let other_sender = RecipientSecretKey::generate().unwrap().public_key();
    assert_eq!(
        open_recovery_key(&o, &other_sender, DESKTOP, &JOB, &id, &boxed).unwrap_err(),
        SealedError::Rejected
    );
    let stranger = OwnerSecretKey::generate().unwrap();
    assert!(open_recovery_key(&stranger, &rp, DESKTOP, &JOB, &id, &boxed).is_err());
}

#[test]
fn recovery_box_from_the_public_key_alone_is_refused() {
    // Anyone who knows the owner PUBLIC key can make a base-mode box with the right aad; it must
    // not open as a recovery box (the W5c-1 review's forgery).
    use hpke::{
        OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256, single_shot_seal_with_rng,
    };
    let (o, op, _, rp) = keys();
    let id = [5u8; RUSTIC_KEY_ID_LEN];
    let mut aad = vec![DESKTOP.len() as u8];
    aad.extend_from_slice(DESKTOP.as_bytes());
    aad.extend_from_slice(&JOB);
    aad.extend_from_slice(&id);
    for info in [INFO_RECOVERY, b"hx-recovery-key/v1".as_slice()] {
        let mut rng = fresh_rng().unwrap();
        let (enc, ct) = single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::<Kem>::Base,
            &op.inner().unwrap(),
            info,
            b"forged-forged-forged-forged-fo",
            &aad,
            &mut rng,
        )
        .unwrap();
        let mut forged = vec![0u8; KEY_LEN];
        enc.write_exact(&mut forged);
        forged.extend_from_slice(&ct);
        assert_eq!(forged.len(), 78);
        assert_eq!(
            open_recovery_key(&o, &rp, DESKTOP, &JOB, &id, &forged).unwrap_err(),
            SealedError::Rejected
        );
    }
}

#[test]
fn recovery_box_is_not_a_secret_box() {
    // The two constructions differ in info and aad: one never opens as the other.
    let (o, op, r, rp) = keys();
    let id = [5u8; RUSTIC_KEY_ID_LEN];
    let boxed = seal_recovery_key(&r, &op, DESKTOP, &JOB, &id, b"k".repeat(30).as_slice()).unwrap();
    assert!(open_secret(&r, &op, DESKTOP, SealedKind::RecoveryKey, &NONCE, &boxed, 0).is_err());
    let boxed = seal_secret(&o, &rp, DESKTOP, SealedKind::RecoveryKey, &NONCE, 9, b"x").unwrap();
    assert!(open_recovery_key(&o, &rp, DESKTOP, &JOB, &id, &boxed).is_err());
}

#[test]
fn not_after_may_be_at_most_fifteen_minutes_ahead() {
    let (o, op, r, rp) = keys();
    let seal = |t| seal_secret(&o, &rp, DESKTOP, SealedKind::DriveToken, &NONCE, t, b"v").unwrap();
    let now = 10_000;
    let ok = seal(now + MAX_NOT_AFTER_AHEAD_S);
    assert!(open_secret(&r, &op, DESKTOP, SealedKind::DriveToken, &NONCE, &ok, now).is_ok());
    let far = seal(now + MAX_NOT_AFTER_AHEAD_S + 1);
    assert_eq!(
        open_secret(&r, &op, DESKTOP, SealedKind::DriveToken, &NONCE, &far, now).unwrap_err(),
        SealedError::Rejected
    );
    let forever = seal(u64::MAX);
    assert!(
        open_secret(
            &r,
            &op,
            DESKTOP,
            SealedKind::DriveToken,
            &NONCE,
            &forever,
            now
        )
        .is_err()
    );
}

#[test]
#[should_panic(expected = "one 32-byte draw")]
fn the_seeded_rng_is_single_use() {
    use hpke::rand_core::TryRng;
    let mut r = SeededRng::new(Zeroizing::new([1; KEY_LEN]));
    let mut b = [0u8; 32];
    r.try_fill_bytes(&mut b).unwrap();
    let _ = r.try_fill_bytes(&mut b);
}

#[test]
#[should_panic(expected = "one 32-byte draw")]
fn the_seeded_rng_refuses_other_lengths() {
    use hpke::rand_core::TryRng;
    let mut r = SeededRng::new(Zeroizing::new([1; KEY_LEN]));
    let mut b = [0u8; 33];
    let _ = r.try_fill_bytes(&mut b);
}

/// The small-order points of Curve25519 in canonical encoding (RFC 7748 §6.1 and the usual list).
const LOW_ORDER: [&str; 5] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

/// Non-canonical encodings: the same points with bit 255 set, and `u` equal to p, p + 1 and
/// p + 5 (which reduce to 0, 1 and 5).
const NON_CANONICAL: [&str; 6] = [
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[test]
fn low_order_points_are_refused() {
    for hex in LOW_ORDER {
        let bytes = hex_decode(hex).unwrap();
        assert_eq!(bytes.len(), KEY_LEN, "{hex}");
        assert_eq!(
            OwnerPublicKey::from_bytes(&bytes),
            Err(SealedError::LowOrderKey),
            "{hex}"
        );
        assert_eq!(
            RecipientPublicKey::from_bytes(&bytes),
            Err(SealedError::LowOrderKey),
            "{hex}"
        );
    }
}

#[test]
fn non_canonical_encodings_are_refused() {
    for hex in NON_CANONICAL {
        let bytes = hex_decode(hex).unwrap();
        assert_eq!(bytes.len(), KEY_LEN, "{hex}");
        assert_eq!(
            OwnerPublicKey::from_bytes(&bytes),
            Err(SealedError::InvalidKey),
            "{hex}"
        );
    }
    // A valid key with bit 255 set is refused, and without it accepted.
    let good = *OwnerSecretKey::generate().unwrap().public_key().as_bytes();
    assert!(OwnerPublicKey::from_bytes(&good).is_ok());
    let mut high = good;
    high[31] |= 0x80;
    assert_eq!(
        OwnerPublicKey::from_bytes(&high),
        Err(SealedError::InvalidKey)
    );
    // p - 1 is canonical (and of low order), so it is refused as low order, not as malformed.
    let mut pm1 = [0xffu8; 32];
    pm1[0] = 0xec;
    pm1[31] = 0x7f;
    assert_eq!(
        OwnerPublicKey::from_bytes(&pm1),
        Err(SealedError::LowOrderKey)
    );
}

#[test]
fn key_length_and_debug() {
    assert_eq!(
        OwnerPublicKey::from_bytes(&[1u8; 31]),
        Err(SealedError::InvalidKey)
    );
    assert!(OwnerSecretKey::from_bytes(&[1u8; 33]).is_err());
    let o = OwnerSecretKey::generate().unwrap();
    assert_eq!(format!("{o:?}"), "OwnerSecretKey(<redacted>)");
    let raw = o.to_bytes();
    let again = OwnerSecretKey::from_bytes(&raw[..]).unwrap();
    assert_eq!(again.public_key(), o.public_key());
    let dbg = format!("{:?}", o.public_key());
    assert!(!dbg.contains(&hex_encode(o.public_key().as_bytes())));
}

#[test]
fn key_id_is_the_big_endian_sha256_prefix() {
    let pk = [0x42u8; KEY_LEN];
    let d = Sha256::digest(pk);
    assert_eq!(key_id(&pk), u32::from_be_bytes([d[0], d[1], d[2], d[3]]));
}

#[test]
fn sizes_and_ids_are_checked() {
    let (o, op, rs, rp) = keys();
    let big = vec![0u8; MAX_BOX_LEN];
    assert_eq!(
        seal_secret(&o, &rp, DESKTOP, SealedKind::DriveToken, &NONCE, 1, &big).unwrap_err(),
        SealedError::Malformed
    );
    assert_eq!(
        seal_secret(&o, &rp, "", SealedKind::DriveToken, &NONCE, 1, b"v").unwrap_err(),
        SealedError::Malformed
    );
    assert_eq!(
        seal_recovery_key(&rs, &op, &"d".repeat(256), &JOB, &[0; 32], b"k").unwrap_err(),
        SealedError::Malformed
    );
    let r = RecipientSecretKey::generate().unwrap();
    assert_eq!(
        open_secret(
            &r,
            &op,
            DESKTOP,
            SealedKind::DriveToken,
            &NONCE,
            &[0u8; 55],
            0
        )
        .unwrap_err(),
        SealedError::Malformed
    );
    assert_eq!(SealedKind::from_u8(5), None);
    assert_eq!(SealedKind::from_u8(6), Some(SealedKind::RecoveryKey));
    assert_eq!(SealedKind::from_u8(7), Some(SealedKind::RecoveryAck));
    assert_eq!(SealedKind::from_u8(8), None);
    // An acknowledgement box does not open as a drive token, nor the reverse (the kind is in the aad).
    let (o, op, r, rp) = keys();
    let ack = seal_secret(
        &o,
        &rp,
        DESKTOP,
        SealedKind::RecoveryAck,
        &NONCE,
        9,
        &[3; 32],
    )
    .unwrap();
    assert_eq!(ack.len(), 88);
    assert!(open_secret(&r, &op, DESKTOP, SealedKind::RecoveryAck, &NONCE, &ack, 0).is_ok());
    assert!(open_secret(&r, &op, DESKTOP, SealedKind::DriveToken, &NONCE, &ack, 0).is_err());
}
