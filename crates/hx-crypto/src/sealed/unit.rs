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
        1_000,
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

#[test]
fn recovery_key_round_trip() {
    let (o, op, _, _) = keys();
    let id = [5u8; RUSTIC_KEY_ID_LEN];
    let key = b"0123456789ABCDEFGHJKMNPQRSTVWX";
    let boxed = seal_recovery_key(&op, DESKTOP, &id, key).unwrap();
    assert_eq!(boxed.len(), 78);
    let opened = open_recovery_key(&o, DESKTOP, &id, &boxed).unwrap();
    assert_eq!(&opened[..], key);
    assert!(open_recovery_key(&o, "other", &id, &boxed).is_err());
    assert!(open_recovery_key(&o, DESKTOP, &[6u8; 32], &boxed).is_err());
}

#[test]
fn recovery_box_is_not_a_secret_box() {
    // The two constructions differ in mode, info and aad: one never opens as the other.
    let (o, op, r, rp) = keys();
    let id = [5u8; RUSTIC_KEY_ID_LEN];
    let boxed = seal_recovery_key(&op, DESKTOP, &id, b"k".repeat(30).as_slice()).unwrap();
    assert!(open_secret(&r, &op, DESKTOP, SealedKind::RecoveryKey, &NONCE, &boxed, 0).is_err());
    let boxed = seal_secret(&o, &rp, DESKTOP, SealedKind::RecoveryKey, &NONCE, 9, b"x").unwrap();
    assert!(open_recovery_key(&o, DESKTOP, &id, &boxed).is_err());
}

/// The small-order points of Curve25519 (canonical and non-canonical encodings), 32 bytes each.
const LOW_ORDER: [&str; 11] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    // The same with the unused top bit set.
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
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
    let (o, op, _, rp) = keys();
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
        seal_recovery_key(&op, &"d".repeat(256), &[0; 32], b"k").unwrap_err(),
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
}
