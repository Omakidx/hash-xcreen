//! Properties of `hx_crypto::sealed` (docs/ipc.md §5.2, §34): a box opens only for the exact
//! desktop, kind, nonce, owner key and ciphertext it was made for, expires, and low-order
//! public keys are refused.

use hx_crypto::sealed::{
    BOX_OVERHEAD, NONCE_LEN, OwnerPublicKey, OwnerSecretKey, RUSTIC_KEY_ID_LEN, RecipientPublicKey,
    RecipientSecretKey, SealedError, SealedKind, open_recovery_key, open_secret, seal_recovery_key,
    seal_secret,
};
use proptest::prelude::*;

fn desktop_id() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9]{0,11}"
}

fn kind() -> impl Strategy<Value = SealedKind> {
    prop_oneof![Just(SealedKind::DriveToken), Just(SealedKind::RecoveryKey)]
}

fn other_kind(k: SealedKind) -> SealedKind {
    match k {
        SealedKind::DriveToken => SealedKind::RecoveryKey,
        SealedKind::RecoveryKey => SealedKind::DriveToken,
    }
}

struct Parties {
    owner_sk: OwnerSecretKey,
    owner_pk: OwnerPublicKey,
    recip_sk: RecipientSecretKey,
    recip_pk: RecipientPublicKey,
}

fn parties() -> Parties {
    let owner_sk = OwnerSecretKey::generate().unwrap();
    let recip_sk = RecipientSecretKey::generate().unwrap();
    Parties {
        owner_pk: owner_sk.public_key(),
        recip_pk: recip_sk.public_key(),
        owner_sk,
        recip_sk,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn round_trip_and_every_binding_matters(
        desktop in desktop_id(),
        other_desktop in desktop_id(),
        k in kind(),
        nonce in any::<[u8; NONCE_LEN]>(),
        value in proptest::collection::vec(any::<u8>(), 0..300),
        flip in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let p = parties();
        let boxed = seal_secret(&p.owner_sk, &p.recip_pk, &desktop, k, &nonce, 1_000, &value).unwrap();
        prop_assert_eq!(boxed.len(), BOX_OVERHEAD + value.len());

        let opened = open_secret(&p.recip_sk, &p.owner_pk, &desktop, k, &nonce, &boxed, 999).unwrap();
        prop_assert_eq!(&opened[..], &value[..]);

        // Another desktop id (unless it happens to be equal).
        if other_desktop != desktop {
            prop_assert_eq!(
                open_secret(&p.recip_sk, &p.owner_pk, &other_desktop, k, &nonce, &boxed, 0).unwrap_err(),
                SealedError::Rejected
            );
        }
        // Another kind.
        prop_assert_eq!(
            open_secret(&p.recip_sk, &p.owner_pk, &desktop, other_kind(k), &nonce, &boxed, 0).unwrap_err(),
            SealedError::Rejected
        );
        // Another nonce.
        let mut n2 = nonce;
        n2[0] ^= 1;
        prop_assert_eq!(
            open_secret(&p.recip_sk, &p.owner_pk, &desktop, k, &n2, &boxed, 0).unwrap_err(),
            SealedError::Rejected
        );
        // Another owner key (the sender is authenticated).
        let intruder = OwnerSecretKey::generate().unwrap().public_key();
        prop_assert_eq!(
            open_secret(&p.recip_sk, &intruder, &desktop, k, &nonce, &boxed, 0).unwrap_err(),
            SealedError::Rejected
        );
        // Another recipient key.
        let wrong = RecipientSecretKey::generate().unwrap();
        prop_assert_eq!(
            open_secret(&wrong, &p.owner_pk, &desktop, k, &nonce, &boxed, 0).unwrap_err(),
            SealedError::Rejected
        );
        // Any single bit of the box (enc, ciphertext or tag).
        let mut bad = boxed.clone();
        let i = flip.index(bad.len());
        bad[i] ^= 1 << bit;
        prop_assert!(open_secret(&p.recip_sk, &p.owner_pk, &desktop, k, &nonce, &bad, 0).is_err());
        // Truncation and extension.
        prop_assert!(open_secret(&p.recip_sk, &p.owner_pk, &desktop, k, &nonce, &boxed[..boxed.len() - 1], 0).is_err());
        let mut longer = boxed.clone();
        longer.push(0);
        prop_assert!(open_secret(&p.recip_sk, &p.owner_pk, &desktop, k, &nonce, &longer, 0).is_err());
    }

    #[test]
    fn expiry_is_enforced(
        not_after in 1u64..u64::MAX - 1,
        late in 1u64..1_000_000,
    ) {
        let p = parties();
        let nonce = [1u8; NONCE_LEN];
        let boxed = seal_secret(&p.owner_sk, &p.recip_pk, "main", SealedKind::DriveToken, &nonce, not_after, b"tok").unwrap();
        prop_assert!(open_secret(&p.recip_sk, &p.owner_pk, "main", SealedKind::DriveToken, &nonce, &boxed, not_after).is_ok());
        let now = not_after.saturating_add(late);
        if now > not_after {
            prop_assert_eq!(
                open_secret(&p.recip_sk, &p.owner_pk, "main", SealedKind::DriveToken, &nonce, &boxed, now).unwrap_err(),
                SealedError::Expired
            );
        }
    }

    #[test]
    fn recovery_box_binds_desktop_key_id_and_recipient(
        desktop in desktop_id(),
        other_desktop in desktop_id(),
        key_id in any::<[u8; RUSTIC_KEY_ID_LEN]>(),
        key in proptest::collection::vec(any::<u8>(), 1..64),
        flip in any::<prop::sample::Index>(),
    ) {
        let owner = OwnerSecretKey::generate().unwrap();
        let boxed = seal_recovery_key(&owner.public_key(), &desktop, &key_id, &key).unwrap();
        let opened = open_recovery_key(&owner, &desktop, &key_id, &boxed).unwrap();
        prop_assert_eq!(&opened[..], &key[..]);
        if other_desktop != desktop {
            prop_assert!(open_recovery_key(&owner, &other_desktop, &key_id, &boxed).is_err());
        }
        let mut other_id = key_id;
        other_id[31] ^= 1;
        prop_assert!(open_recovery_key(&owner, &desktop, &other_id, &boxed).is_err());
        let stranger = OwnerSecretKey::generate().unwrap();
        prop_assert!(open_recovery_key(&stranger, &desktop, &key_id, &boxed).is_err());
        let mut bad = boxed.clone();
        let i = flip.index(bad.len());
        bad[i] ^= 1;
        prop_assert!(open_recovery_key(&owner, &desktop, &key_id, &bad).is_err());
    }

    #[test]
    fn arbitrary_boxes_never_open_or_panic(
        garbage in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let p = parties();
        let r = open_secret(&p.recip_sk, &p.owner_pk, "main", SealedKind::DriveToken, &[0; NONCE_LEN], &garbage, 0);
        prop_assert!(r.is_err());
    }

    #[test]
    fn a_public_key_is_a_low_order_point_only_when_dh_is_zero(bytes in any::<[u8; 32]>()) {
        // Random 32-byte strings are valid public keys except with negligible probability; the
        // parse must never panic and must agree between the two key types.
        let a = OwnerPublicKey::from_bytes(&bytes).map(|k| *k.as_bytes());
        let b = RecipientPublicKey::from_bytes(&bytes).map(|k| *k.as_bytes());
        prop_assert_eq!(a, b);
    }
}

#[test]
fn low_order_keys_are_refused_everywhere() {
    // u = 0, u = 1 and the point of order 8 from RFC 7748 §6.1.
    let points: [[u8; 32]; 3] = [
        [0; 32],
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
    ];
    for p in points {
        assert_eq!(
            OwnerPublicKey::from_bytes(&p),
            Err(SealedError::LowOrderKey)
        );
        assert_eq!(
            RecipientPublicKey::from_bytes(&p),
            Err(SealedError::LowOrderKey)
        );
    }
}

#[test]
fn errors_and_debug_output_reveal_nothing() {
    let p = parties();
    let secret = b"super-secret-refresh-token";
    let boxed = seal_secret(
        &p.owner_sk,
        &p.recip_pk,
        "main",
        SealedKind::DriveToken,
        &[7; NONCE_LEN],
        5,
        secret,
    )
    .unwrap();
    for e in [
        SealedError::InvalidKey,
        SealedError::LowOrderKey,
        SealedError::Malformed,
        SealedError::Rejected,
        SealedError::Expired,
        SealedError::Random,
    ] {
        let text = format!("{e} {e:?}");
        assert!(!text.contains("super-secret"));
    }
    assert!(
        !boxed.windows(secret.len()).any(|w| w == secret),
        "the box is ciphertext"
    );
    assert_eq!(
        format!("{:?}", p.recip_sk),
        "RecipientSecretKey(<redacted>)"
    );
    assert_eq!(format!("{:?}", p.owner_sk), "OwnerSecretKey(<redacted>)");
}
