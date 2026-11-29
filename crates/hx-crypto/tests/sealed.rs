//! Properties of `hx_crypto::sealed` (docs/ipc.md §5.2, §34): a box opens only for the exact
//! desktop, kind, nonce, owner key and ciphertext it was made for, expires, and low-order
//! public keys are refused.

use hx_crypto::sealed::{
    BOX_OVERHEAD, JOB_ID_LEN, NONCE_LEN, OwnerPublicKey, OwnerSecretKey, RUSTIC_KEY_ID_LEN,
    RecipientPublicKey, RecipientSecretKey, SealedError, SealedKind, open_recovery_key,
    open_secret, seal_recovery_key, seal_secret,
};
use proptest::prelude::*;

fn desktop_id() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9]{0,11}"
}

fn kind() -> impl Strategy<Value = SealedKind> {
    prop_oneof![
        Just(SealedKind::DriveToken),
        Just(SealedKind::RecoveryKey),
        Just(SealedKind::RecoveryAck)
    ]
}

fn other_kind(k: SealedKind) -> SealedKind {
    match k {
        SealedKind::DriveToken => SealedKind::RecoveryKey,
        SealedKind::RecoveryKey => SealedKind::RecoveryAck,
        SealedKind::RecoveryAck => SealedKind::DriveToken,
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
    fn recovery_box_binds_desktop_job_key_id_sender_and_owner(
        desktop in desktop_id(),
        other_desktop in desktop_id(),
        job in any::<[u8; JOB_ID_LEN]>(),
        key_id in any::<[u8; RUSTIC_KEY_ID_LEN]>(),
        key in proptest::collection::vec(any::<u8>(), 1..64),
        flip in any::<prop::sample::Index>(),
    ) {
        let p = parties();
        let boxed = seal_recovery_key(&p.recip_sk, &p.owner_pk, &desktop, &job, &key_id, &key).unwrap();
        let opened = open_recovery_key(&p.owner_sk, &p.recip_pk, &desktop, &job, &key_id, &boxed).unwrap();
        prop_assert_eq!(&opened[..], &key[..]);
        if other_desktop != desktop {
            prop_assert!(open_recovery_key(&p.owner_sk, &p.recip_pk, &other_desktop, &job, &key_id, &boxed).is_err());
        }
        let mut other_job = job;
        other_job[0] ^= 1;
        prop_assert!(open_recovery_key(&p.owner_sk, &p.recip_pk, &desktop, &other_job, &key_id, &boxed).is_err());
        let mut other_id = key_id;
        other_id[31] ^= 1;
        prop_assert!(open_recovery_key(&p.owner_sk, &p.recip_pk, &desktop, &job, &other_id, &boxed).is_err());
        // Another sender: the pinned privd key must be the one that sealed it.
        let other_sender = RecipientSecretKey::generate().unwrap().public_key();
        prop_assert!(open_recovery_key(&p.owner_sk, &other_sender, &desktop, &job, &key_id, &boxed).is_err());
        let stranger = OwnerSecretKey::generate().unwrap();
        prop_assert!(open_recovery_key(&stranger, &p.recip_pk, &desktop, &job, &key_id, &boxed).is_err());
        let mut bad = boxed.clone();
        let i = flip.index(bad.len());
        bad[i] ^= 1;
        prop_assert!(open_recovery_key(&p.owner_sk, &p.recip_pk, &desktop, &job, &key_id, &bad).is_err());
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
    fn ordinary_public_keys_are_accepted(mut bytes in any::<[u8; 32]>()) {
        // A random canonical string is a valid public key except with negligible probability
        // (a low-order point or u >= p): the parse accepts it, for both key types, so the
        // refusals above are not vacuous.
        bytes[31] &= 0x7f;
        prop_assume!(!(bytes[31] == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff)));
        prop_assert!(OwnerPublicKey::from_bytes(&bytes).is_ok());
        prop_assert!(RecipientPublicKey::from_bytes(&bytes).is_ok());
        // The same key with bit 255 set is a different, non-canonical encoding: refused.
        let mut high = bytes;
        high[31] |= 0x80;
        prop_assert_eq!(OwnerPublicKey::from_bytes(&high), Err(SealedError::InvalidKey));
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
    let nonce = [7; NONCE_LEN];
    let boxed = seal_secret(
        &p.owner_sk,
        &p.recip_pk,
        "main",
        SealedKind::DriveToken,
        &nonce,
        5,
        secret,
    )
    .unwrap();
    // Real errors from real failing opens, and every other variant.
    let mut errors = vec![
        open_secret(
            &p.recip_sk,
            &p.owner_pk,
            "other",
            SealedKind::DriveToken,
            &nonce,
            &boxed,
            0,
        )
        .unwrap_err(),
        open_secret(
            &p.recip_sk,
            &p.owner_pk,
            "main",
            SealedKind::DriveToken,
            &nonce,
            &boxed,
            6,
        )
        .unwrap_err(),
        open_secret(
            &p.recip_sk,
            &p.owner_pk,
            "main",
            SealedKind::DriveToken,
            &nonce,
            &boxed[..10],
            0,
        )
        .unwrap_err(),
        OwnerPublicKey::from_bytes(&[0; 32]).unwrap_err(),
        OwnerPublicKey::from_bytes(&[1; 7]).unwrap_err(),
        SealedError::Random,
    ];
    errors.dedup();
    assert!(errors.len() >= 5);
    let owner_hex: String = p
        .owner_sk
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let recip_hex: String = p
        .recip_sk
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut text = String::new();
    for e in &errors {
        text.push_str(&format!("{e} {e:?} "));
    }
    text.push_str(&format!(
        "{:?} {:?} {:?} {:?}",
        p.owner_sk, p.recip_sk, p.owner_pk, p.recip_pk
    ));
    for leaked in [
        "super-secret",
        owner_hex.as_str(),
        recip_hex.as_str(),
        "[7, 7",
    ] {
        assert!(!text.contains(leaked), "{leaked}");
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
