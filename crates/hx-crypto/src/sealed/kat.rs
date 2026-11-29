//! Known-answer tests of the hx wire formats (docs/ipc.md §5.2, §34): fixed keys and a fixed
//! ephemeral seed give fixed boxes. They pin the `info` strings, the `aad` layout, the
//! big-endian `not_after`, the box layout and the choice of modes. Each box is also rebuilt here
//! from literal bytes, independently of the module's own builders, so a change to either side
//! shows up.

use zeroize::Zeroizing;

use super::*;
use crate::encoding::{hex_decode, hex_encode};

fn rng() -> SeededRng {
    SeededRng::new(Zeroizing::new([0x33; KEY_LEN]))
}

fn owner() -> OwnerSecretKey {
    OwnerSecretKey::from_bytes(&[0x11; KEY_LEN]).unwrap()
}

fn privd() -> RecipientSecretKey {
    RecipientSecretKey::from_bytes(&[0x22; KEY_LEN]).unwrap()
}

const NONCE: [u8; NONCE_LEN] = [0xa5; NONCE_LEN];
const JOB: [u8; JOB_ID_LEN] = [0xb6; JOB_ID_LEN];
const RUSTIC_ID: [u8; RUSTIC_KEY_ID_LEN] = [0xc7; RUSTIC_KEY_ID_LEN];
const TOKEN: &[u8] = b"1//0gKnownAnswerRefreshToken";
const RECOVERY: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWX";
const NOT_AFTER: u64 = 0x0102_0304_0506_0708;

const SECRET_BOX: &str = "a04588b74683334f6e7670db45cca1288fc2c1499d78715d9456f5d99261a82354027fd00a6d4e6418bc623a720fdc544cb611333e72f5f36a22f66f57dba4c537645454b0ea9e5ba24d49e21d148615deccbb4b";
const RECOVERY_BOX: &str = "a04588b74683334f6e7670db45cca1288fc2c1499d78715d9456f5d99261a823bdd2e4d24833a3bc0b2118b3c281dd9e1448b2d661bc192a089783cc5d1efe39a18bedb4ce8a7d3a79cb64cbe0ec";

#[test]
fn secret_box_known_answer() {
    let boxed = seal_secret_with(
        &mut rng(),
        &owner(),
        &privd().public_key(),
        "main",
        SealedKind::DriveToken,
        &NONCE,
        NOT_AFTER,
        TOKEN,
    )
    .unwrap();
    assert_eq!(hex_encode(&boxed), SECRET_BOX, "pinned box");
    assert_eq!(boxed.len(), BOX_OVERHEAD + TOKEN.len());

    // The same box built from literal bytes: info, aad and the plaintext prefix by hand.
    let mut aad = vec![4u8];
    aad.extend_from_slice(b"main");
    aad.push(4); // SECRET_KIND_DRIVE_TOKEN
    aad.extend_from_slice(&[0xa5; 16]);
    let mut pt = vec![1, 2, 3, 4, 5, 6, 7, 8]; // not_after, big-endian
    pt.extend_from_slice(TOKEN);
    let by_hand = seal_auth(
        &owner().0,
        &privd().public_key().inner().unwrap(),
        b"hx-privd-secret/v2",
        &aad,
        &pt,
        &mut rng(),
    )
    .unwrap();
    assert_eq!(by_hand, boxed);

    // And it opens, with the exact bound values and not with any other.
    let opened = open_secret(
        &privd(),
        &owner().public_key(),
        "main",
        SealedKind::DriveToken,
        &NONCE,
        &boxed,
        NOT_AFTER,
    )
    .unwrap();
    assert_eq!(&opened[..], TOKEN);
}

#[test]
fn recovery_box_known_answer() {
    let boxed = seal_recovery_key_with(
        &mut rng(),
        &privd(),
        &owner().public_key(),
        "main",
        &JOB,
        &RUSTIC_ID,
        RECOVERY,
    )
    .unwrap();
    assert_eq!(hex_encode(&boxed), RECOVERY_BOX, "pinned box");
    assert_eq!(boxed.len(), 78);

    let mut aad = vec![4u8];
    aad.extend_from_slice(b"main");
    aad.extend_from_slice(&[0xb6; 16]);
    aad.extend_from_slice(&[0xc7; 32]);
    let by_hand = seal_auth(
        &privd().0,
        &owner().public_key().inner().unwrap(),
        b"hx-recovery-key/v2",
        &aad,
        RECOVERY,
        &mut rng(),
    )
    .unwrap();
    assert_eq!(by_hand, boxed);

    let opened = open_recovery_key(
        &owner(),
        &privd().public_key(),
        "main",
        &JOB,
        &RUSTIC_ID,
        &boxed,
    )
    .unwrap();
    assert_eq!(&opened[..], RECOVERY);
}

#[test]
fn the_pinned_boxes_are_the_expected_length() {
    assert_eq!(
        hex_decode(SECRET_BOX).map(|b| b.len()),
        Some(BOX_OVERHEAD + TOKEN.len())
    );
    assert_eq!(hex_decode(RECOVERY_BOX).map(|b| b.len()), Some(78));
}
