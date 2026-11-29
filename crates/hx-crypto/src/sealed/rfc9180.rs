//! RFC 9180 Appendix A test vectors for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
//! ChaCha20Poly1305: A.2.1 (Base mode) and A.2.3 (Auth mode), sequence number 0, embedded as
//! data, with the RFC's `ikmE` as the ephemeral randomness. The Auth-mode vector runs through the
//! same private seal and open functions the public API uses. Base mode is no longer used by the
//! product (the recovery key box is Auth mode since the W5c-1 review); its vector stays to prove
//! the library against the RFC in both modes, through local helpers.

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, single_shot_open, single_shot_seal_with_rng,
};
use zeroize::Zeroizing;

use super::{KEY_LEN, Kem, KemPublic, KemSecret, SeededRng, open_auth, public_bytes, seal_auth};
use crate::encoding::hex_decode;

fn h(s: &str) -> Vec<u8> {
    hex_decode(s).expect("test vector hex")
}

fn rng(ikm_e: &str) -> SeededRng {
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    bytes.copy_from_slice(&h(ikm_e));
    SeededRng::new(bytes)
}

/// hpke stores an X25519 secret clamped (RFC 7748 §5), where the RFC lists the raw
/// `DeriveKeyPair` output: the same scalar, so the expected value is clamped before comparing.
fn clamped(mut b: Vec<u8>) -> Vec<u8> {
    b[0] &= 248;
    b[31] &= 127;
    b[31] |= 64;
    b
}

fn sk_bytes(sk: &KemSecret) -> Vec<u8> {
    let mut b = vec![0u8; KEY_LEN];
    sk.write_exact(&mut b);
    b
}

/// The values of one vector that the code under test can reproduce.
struct Vector {
    info: &'static str,
    ikm_e: &'static str,
    ikm_r: &'static str,
    sk_rm: &'static str,
    pk_rm: &'static str,
    enc: &'static str,
    aad: &'static str,
    pt: &'static str,
    ct: &'static str,
}

const A_2_1_BASE: Vector = Vector {
    info: "4f6465206f6e2061204772656369616e2055726e",
    ikm_e: "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b",
    ikm_r: "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df",
    sk_rm: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
    pk_rm: "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a",
    enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
    aad: "436f756e742d30",
    pt: "4265617574792069732074727574682c20747275746820626561757479",
    ct: "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
};

const A_2_3_AUTH: Vector = Vector {
    info: "4f6465206f6e2061204772656369616e2055726e",
    ikm_e: "938d3daa5a8904540bc24f48ae90eed3f4f7f11839560597b55e7c9598c996c0",
    ikm_r: "64835d5ee64aa7aad57c6f2e4f758f7696617f8829e70bc9ac7a5ef95d1c756c",
    sk_rm: "3ca22a6d1cda1bb9480949ec5329d3bf0b080ca4c45879c95eddb55c70b80b82",
    pk_rm: "1a478716d63cb2e16786ee93004486dc151e988b34b475043d3e0175bdb01c44",
    enc: "f7674cc8cd7baa5872d1f33dbaffe3314239f6197ddf5ded1746760bfc847e0e",
    aad: "436f756e742d30",
    pt: "4265617574792069732074727574682c20747275746820626561757479",
    ct: "ab1a13c9d4f01a87ec3440dbd756e2677bd2ecf9df0ce7ed73869b98e00c09be111cb9fdf077347aeb88e61bdf",
};
const A_2_3_IKM_S: &str = "9d8f94537d5a3ddef71234c0baedfad4ca6861634d0b94c3007fed557ad17df6";
const A_2_3_SK_SM: &str = "2def0cb58ffcf83d1062dd085c8aceca7f4c0c3fd05912d847b61f3e54121f05";
const A_2_3_PK_SM: &str = "f0f4f9e96c54aeed3f323de8534fffd7e0577e4ce269896716bcb95643c8712b";

fn seal_base(pk: &KemPublic, info: &[u8], aad: &[u8], pt: &[u8], rng: &mut SeededRng) -> Vec<u8> {
    let (enc, ct) = single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::<Kem>::Base,
        pk,
        info,
        pt,
        aad,
        rng,
    )
    .unwrap();
    let mut out = vec![0u8; KEY_LEN];
    enc.write_exact(&mut out);
    out.extend_from_slice(&ct);
    out
}

fn open_base(sk: &KemSecret, info: &[u8], aad: &[u8], boxed: &[u8]) -> Vec<u8> {
    let (enc, ct) = boxed.split_at(KEY_LEN);
    let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc).unwrap();
    single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::<Kem>::Base,
        sk,
        &enc,
        info,
        ct,
        aad,
    )
    .unwrap()
}

fn recipient(v: &Vector) -> (KemSecret, KemPublic) {
    let (sk, pk) = Kem::derive_keypair(&h(v.ikm_r));
    assert_eq!(sk_bytes(&sk), clamped(h(v.sk_rm)), "skRm");
    assert_eq!(public_bytes(&pk).to_vec(), h(v.pk_rm), "pkRm");
    (sk, pk)
}

#[test]
fn a_2_1_base_mode_chacha20poly1305() {
    let v = &A_2_1_BASE;
    let (sk_r, pk_r) = recipient(v);

    let boxed = seal_base(&pk_r, &h(v.info), &h(v.aad), &h(v.pt), &mut rng(v.ikm_e));
    let (enc, ct) = boxed.split_at(KEY_LEN);
    assert_eq!(enc, h(v.enc), "enc");
    assert_eq!(ct, h(v.ct), "ciphertext");

    let opened = open_base(&sk_r, &h(v.info), &h(v.aad), &boxed);
    assert_eq!(opened, h(v.pt));
}

#[test]
fn a_2_3_auth_mode_chacha20poly1305() {
    let v = &A_2_3_AUTH;
    let (sk_r, pk_r) = recipient(v);
    let (sk_s, pk_s) = Kem::derive_keypair(&h(A_2_3_IKM_S));
    assert_eq!(sk_bytes(&sk_s), clamped(h(A_2_3_SK_SM)), "skSm");
    assert_eq!(public_bytes(&pk_s).to_vec(), h(A_2_3_PK_SM), "pkSm");

    let boxed = seal_auth(
        &sk_s,
        &pk_r,
        &h(v.info),
        &h(v.aad),
        &h(v.pt),
        &mut rng(v.ikm_e),
    )
    .unwrap();
    let (enc, ct) = boxed.split_at(KEY_LEN);
    assert_eq!(enc, h(v.enc), "enc");
    assert_eq!(ct, h(v.ct), "ciphertext");

    let opened = open_auth(&sk_r, &pk_s, &h(v.info), &h(v.aad), &boxed, 48).unwrap();
    assert_eq!(&opened[..], &h(v.pt)[..]);

    // The same box under another sender key does not open: the sender is authenticated.
    let (_, other_pk) = Kem::derive_keypair(&[9u8; 32]);
    assert!(open_auth(&sk_r, &other_pk, &h(v.info), &h(v.aad), &boxed, 48).is_err());
}
