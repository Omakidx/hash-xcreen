//! Sealed secrets for `hx-privd` (docs/ipc.md §5.2 and §34): HPKE (RFC 9180) with
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, single-shot, sequence number 0.
//!
//! Two constructions use it:
//!
//! * **Uploads to privd** ([`seal_secret`] / [`open_secret`]): *Auth mode*. The sender's static
//!   key is the **owner key**, the recipient is **privd's recipient key**. `info` is
//!   [`INFO_SECRET`]; `aad` is `len(desktop_id)` (u8) ‖ `desktop_id` ‖ `kind` (u8) ‖
//!   `upload_nonce` (16 bytes); the plaintext is `not_after_unix_s` (**u64, big-endian**) ‖
//!   value. The box is `enc` (32 bytes) ‖ ciphertext ‖ tag (16 bytes), i.e. `56 + len(value)`
//!   bytes. An expired box is refused only after it has authenticated.
//! * **The recovery key sent back** ([`seal_recovery_key`] / [`open_recovery_key`]): *Auth mode*
//!   again, with **privd's recipient key as the sender** and the owner public key as the
//!   recipient, so that only privd can make a box and the owner can tell it was privd. `info` is
//!   [`INFO_RECOVERY`]; `aad` is `len(desktop_id)` (u8) ‖ `desktop_id` ‖ the 16-byte job id ‖ the
//!   32-byte rustic key id; the plaintext is the key itself (no timestamp). The box is `enc` ‖
//!   ciphertext ‖ tag.
//!
//! Keys are X25519. Secret halves are [`Zeroizing`]-backed, not `Clone`, and print nothing in
//! `Debug`. A public key that is not a canonical encoding (bit 255 set, or `u` not below
//! 2^255 - 19) or that is a low-order point (every Diffie-Hellman result with it is all zero) is
//! refused when it is parsed. Failures are fixed, non-revealing [`SealedError`]
//! variants: every way an authenticated open can fail is [`SealedError::Rejected`].
//!
//! The module is small on purpose: `hx-agent` depends on this crate and must stay free of heavy
//! dependencies.

use core::convert::Infallible;
use std::fmt;

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    rand_core::{CryptoRng, TryCryptoRng, TryRng},
    single_shot_open, single_shot_seal_with_rng,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

type Kem = X25519HkdfSha256;
type KemPublic = <Kem as KemTrait>::PublicKey;
type KemSecret = <Kem as KemTrait>::PrivateKey;
type KemEnc = <Kem as KemTrait>::EncappedKey;

/// Length of an X25519 public key, secret key and encapsulated key.
pub const KEY_LEN: usize = 32;
/// Length of the `upload_nonce` that privd issues (`BeginSecretUpload`).
pub const NONCE_LEN: usize = 16;
/// Length of a rustic key id.
pub const RUSTIC_KEY_ID_LEN: usize = 32;
/// Bytes a box adds to the value in [`seal_secret`]: `enc` (32) + `not_after` (8) + tag (16).
pub const BOX_OVERHEAD: usize = KEY_LEN + 8 + TAG_LEN;
/// Bytes a box adds to the key in [`seal_recovery_key`]: `enc` (32) + tag (16).
pub const RECOVERY_BOX_OVERHEAD: usize = KEY_LEN + TAG_LEN;
/// Largest box: the kind-2 frame limit of 8 192 minus its 10-byte header (docs/ipc.md §5.2).
pub const MAX_BOX_LEN: usize = 8_182;
/// `info` of [`seal_secret`] boxes.
pub const INFO_SECRET: &[u8] = b"hx-privd-secret/v2";
/// `info` of [`seal_recovery_key`] boxes (v2: Auth mode, privd as the sender, the job id bound).
pub const INFO_RECOVERY: &[u8] = b"hx-recovery-key/v2";
/// Length of the job id bound into a recovery key box.
pub const JOB_ID_LEN: usize = 16;
/// How far ahead of the opener's clock a box's `not_after` may be (15 minutes); later values
/// are refused by [`open_secret`].
pub const MAX_NOT_AFTER_AHEAD_S: u64 = 900;
/// Length of the AEAD tag.
const TAG_LEN: usize = 16;
/// Length of the `not_after` prefix of an Auth-mode plaintext.
const TS_LEN: usize = 8;

/// Why a sealing operation failed. The texts are fixed and reveal nothing about the secret, the
/// key or which check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealedError {
    /// Key bytes of the wrong length, or an unusable key.
    #[error("invalid key")]
    InvalidKey,
    /// A public key that is a low-order point.
    #[error("low-order public key")]
    LowOrderKey,
    /// An argument or a box outside the allowed sizes (public information only).
    #[error("malformed sealed box")]
    Malformed,
    /// The box did not open: wrong key, wrong sender, wrong desktop, kind, nonce or ciphertext.
    #[error("sealed secret rejected")]
    Rejected,
    /// The box opened and authenticated, and its `not_after` has passed.
    #[error("sealed secret expired")]
    Expired,
    /// The system random source failed.
    #[error("random source failure")]
    Random,
}

/// What a sealed upload carries. The numbers are the `SecretKind` values of `privd.proto`;
/// kind 5 (`BACKUP_KEY`) is withdrawn and has no variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedKind {
    /// The Google Drive refresh token (`SECRET_KIND_DRIVE_TOKEN`, 4).
    DriveToken,
    /// The user's recovery key (`SECRET_KIND_RECOVERY_KEY`, 6).
    RecoveryKey,
    /// The owner's acknowledgement of a recovery key (`SECRET_KIND_RECOVERY_ACK`, 7); the value
    /// is the 32-byte rustic key id.
    RecoveryAck,
}

impl SealedKind {
    /// The number bound into the `aad`.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::DriveToken => 4,
            Self::RecoveryKey => 6,
            Self::RecoveryAck => 7,
        }
    }

    /// The kind for a `SecretKind` number, `None` for every other value.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            4 => Some(Self::DriveToken),
            6 => Some(Self::RecoveryKey),
            7 => Some(Self::RecoveryAck),
            _ => None,
        }
    }
}

/// The 4-byte id of a public key: the first 4 bytes of SHA-256 over its 32 bytes, big-endian
/// (docs/ipc.md §5.2, decision 33).
pub fn key_id(public_key: &[u8; KEY_LEN]) -> u32 {
    let digest = Sha256::digest(public_key);
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// An RNG that serves the bytes it was given. hpke asks an X25519 encapsulation for exactly 32
/// bytes (the RFC 9180 `DeriveKeyPair` input), which the RFC test vectors pin; production feeds
/// it `getrandom` output so that a failing system source is an error, not a panic.
///
/// **Single use**: it serves exactly one request of exactly 32 bytes and panics on anything else
/// (a second draw, or a different length), so it can never hand out repeated or padded bytes.
/// Neither case is reachable from hpke 0.15.2, which the RFC vectors pin.
struct SeededRng {
    bytes: Zeroizing<[u8; KEY_LEN]>,
    drawn: bool,
}

impl SeededRng {
    fn new(bytes: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self {
            bytes,
            drawn: false,
        }
    }
}

impl TryRng for SeededRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("SeededRng serves one 32-byte draw")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("SeededRng serves one 32-byte draw")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        assert!(
            !self.drawn && dst.len() == KEY_LEN,
            "SeededRng serves one 32-byte draw"
        );
        self.drawn = true;
        dst.copy_from_slice(&self.bytes[..]);
        Ok(())
    }
}

impl TryCryptoRng for SeededRng {}

fn fresh_rng() -> Result<SeededRng, SealedError> {
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut bytes[..]).map_err(|_| SealedError::Random)?;
    Ok(SeededRng::new(bytes))
}

/// Rejects a public key whose Diffie-Hellman with any scalar is all zero: the small-order
/// points and their non-canonical encodings. A trial encapsulation does the work (hpke refuses
/// an all-zero shared secret, RFC 9180 §7.1.4), so the answer is the library's own.
fn check_not_low_order(pk: &KemPublic) -> Result<(), SealedError> {
    let mut rng = SeededRng::new(Zeroizing::new([7u8; KEY_LEN]));
    <Kem as KemTrait>::encap_with_rng(pk, None, &mut rng)
        .map(|_| ())
        .map_err(|_| SealedError::LowOrderKey)
}

/// Whether the 32 bytes are the canonical little-endian encoding of a field element: bit 255
/// clear and `u` below p = 2^255 - 19 (RFC 7748 §5 lets a receiver accept the others; this
/// protocol does not, so that one key has one encoding and one key id).
fn is_canonical(b: &[u8]) -> bool {
    if b[31] & 0x80 != 0 {
        return false;
    }
    // u >= p only for 0x7f ff .. ff followed by a low byte of at least 0xed.
    !(b[31] == 0x7f && b[1..31].iter().all(|&x| x == 0xff) && b[0] >= 0xed)
}

fn parse_public(bytes: &[u8]) -> Result<KemPublic, SealedError> {
    if bytes.len() != KEY_LEN || !is_canonical(bytes) {
        return Err(SealedError::InvalidKey);
    }
    let pk = KemPublic::from_bytes(bytes).map_err(|_| SealedError::InvalidKey)?;
    check_not_low_order(&pk)?;
    Ok(pk)
}

fn parse_secret(bytes: &[u8]) -> Result<KemSecret, SealedError> {
    if bytes.len() != KEY_LEN {
        return Err(SealedError::InvalidKey);
    }
    KemSecret::from_bytes(bytes).map_err(|_| SealedError::InvalidKey)
}

fn public_of(sk: &KemSecret) -> KemPublic {
    <Kem as KemTrait>::sk_to_pk(sk)
}

fn public_bytes(pk: &KemPublic) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    pk.write_exact(&mut out);
    out
}

/// One public/secret key type pair: the secret is `Zeroizing`-backed, not `Clone` and prints no
/// bytes; the public key is plain data. Two pairs exist (owner and recipient) so that the two
/// roles cannot be swapped by mistake.
macro_rules! key_pair {
    ($public:ident, $secret:ident, $role:literal) => {
        #[doc = concat!("An X25519 public ", $role, " key (32 bytes), never a low-order point.")]
        #[derive(Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $public([u8; KEY_LEN]);

        impl $public {
            /// Parses 32 bytes; a wrong length is [`SealedError::InvalidKey`] and a low-order
            /// point is [`SealedError::LowOrderKey`].
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealedError> {
                parse_public(bytes).map(|pk| Self(public_bytes(&pk)))
            }

            /// The 32 raw bytes.
            pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
                &self.0
            }

            /// The 4-byte key id of docs/ipc.md §5.2 (see [`key_id`]).
            pub fn key_id(&self) -> u32 {
                key_id(&self.0)
            }

            fn inner(&self) -> Result<KemPublic, SealedError> {
                KemPublic::from_bytes(&self.0).map_err(|_| SealedError::InvalidKey)
            }
        }

        impl fmt::Debug for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($public), "(key_id={:08x})"), self.key_id())
            }
        }

        #[doc = concat!("An X25519 secret ", $role, " key. Zeroized on drop, not `Clone`, redacted in `Debug`.")]
        pub struct $secret(KemSecret);

        impl $secret {
            /// Generates a key from the system random source.
            pub fn generate() -> Result<Self, SealedError> {
                let mut raw = Zeroizing::new([0u8; KEY_LEN]);
                getrandom::fill(&mut raw[..]).map_err(|_| SealedError::Random)?;
                Self::from_bytes(&raw[..])
            }

            /// Loads a key from its 32 secret bytes (any 32 bytes are a valid X25519 scalar;
            /// it is clamped as RFC 7748 says).
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealedError> {
                parse_secret(bytes).map(Self)
            }

            /// The 32 secret bytes, in a zeroizing buffer, for storage in a sealed credential.
            pub fn to_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
                let mut out = Zeroizing::new([0u8; KEY_LEN]);
                self.0.write_exact(&mut out[..]);
                out
            }

            /// The matching public key.
            pub fn public_key(&self) -> $public {
                $public(public_bytes(&public_of(&self.0)))
            }
        }

        impl fmt::Debug for $secret {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($secret), "(<redacted>)"))
            }
        }
    };
}

key_pair!(OwnerPublicKey, OwnerSecretKey, "owner");
key_pair!(RecipientPublicKey, RecipientSecretKey, "recipient");

fn desktop_aad(desktop_id: &str) -> Result<Vec<u8>, SealedError> {
    let id = desktop_id.as_bytes();
    if id.is_empty() || id.len() > usize::from(u8::MAX) {
        return Err(SealedError::Malformed);
    }
    let mut aad = Vec::with_capacity(1 + id.len() + 1 + NONCE_LEN);
    aad.push(id.len() as u8);
    aad.extend_from_slice(id);
    Ok(aad)
}

fn secret_aad(
    desktop_id: &str,
    kind: SealedKind,
    upload_nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>, SealedError> {
    let mut aad = desktop_aad(desktop_id)?;
    aad.push(kind.as_u8());
    aad.extend_from_slice(upload_nonce);
    Ok(aad)
}

fn recovery_aad(
    desktop_id: &str,
    job_id: &[u8; JOB_ID_LEN],
    rustic_key_id: &[u8; RUSTIC_KEY_ID_LEN],
) -> Result<Vec<u8>, SealedError> {
    let mut aad = desktop_aad(desktop_id)?;
    aad.extend_from_slice(job_id);
    aad.extend_from_slice(rustic_key_id);
    Ok(aad)
}

fn join(enc: &KemEnc, ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(KEY_LEN + ciphertext.len());
    let mut e = [0u8; KEY_LEN];
    enc.write_exact(&mut e);
    out.extend_from_slice(&e);
    out.extend_from_slice(ciphertext);
    out
}

fn split(sealed: &[u8], min_total: usize) -> Result<(KemEnc, &[u8]), SealedError> {
    if sealed.len() < min_total || sealed.len() > MAX_BOX_LEN {
        return Err(SealedError::Malformed);
    }
    let (enc, ct) = sealed.split_at(KEY_LEN);
    let enc = KemEnc::from_bytes(enc).map_err(|_| SealedError::Rejected)?;
    Ok((enc, ct))
}

/// Auth-mode seal with a caller-supplied RNG (the test hook of the RFC vectors).
fn seal_auth<R: CryptoRng>(
    sender_sk: &KemSecret,
    recipient: &KemPublic,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, SealedError> {
    let mode = OpModeS::<Kem>::Auth((sender_sk.clone(), public_of(sender_sk)));
    let (enc, ct) = single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &mode, recipient, info, plaintext, aad, rng,
    )
    .map_err(|_| SealedError::Rejected)?;
    Ok(join(&enc, &ct))
}

/// Auth-mode open: the whole box (`enc` ‖ ciphertext ‖ tag), returning the plaintext.
fn open_auth(
    recipient_sk: &KemSecret,
    sender: &KemPublic,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
    min_total: usize,
) -> Result<Zeroizing<Vec<u8>>, SealedError> {
    let (enc, ct) = split(sealed, min_total)?;
    let mode = OpModeR::<Kem>::Auth(sender.clone());
    single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(&mode, recipient_sk, &enc, info, ct, aad)
        .map(Zeroizing::new)
        .map_err(|_| SealedError::Rejected)
}

/// Seals `value` to privd's recipient key, authenticated by the owner key (docs/ipc.md §5.2).
///
/// `not_after_unix_s` is the last second at which privd may accept the box. The returned box is
/// `enc` ‖ ciphertext ‖ tag, `BOX_OVERHEAD + value.len()` bytes; it is ciphertext and not
/// secret. Used by tests and by the 2D client.
pub fn seal_secret(
    owner_sk: &OwnerSecretKey,
    recipient_pk: &RecipientPublicKey,
    desktop_id: &str,
    kind: SealedKind,
    upload_nonce: &[u8; NONCE_LEN],
    not_after_unix_s: u64,
    value: &[u8],
) -> Result<Vec<u8>, SealedError> {
    let mut rng = fresh_rng()?;
    seal_secret_with(
        &mut rng,
        owner_sk,
        recipient_pk,
        desktop_id,
        kind,
        upload_nonce,
        not_after_unix_s,
        value,
    )
}

#[allow(clippy::too_many_arguments)]
fn seal_secret_with<R: CryptoRng>(
    rng: &mut R,
    owner_sk: &OwnerSecretKey,
    recipient_pk: &RecipientPublicKey,
    desktop_id: &str,
    kind: SealedKind,
    upload_nonce: &[u8; NONCE_LEN],
    not_after_unix_s: u64,
    value: &[u8],
) -> Result<Vec<u8>, SealedError> {
    if BOX_OVERHEAD + value.len() > MAX_BOX_LEN {
        return Err(SealedError::Malformed);
    }
    let aad = secret_aad(desktop_id, kind, upload_nonce)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(TS_LEN + value.len()));
    plaintext.extend_from_slice(&not_after_unix_s.to_be_bytes());
    plaintext.extend_from_slice(value);
    seal_auth(
        &owner_sk.0,
        &recipient_pk.inner()?,
        INFO_SECRET,
        &aad,
        &plaintext,
        rng,
    )
}

/// Opens a box made by [`seal_secret`] and returns the value.
///
/// `owner_pk` is the **enrolled** owner key: Auth mode binds the sender's static key into the
/// key schedule, so a box made by any other key fails to open. `desktop_id`, `kind` and
/// `upload_nonce` are what privd itself expects (the request's desktop, the slot's kind, the
/// nonce it issued) and must match what the sender bound. `now_unix_s` is privd's clock. A box
/// whose `not_after` is before `now_unix_s` is [`SealedError::Expired`], and one more than
/// [`MAX_NOT_AFTER_AHEAD_S`] ahead is [`SealedError::Rejected`]; both are reported only after
/// the box authenticated.
pub fn open_secret(
    recipient_sk: &RecipientSecretKey,
    owner_pk: &OwnerPublicKey,
    desktop_id: &str,
    kind: SealedKind,
    upload_nonce: &[u8; NONCE_LEN],
    sealed: &[u8],
    now_unix_s: u64,
) -> Result<Zeroizing<Vec<u8>>, SealedError> {
    let aad = secret_aad(desktop_id, kind, upload_nonce)?;
    let plaintext = open_auth(
        &recipient_sk.0,
        &owner_pk.inner()?,
        INFO_SECRET,
        &aad,
        sealed,
        BOX_OVERHEAD,
    )?;
    let (ts, value) = plaintext
        .split_first_chunk::<TS_LEN>()
        .ok_or(SealedError::Rejected)?;
    let not_after = u64::from_be_bytes(*ts);
    if not_after < now_unix_s {
        return Err(SealedError::Expired);
    }
    if not_after - now_unix_s > MAX_NOT_AFTER_AHEAD_S {
        return Err(SealedError::Rejected);
    }
    Ok(Zeroizing::new(value.to_vec()))
}

/// Seals the recovery key for the owner (Auth mode, docs/ipc.md §34), authenticated by privd.
///
/// `recipient_sk` is **privd's own recipient secret key** (the sender), `owner_pk` the key the
/// box is for (the enrolled owner key, or an Admin's throwaway key). `job_id` is the 16-byte id
/// of the `GenerateRecoveryKey` job and `rustic_key_id` the id of the key file that holds this
/// key; both are bound into the `aad` together with the desktop, so the box cannot be moved to
/// another desktop, replayed as another job's answer or presented for another key. The box is
/// `enc` ‖ ciphertext ‖ tag, `RECOVERY_BOX_OVERHEAD + key.len()` bytes.
pub fn seal_recovery_key(
    recipient_sk: &RecipientSecretKey,
    owner_pk: &OwnerPublicKey,
    desktop_id: &str,
    job_id: &[u8; JOB_ID_LEN],
    rustic_key_id: &[u8; RUSTIC_KEY_ID_LEN],
    key: &[u8],
) -> Result<Vec<u8>, SealedError> {
    let mut rng = fresh_rng()?;
    seal_recovery_key_with(
        &mut rng,
        recipient_sk,
        owner_pk,
        desktop_id,
        job_id,
        rustic_key_id,
        key,
    )
}

fn seal_recovery_key_with<R: CryptoRng>(
    rng: &mut R,
    recipient_sk: &RecipientSecretKey,
    owner_pk: &OwnerPublicKey,
    desktop_id: &str,
    job_id: &[u8; JOB_ID_LEN],
    rustic_key_id: &[u8; RUSTIC_KEY_ID_LEN],
    key: &[u8],
) -> Result<Vec<u8>, SealedError> {
    if RECOVERY_BOX_OVERHEAD + key.len() > MAX_BOX_LEN {
        return Err(SealedError::Malformed);
    }
    let aad = recovery_aad(desktop_id, job_id, rustic_key_id)?;
    seal_auth(
        &recipient_sk.0,
        &owner_pk.inner()?,
        INFO_RECOVERY,
        &aad,
        key,
        rng,
    )
}

/// Opens a box made by [`seal_recovery_key`] with the owner secret key.
///
/// `recipient_pk` is the **pinned** privd recipient public key (the authenticated sender); a box
/// from any other sender, desktop, job or rustic key is [`SealedError::Rejected`].
pub fn open_recovery_key(
    owner_sk: &OwnerSecretKey,
    recipient_pk: &RecipientPublicKey,
    desktop_id: &str,
    job_id: &[u8; JOB_ID_LEN],
    rustic_key_id: &[u8; RUSTIC_KEY_ID_LEN],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealedError> {
    let aad = recovery_aad(desktop_id, job_id, rustic_key_id)?;
    open_auth(
        &owner_sk.0,
        &recipient_pk.inner()?,
        INFO_RECOVERY,
        &aad,
        sealed,
        RECOVERY_BOX_OVERHEAD,
    )
}

#[cfg(test)]
mod kat;
#[cfg(test)]
mod rfc9180;
#[cfg(test)]
mod unit;
