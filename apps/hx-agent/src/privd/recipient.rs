//! privd's sealing key and the enrolled owner key (docs/ipc.md section 2, section 5.2, 6.2, 6.13).
//!
//! * The **recipient key** is the X25519 secret that sealed secrets are encrypted to. The installer's
//!   `credentials` stage makes it (`/etc/hx/creds/privd-recipient.cred`, exactly 32 random bytes)
//!   and `hx-privd.service` loads it with `LoadCredentialEncrypted=privd-recipient:...`, so it is at
//!   `$CREDENTIALS_DIRECTORY/privd-recipient`. [`Recipient::load`] reads it once at start, under the
//!   rules of the backup key and the pepper: a regular file (a link is refused), owned by root, no
//!   group or other permission, exactly 32 bytes. A unit without the line (a Phase 1 host that only
//!   self-updated, a test run) has no file: privd still starts, and every command that needs the key
//!   answers `FAILED_PRECONDITION` (`BACKUP_NOT_CONFIGURED`). So does a malformed file; the journal
//!   gets one warning that names the credential, never its content.
//! * The **owner key** is the public X25519 key the user's client holds the private half of,
//!   enrolled by `EnrolOwnerKey` in `/var/lib/hx/owner-key` (the type byte `0x01` and the 32 raw
//!   bytes; the 32-byte file of W5c-2 is still read, decision 48). [`read_owner_key`]
//!   reads it with `hx_crypto::sealed::OwnerPublicKey::from_bytes`, which refuses a low-order point
//!   and a non-canonical encoding: a file that fails the check is **not enrolled**
//!   (docs/ipc.md 6.13), so an old install is not bricked by a key enrolled before the check existed.
//!
//! The secret never leaves this module except through [`Recipient::secret`], which hands a borrow to
//! the sealed-open code (`cmd::credentials`); it is `Zeroizing`-backed, not `Clone` and redacted in `Debug`.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Arc;

use hx_crypto::sealed::{KEY_LEN, OwnerPublicKey, RecipientPublicKey, RecipientSecretKey};
use rustix::fs::OFlags;
use zeroize::Zeroizing;

/// The credential's name under `$CREDENTIALS_DIRECTORY` (`LoadCredentialEncrypted=privd-recipient:...`).
pub const CREDENTIAL_NAME: &str = "privd-recipient";

/// Whether privd has a usable recipient key.
pub enum Recipient {
    /// Loaded.
    Ready(Arc<RecipientSecretKey>),
    /// There is no credential (no credentials directory, or no such file).
    Missing,
    /// The credential is there and unusable (the rule that failed; never content).
    Malformed(&'static str),
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(_) => f.write_str("Recipient::Ready(<redacted>)"),
            Self::Missing => f.write_str("Recipient::Missing"),
            Self::Malformed(why) => write!(f, "Recipient::Malformed({why})"),
        }
    }
}

impl Recipient {
    /// Loads the key from `dir/privd-recipient` (`dir` is `$CREDENTIALS_DIRECTORY`), owned by
    /// `expected_owner` when given (root in production).
    pub fn load(dir: Option<&Path>, expected_owner: Option<u32>) -> Self {
        let Some(dir) = dir else {
            return Self::Missing;
        };
        match read_raw(&dir.join(CREDENTIAL_NAME), expected_owner) {
            Ok(None) => Self::Missing,
            Err(why) => Self::Malformed(why),
            Ok(Some(raw)) => match RecipientSecretKey::from_bytes(&raw[..]) {
                Ok(k) => Self::Ready(Arc::new(k)),
                Err(_) => Self::Malformed("it is not a valid X25519 secret key"),
            },
        }
    }

    /// The public key and its id, when the key is loaded.
    pub fn public(&self) -> Option<RecipientPublicKey> {
        match self {
            Self::Ready(k) => Some(k.public_key()),
            _ => None,
        }
    }

    /// The secret key, when loaded (for opening sealed secrets).
    pub fn secret(&self) -> Option<&RecipientSecretKey> {
        match self {
            Self::Ready(k) => Some(k),
            _ => None,
        }
    }

    /// The secret key, shared: the completion hook of a `GenerateRecoveryKey` job seals with it
    /// after the request has returned.
    pub fn secret_arc(&self) -> Option<Arc<RecipientSecretKey>> {
        match self {
            Self::Ready(k) => Some(Arc::clone(k)),
            _ => None,
        }
    }

    /// One journal warning for a credential that is there and unusable. Nothing for a missing one
    /// (a unit without the line is a supported state, ipc.md 2).
    pub fn warn_if_malformed(&self) {
        if let Self::Malformed(why) = self {
            crate::privd::log::warn(&format!(
                "the credential {CREDENTIAL_NAME} is not usable ({why}); GetRecipientKey and the \
                 sealed-secret commands answer BACKUP_NOT_CONFIGURED until it is repaired"
            ));
        }
    }
}

/// Reads exactly 32 bytes. `Ok(None)`: no such file. `Err`: the rule it breaks.
fn read_raw(
    path: &Path,
    expected_owner: Option<u32>,
) -> Result<Option<Zeroizing<Vec<u8>>>, &'static str> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32 | OFlags::CLOEXEC.bits() as i32)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("it cannot be opened (a link is refused)"),
    };
    let meta = file.metadata().map_err(|_| "it cannot be read")?;
    if !meta.is_file() {
        return Err("it is not a regular file");
    }
    if expected_owner.is_some_and(|uid| meta.uid() != uid) {
        return Err("it has the wrong owner");
    }
    if meta.mode() & 0o077 != 0 {
        return Err("it is readable by group or other");
    }
    if meta.len() != KEY_LEN as u64 {
        return Err("it is not exactly 32 bytes");
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(KEY_LEN + 1));
    file.take(KEY_LEN as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "it cannot be read")?;
    if buf.len() != KEY_LEN {
        return Err("it is not exactly 32 bytes");
    }
    Ok(Some(buf))
}

/// What reading `owner-key` found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKey {
    /// No file.
    NotEnrolled,
    /// A file that passes `OwnerPublicKey::from_bytes`.
    Enrolled(OwnerPublicKey),
    /// A file that does not (wrong length, low-order point, non-canonical encoding, not a regular
    /// file): treated as not enrolled, with a warning at start.
    Invalid,
}

impl OwnerKey {
    /// The key, when one is enrolled and valid.
    pub fn key(&self) -> Option<OwnerPublicKey> {
        match self {
            Self::Enrolled(k) => Some(*k),
            _ => None,
        }
    }
}

/// The type byte of the owner-key file for an X25519 key (docs/ipc.md 6.13, decision 48).
pub const OWNER_KEY_TYPE_X25519: u8 = 1;

/// The bytes of the owner-key file for `key`: the type byte, then the 32 bytes of the key.
pub fn owner_key_file(key: &OwnerPublicKey) -> [u8; KEY_LEN + 1] {
    let mut out = [0u8; KEY_LEN + 1];
    out[0] = OWNER_KEY_TYPE_X25519;
    out[1..].copy_from_slice(key.as_bytes());
    out
}

/// Reads `/var/lib/hx/owner-key` (or a test's path). The file is the type byte `0x01` and the 32
/// bytes of an X25519 public key (33 bytes), or, as W5c-2 wrote it, the 32 bytes alone, which are
/// read as X25519 (decision 48). Any other length or type byte is [`OwnerKey::Invalid`]. This is
/// the one reader: the start-time check, `GetRecipientKey` and `SetBackupCredentials` all use it.
pub fn read_owner_key(path: &Path) -> OwnerKey {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32 | OFlags::CLOEXEC.bits() as i32)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return OwnerKey::NotEnrolled,
        Err(_) => return OwnerKey::Invalid,
    };
    let Ok(meta) = file.metadata() else {
        return OwnerKey::Invalid;
    };
    if !meta.is_file() || !(meta.len() == KEY_LEN as u64 || meta.len() == KEY_LEN as u64 + 1) {
        return OwnerKey::Invalid;
    }
    let mut buf = Vec::with_capacity(KEY_LEN + 2);
    if file.take(KEY_LEN as u64 + 2).read_to_end(&mut buf).is_err() {
        return OwnerKey::Invalid;
    }
    let key = match buf.len() {
        // The file of W5c-2: the raw key.
        KEY_LEN => &buf[..],
        n if n == KEY_LEN + 1 && buf[0] == OWNER_KEY_TYPE_X25519 => &buf[1..],
        _ => return OwnerKey::Invalid,
    };
    match OwnerPublicKey::from_bytes(key) {
        Ok(k) => OwnerKey::Enrolled(k),
        Err(_) => OwnerKey::Invalid,
    }
}

/// At start: one journal warning for an enrolled owner key that fails the check, naming the file.
pub fn warn_if_owner_key_invalid(path: &Path) {
    if read_owner_key(path) == OwnerKey::Invalid {
        crate::privd::log::warn(&format!(
            "{} is not a valid X25519 public key (wrong length, a low-order point or a \
             non-canonical encoding): it is treated as not enrolled; enrol a key again with \
             EnrolOwnerKey and replace=true",
            path.display()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hx_crypto::sealed::OwnerSecretKey;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    fn cred_dir(content: &[u8], mode: u32) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(CREDENTIAL_NAME);
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        d
    }

    #[test]
    fn a_good_credential_loads_and_gives_the_public_key() {
        let sk = RecipientSecretKey::generate().unwrap();
        let d = cred_dir(&sk.to_bytes()[..], 0o400);
        let r = Recipient::load(Some(d.path()), Some(me()));
        assert_eq!(
            r.public().unwrap().as_bytes(),
            sk.public_key().as_bytes(),
            "the public key is derived from the file"
        );
        assert!(r.secret().is_some());
        assert!(!format!("{r:?}").contains("Zeroizing"));
        // 0600 and no owner check are fine too.
        let d = cred_dir(&sk.to_bytes()[..], 0o600);
        assert!(Recipient::load(Some(d.path()), None).public().is_some());
    }

    #[test]
    fn missing_malformed_and_linked_credentials_have_no_key() {
        assert!(matches!(Recipient::load(None, None), Recipient::Missing));
        let empty = tempfile::tempdir().unwrap();
        assert!(matches!(
            Recipient::load(Some(empty.path()), None),
            Recipient::Missing
        ));
        let k = [7u8; 32];
        for (content, mode, owner) in [
            (&k[..31], 0o400, Some(me())),
            (&[7u8; 33][..], 0o400, Some(me())),
            (&[][..], 0o400, Some(me())),
            (&k[..], 0o440, Some(me())),
            (&k[..], 0o404, Some(me())),
            (&k[..], 0o400, Some(me().wrapping_add(1))),
        ] {
            let d = cred_dir(content, mode);
            let r = Recipient::load(Some(d.path()), owner);
            assert!(
                matches!(r, Recipient::Malformed(_)),
                "{} bytes, mode {mode:o}: {r:?}",
                content.len()
            );
            assert!(r.public().is_none() && r.secret().is_none());
        }
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("elsewhere");
        std::fs::write(&target, k).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400)).unwrap();
        std::os::unix::fs::symlink(&target, d.path().join(CREDENTIAL_NAME)).unwrap();
        assert!(matches!(
            Recipient::load(Some(d.path()), None),
            Recipient::Malformed(_)
        ));
        // A directory where the file should be.
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(CREDENTIAL_NAME)).unwrap();
        assert!(matches!(
            Recipient::load(Some(d.path()), None),
            Recipient::Malformed(_)
        ));
    }

    #[test]
    fn the_owner_key_file_is_checked_with_the_sealed_function() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("owner-key");
        assert_eq!(read_owner_key(&p), OwnerKey::NotEnrolled);
        let pk = OwnerSecretKey::generate().unwrap().public_key();
        std::fs::write(&p, pk.as_bytes()).unwrap();
        assert_eq!(read_owner_key(&p), OwnerKey::Enrolled(pk));
        assert_eq!(read_owner_key(&p).key(), Some(pk));
        // The all-zero point is of low order; bit 255 set and u = p are not canonical; the
        // wrong length is not a key.
        let mut high_bit = *pk.as_bytes();
        high_bit[31] |= 0x80;
        let mut p_itself = [0xffu8; 32];
        p_itself[0] = 0xed;
        p_itself[31] = 0x7f;
        for bad in [
            vec![0u8; 32],
            high_bit.to_vec(),
            p_itself.to_vec(),
            vec![1u8; 31],
            vec![1u8; 34],
            vec![],
        ] {
            std::fs::write(&p, &bad).unwrap();
            assert_eq!(read_owner_key(&p), OwnerKey::Invalid, "{bad:?}");
            assert_eq!(read_owner_key(&p).key(), None);
        }
        // The current format: the type byte and the key. Another type byte, or a bad key behind
        // the right one, is invalid.
        std::fs::write(&p, owner_key_file(&pk)).unwrap();
        assert_eq!(read_owner_key(&p), OwnerKey::Enrolled(pk));
        assert_eq!(std::fs::read(&p).unwrap().len(), 33);
        for ty in [0u8, 2, 0x80, 0xff] {
            let mut f = owner_key_file(&pk);
            f[0] = ty;
            std::fs::write(&p, f).unwrap();
            assert_eq!(read_owner_key(&p), OwnerKey::Invalid, "type {ty}");
        }
        let mut low = [0u8; 33];
        low[0] = OWNER_KEY_TYPE_X25519;
        std::fs::write(&p, low).unwrap();
        assert_eq!(
            read_owner_key(&p),
            OwnerKey::Invalid,
            "a low-order key behind the type byte"
        );
        // A raw 32-byte file whose first byte happens to be 1 is the old format, not a type byte.
        let mut raw = *pk.as_bytes();
        raw[0] = 1;
        if OwnerPublicKey::from_bytes(&raw).is_ok() {
            std::fs::write(&p, raw).unwrap();
            assert_eq!(read_owner_key(&p).key().map(|k| *k.as_bytes()), Some(raw));
        }
        // A link is refused.
        let target = d.path().join("elsewhere");
        std::fs::write(&target, pk.as_bytes()).unwrap();
        let l = d.path().join("owner-link");
        std::os::unix::fs::symlink(&target, &l).unwrap();
        assert_eq!(read_owner_key(&l), OwnerKey::Invalid);
    }
}
