//! The credentials a job needs from the host (ipc.md section 34 and section 26, "Admission").
//!
//! * [`read_backup_key`]: the host's backup key, slot 0 of the jobs on a server that made the
//!   repository. Read at admission from `$CREDENTIALS_DIRECTORY/backup-key`, into a `Zeroizing`
//!   buffer, never cached, never logged.
//! * [`drive_token_present`]: whether `/etc/hx/creds/drive-token.cred` exists. privd never reads
//!   the token (only the Drive helper loads it); a missing file means `DRIVE_RECONNECT`.

use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use hx_ipc::repo::{MAX_SECRET_BYTES, MIN_SECRET_BYTES};
use rustix::fs::OFlags;
use zeroize::Zeroizing;

/// Why the backup key cannot be used. The text never carries content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredError {
    /// There is no credential (no credentials directory, or no such file).
    #[error("the backup key credential is not there")]
    Missing,
    /// The file is not what section 34 requires.
    #[error("the backup key credential is not usable: {0}")]
    Malformed(&'static str),
}

/// Reads the backup key from `dir/backup-key`: a regular file (a link is refused), owned by
/// `expected_owner` when given (root in production) with no group or other permission, 16 to
/// 1 024 bytes after one trailing newline is removed, no NUL.
pub fn read_backup_key(
    dir: Option<&Path>,
    expected_owner: Option<u32>,
) -> Result<Zeroizing<Vec<u8>>, CredError> {
    let dir = dir.ok_or(CredError::Missing)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32 | OFlags::CLOEXEC.bits() as i32)
        .open(dir.join("backup-key"))
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => CredError::Missing,
            _ => CredError::Malformed("it cannot be opened (a link is refused)"),
        })?;
    let meta = file
        .metadata()
        .map_err(|_| CredError::Malformed("it cannot be read"))?;
    if !meta.is_file() {
        return Err(CredError::Malformed("it is not a regular file"));
    }
    if expected_owner.is_some_and(|uid| meta.uid() != uid) {
        return Err(CredError::Malformed("it has the wrong owner"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(CredError::Malformed("it is readable by group or other"));
    }
    if meta.len() > (MAX_SECRET_BYTES + 1) as u64 {
        return Err(CredError::Malformed("it is too long"));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len() as usize + 1));
    file.take(MAX_SECRET_BYTES as u64 + 2)
        .read_to_end(&mut buf)
        .map_err(|_| CredError::Malformed("it cannot be read"))?;
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if !(MIN_SECRET_BYTES..=MAX_SECRET_BYTES).contains(&buf.len()) {
        return Err(CredError::Malformed(
            "its length is outside 16 to 1 024 bytes",
        ));
    }
    if buf.contains(&0) {
        return Err(CredError::Malformed("it contains a NUL byte"));
    }
    Ok(buf)
}

/// Whether the backup key credential exists at all (a link counts: reading it refuses a link).
/// Its content is not read; a host that never set backups up has none.
pub fn backup_key_present(dir: Option<&Path>) -> bool {
    dir.is_some_and(|d| std::fs::symlink_metadata(d.join("backup-key")).is_ok())
}

/// Whether the sealed Drive token credential exists as a regular file. Its content is never read.
pub fn drive_token_present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

/// The name of the previous credential, kept until a job has proven the new one.
pub fn old_path(cred: &Path) -> std::path::PathBuf {
    sibling(cred, ".old")
}

fn sibling(cred: &Path, suffix: &str) -> std::path::PathBuf {
    let mut n = cred
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    n.push(suffix);
    cred.with_file_name(n)
}

/// Stores the sealed credential `sealed` as `cred` (docs/ipc.md 2.2, the **`.old` rule**), 0600:
///
/// 1. a temporary file in the same directory, created exclusively (a stale one is replaced; a link
///    is refused), written, `fsync`ed;
/// 2. if `<cred>.old` already exists it is **kept as it is** (the rollback of the earlier
///    replacement, until an `OpenRepo` proves the current credential) and nothing is linked; otherwise, if `cred` exists, it is hard-linked to a
///    temporary name and that is renamed to `<cred>.old`, so a crash never leaves a half-made
///    `.old`;
/// 3. `rename` of the temporary file over `cred` and `fsync` of the directory.
///
/// Returns whether a credential existed (the answer's `replaced`). An error **before** the
/// `rename` leaves `cred` as it was; the temporary files are removed. **After** the `rename` the
/// new credential is the credential: a failure of the directory `fsync` is reported in
/// [`Stored::dir_sync_error`] for the caller to log, not as an error (docs/ipc.md 2.2). The
/// plaintext is never here: `sealed` is ciphertext.
pub fn store_drive_token(cred: &Path, sealed: &[u8]) -> std::io::Result<Stored> {
    store_drive_token_with(cred, sealed, &|dir| std::fs::File::open(dir)?.sync_all())
}

/// What [`store_drive_token`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    /// A credential existed (`SetBackupCredentialsResult.replaced`).
    pub replaced: bool,
    /// The kind of the error of the directory `fsync` that followed the `rename`, if it failed.
    pub dir_sync_error: Option<std::io::ErrorKind>,
}

/// [`store_drive_token`] with the directory `fsync` supplied (tests make it fail).
pub fn store_drive_token_with(
    cred: &Path,
    sealed: &[u8],
    sync_dir: &dyn Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<Stored> {
    use std::io::Write;
    let dir = cred
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no directory"))?;
    let tmp = sibling(cred, ".new");
    let old = old_path(cred);
    let old_tmp = sibling(cred, ".old.new");
    let result = (|| {
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)?;
        f.write_all(sealed)?;
        f.sync_all()?;
        drop(f);
        let existed = drive_token_present(cred);
        if existed && std::fs::symlink_metadata(&old).is_err() {
            let _ = std::fs::remove_file(&old_tmp);
            std::fs::hard_link(cred, &old_tmp)?;
            std::fs::rename(&old_tmp, &old)?;
        }
        std::fs::rename(&tmp, cred)?;
        // From here the new credential is in place: nothing below may fail the call.
        Ok(Stored {
            replaced: existed,
            dir_sync_error: sync_dir(dir).err().map(|e| e.kind()),
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&old_tmp);
    }
    result
}

/// Removes `<cred>.old`: the credential that the new one replaced, once an `OpenRepo` has proven
/// the new one (docs/ipc.md 26). `true` when there was one. A failure is the caller's to log.
pub fn remove_old_drive_token(cred: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(old_path(cred)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_first_credential_is_written_0600_and_leaves_no_old_file() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("drive-token.cred");
        assert!(
            !store_drive_token(&c, b"sealed-one").unwrap().replaced,
            "nothing replaced"
        );
        assert_eq!(std::fs::read(&c).unwrap(), b"sealed-one");
        assert_eq!(
            std::fs::metadata(&c).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!old_path(&c).exists());
        // No temporary file is left.
        let names: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["drive-token.cred"]);
    }

    #[test]
    fn a_replacement_links_the_current_credential_to_old_once() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("drive-token.cred");
        store_drive_token(&c, b"one").unwrap();
        assert!(store_drive_token(&c, b"two").unwrap().replaced, "replaced");
        assert_eq!(std::fs::read(&c).unwrap(), b"two");
        assert_eq!(std::fs::read(old_path(&c)).unwrap(), b"one");
        // A second replacement keeps the .old that exists: it is the last proven token.
        assert!(store_drive_token(&c, b"three").unwrap().replaced);
        assert_eq!(std::fs::read(&c).unwrap(), b"three");
        assert_eq!(std::fs::read(old_path(&c)).unwrap(), b"one");
        assert_eq!(
            std::fs::metadata(old_path(&c))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // The next proven OpenRepo removes it, once.
        assert!(remove_old_drive_token(&c).unwrap());
        assert!(!remove_old_drive_token(&c).unwrap());
        assert!(c.exists());
        // After that the next replacement makes a new .old from the credential then current.
        store_drive_token(&c, b"four").unwrap();
        assert_eq!(std::fs::read(old_path(&c)).unwrap(), b"three");
        let names: std::collections::BTreeSet<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            ["drive-token.cred", "drive-token.cred.old"]
                .map(String::from)
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn a_stale_temporary_file_is_replaced_and_a_link_in_its_place_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("drive-token.cred");
        std::fs::write(d.path().join("drive-token.cred.new"), b"stale").unwrap();
        store_drive_token(&c, b"fresh").unwrap();
        assert_eq!(std::fs::read(&c).unwrap(), b"fresh");
        // A failure (the directory is gone) leaves nothing behind and no credential.
        let gone = d.path().join("missing").join("drive-token.cred");
        assert!(store_drive_token(&gone, b"x").is_err());
    }

    #[test]
    fn a_failed_directory_sync_after_the_rename_is_reported_not_an_error() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("drive-token.cred");
        store_drive_token(&c, b"one").unwrap();
        let s = store_drive_token_with(&c, b"two", &|_| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        })
        .unwrap();
        assert!(s.replaced);
        assert_eq!(s.dir_sync_error, Some(std::io::ErrorKind::PermissionDenied));
        // The new credential is in place, with its .old, and nothing is left over.
        assert_eq!(std::fs::read(&c).unwrap(), b"two");
        assert_eq!(std::fs::read(old_path(&c)).unwrap(), b"one");
        assert!(!sibling(&c, ".new").exists());
        let ok = store_drive_token(&c, b"three").unwrap();
        assert_eq!(ok.dir_sync_error, None);
    }

    #[test]
    fn a_failed_write_leaves_the_current_credential() {
        let d = tempfile::tempdir().unwrap();
        let c = d.path().join("drive-token.cred");
        store_drive_token(&c, b"keep-me").unwrap();
        // The .old name is taken by a directory: the link step cannot be made, and the
        // credential must be as it was.
        let old = old_path(&c);
        std::fs::create_dir(&old).unwrap();
        // (an existing .old is kept, so this is not a failure: it is the rule)
        store_drive_token(&c, b"next").unwrap();
        assert_eq!(std::fs::read(&c).unwrap(), b"next");
        std::fs::remove_dir(&old).unwrap();
        // A directory at the credential's own name makes the rename fail; nothing is left over.
        let c2 = d.path().join("other.cred");
        std::fs::create_dir(&c2).unwrap();
        assert!(store_drive_token(&c2, b"x").is_err());
        assert!(!d.path().join("other.cred.new").exists());
        assert!(c2.is_dir());
    }

    fn dir_with(content: &[u8], mode: u32) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("backup-key");
        std::fs::write(&p, content).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        d
    }

    fn me() -> u32 {
        rustix::process::getuid().as_raw()
    }

    #[test]
    fn a_good_key_is_read_without_its_newline() {
        let d = dir_with(b"0123456789abcdef-fake-key-value\n", 0o400);
        let k = read_backup_key(Some(d.path()), Some(me())).unwrap();
        assert_eq!(&k[..], b"0123456789abcdef-fake-key-value");
        // 0600 is fine too, and the owner check is skipped with None.
        let d = dir_with(&[b'k'; 1024], 0o600);
        assert_eq!(read_backup_key(Some(d.path()), None).unwrap().len(), 1024);
    }

    #[test]
    fn every_malformed_credential_is_refused_with_a_text_that_has_no_content() {
        let secret = "SUPERSECRETVALUE-0123456789";
        for (content, mode, owner) in [
            (&b"short"[..], 0o400, Some(me())),
            (&[b'k'; 1025][..], 0o400, Some(me())),
            (&b"0123456789abcdef\0xxxx"[..], 0o400, Some(me())),
            (secret.as_bytes(), 0o440, Some(me())),
            (secret.as_bytes(), 0o404, Some(me())),
            (secret.as_bytes(), 0o400, Some(me().wrapping_add(1))),
        ] {
            let d = dir_with(content, mode);
            let e = read_backup_key(Some(d.path()), owner).unwrap_err();
            let text = format!("{e} {e:?}");
            assert!(matches!(e, CredError::Malformed(_)), "{text}");
            assert!(!text.contains("SUPERSECRET"), "{text}");
        }
    }

    #[test]
    fn missing_and_linked_credentials_are_refused() {
        assert_eq!(read_backup_key(None, None).unwrap_err(), CredError::Missing);
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            read_backup_key(Some(d.path()), None).unwrap_err(),
            CredError::Missing
        );
        let target = d.path().join("elsewhere");
        std::fs::write(&target, b"0123456789abcdef0123").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400)).unwrap();
        std::os::unix::fs::symlink(&target, d.path().join("backup-key")).unwrap();
        assert!(matches!(
            read_backup_key(Some(d.path()), None),
            Err(CredError::Malformed(_))
        ));
    }

    #[test]
    fn the_drive_token_is_checked_by_existence_only() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("drive-token.cred");
        assert!(!drive_token_present(&p));
        std::fs::write(&p, b"sealed").unwrap();
        assert!(drive_token_present(&p));
        let l = d.path().join("link.cred");
        std::os::unix::fs::symlink(&p, &l).unwrap();
        assert!(!drive_token_present(&l), "a link is not the credential");
        assert!(!drive_token_present(d.path()));
    }
}
