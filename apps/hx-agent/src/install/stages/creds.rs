//! Stage `credentials` (design C7): `pepper.cred`, `identity.cred`, `backup-key.cred` and
//! `privd-recipient.cred`, sealed with `systemd-creds` (to the TPM where there is one, else to the
//! host key). The stage runs before `units`, which refuses to install the privd unit while any of
//! the files that unit loads is missing (docs/ipc.md decision 37).
//!
//! * Each is made from random bytes of `getrandom`, written to
//!   `systemd-creds encrypt --name=<n> - <tmp>` **through the tool's standard input** (never an
//!   argument), then renamed to 0600. The plaintext lives only in `Zeroizing` memory. **An existing
//!   credential is never regenerated** (a regenerated backup key would orphan every backup, a
//!   regenerated recipient key every client that pinned it): it is only decrypted and checked, and
//!   a credential that does not decrypt or is not what it should be fails the stage.
//! * The pepper and the identity seed are 32 random bytes. The backup key is the base64url text
//!   (no padding, 43 characters) of 32 random bytes, because rustic passwords must be UTF-8. The
//!   recipient key is the 32-byte X25519 secret of `hx_crypto::sealed::RecipientSecretKey`.
//! * The identity key's public half is derived when the seed is made and kept in the state as
//!   `server_public_key`, so an SSH app can cross-check the key it pins while pairing. The
//!   recipient key's public half and key id are kept the same way (`recipient_public_key`,
//!   `recipient_key_id`) and go into the `--json` result (docs/ipc.md 5.2, decision 34).
//! * **Migrating `pepper.key`** (an older install that kept the pepper in a plain file): the MAC of
//!   a fixed test input is taken before and after the pepper is sealed and privd is restarted; only
//!   when both are equal is the plain file wiped (zeros, fsync) and removed. If they differ the new
//!   `.cred` is removed, the key stays, and the stage fails.
//! * Done when all four `.cred` files exist (0600) and decrypt to what they should be, and no
//!   `pepper.key` is left.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use hx_ipc::privd::pb::LockoutPurpose;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::Outcome;
use crate::install::ctx::Ctx;
use crate::install::error::{InstallError, Result};
use crate::install::fsx::{ensure_dir, remove_file};
use crate::install::paths;
use crate::install::runner::{Call, Tool};
use crate::privd::pepper::LEN;

/// The fixed input whose MAC proves that the sealed pepper is the old one (not a secret).
const CHECK_INPUT: [u8; 32] = [0x5a; 32];

fn cred_abs(name: &str) -> String {
    format!("{}/{name}.cred", paths::CREDS_DIR)
}

/// Whether the file at `p` is there. **Only a clean `NotFound` is absence** (the one case in which
/// a credential may be generated): a dangling or foreign link, a directory, a device or any other
/// error fails the stage instead, so that "never regenerate" cannot be bypassed by a path that
/// merely looks missing. The message names the file, never content.
fn present(p: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_file() => Ok(true),
        Ok(_) => Err(InstallError::internal(format!(
            "{} is not a regular file; the installer will not replace it or generate a new credential in its place",
            p.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(InstallError::internal(format!(
            "cannot examine {} ({}); refusing to generate a credential in its place",
            p.display(),
            e.kind()
        ))),
    }
}

/// A new backup key is refused while a repository may exist: a key that does not open it locks
/// the host out of its own backups. `drive-token.cred` or a `keys.json` of any desktop is the sign
/// (docs/architecture.md 5.7).
fn refuse_new_backup_key_if_a_repository_may_exist(ctx: &Ctx<'_>) -> Result<()> {
    let remedy = "restore backup-key.cred from a copy, or install on a fresh server and restore with the recovery key; the installer never makes a new backup key while a Drive repository may exist, because it could not open it";
    for f in ["drive-token.cred", "drive-token.cred.old"] {
        if std::fs::symlink_metadata(ctx.paths.at(&format!("{}/{f}", paths::CREDS_DIR))).is_ok() {
            return Err(InstallError::internal(format!(
                "backup-key.cred is missing but {f} exists, so a backup repository may exist: {remedy}"
            )));
        }
    }
    let dir = ctx.paths.at("/var/lib/hx/backup");
    match std::fs::read_dir(&dir) {
        Ok(rd) => {
            for e in rd {
                let e = e.map_err(|e| {
                    InstallError::internal(format!(
                        "cannot read /var/lib/hx/backup ({}); refusing to make a new backup key",
                        e.kind()
                    ))
                })?;
                if std::fs::symlink_metadata(e.path().join("keys.json")).is_ok() {
                    return Err(InstallError::internal(format!(
                        "backup-key.cred is missing but a repository record (keys.json) exists: {remedy}"
                    )));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(InstallError::internal(format!(
            "cannot read /var/lib/hx/backup ({}); refusing to make a new backup key",
            e.kind()
        ))),
    }
}

/// Seals `plain` as the credential `name`.
fn seal(ctx: &mut Ctx<'_>, name: &str, plain: &[u8]) -> Result<()> {
    let fin = ctx.paths.at(&cred_abs(name));
    let tmp = ctx.paths.at(&format!("{}.tmp", cred_abs(name)));
    remove_file(&tmp)?;
    ensure_dir(&ctx.paths.at(paths::CREDS_DIR), 0o700)?;
    let call = Call::owned(
        Tool::SystemdCreds,
        vec![
            "encrypt".into(),
            format!("--name={name}"),
            "-".into(),
            tmp.to_string_lossy().into_owned(),
        ],
    )
    .with_stdin(Zeroizing::new(plain.to_vec()));
    if let Err(e) = ctx.run_ok(call) {
        let _ = remove_file(&tmp);
        return Err(e);
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::File::open(&tmp)?.sync_all()?;
    // The flag is on disk BEFORE the new credential is in place, so a crash at any later point
    // can never leave a new credential while a running privd is not due for a restart.
    ctx.state.privd_restart_needed = true;
    ctx.save_state()?;
    std::fs::rename(&tmp, &fin)?;
    // The rename is durable only once the directory is (a crash must not forget a credential that
    // a later step already depends on).
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(ctx.paths.at(paths::CREDS_DIR))?
            .sync_all()?;
    }
    ctx.state.created_file(&cred_abs(name));
    Ok(())
}

/// Decrypts the credential `name`. The result is wiped on drop.
fn unseal(ctx: &mut Ctx<'_>, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let path = ctx.paths.arg(&cred_abs(name));
    let out = ctx.run_ok(Call::owned(
        Tool::SystemdCreds,
        vec!["decrypt".into(), format!("--name={name}"), path, "-".into()],
    ))?;
    Ok(Zeroizing::new(out.stdout.to_vec()))
}

/// base64url without padding (RFC 4648 section 5) of `bytes`, in a zeroizing buffer.
fn base64url(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len().div_ceil(3) * 4));
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
    out
}

/// The backup key as the installer makes it: 43 base64url characters (32 bytes, no padding).
fn is_backup_key_text(v: &[u8]) -> bool {
    v.len() == 43
        && v.iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

fn is_private_file(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .is_ok_and(|m| m.file_type().is_file() && m.permissions().mode() & 0o077 == 0)
}

fn random32() -> Result<Zeroizing<[u8; LEN]>> {
    let mut b = Zeroizing::new([0u8; LEN]);
    rustix::rand::getrandom(&mut *b, rustix::rand::GetRandomFlags::empty())
        .map_err(|e| InstallError::internal(format!("no randomness: {e}")))?;
    Ok(b)
}

/// Overwrites a file with zeros, syncs and removes it.
pub fn wipe_file(p: &Path) -> std::io::Result<()> {
    let len = std::fs::metadata(p)?.len();
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(p)?;
        let zeros = vec![0u8; usize::try_from(len).unwrap_or(0)];
        f.write_all(&zeros)?;
        f.sync_all()?;
    }
    std::fs::remove_file(p)
}

/// The recipient key's public half, 64 hex, and its id, from the 32 secret bytes.
fn recipient_public(raw: &[u8]) -> Result<(String, u32)> {
    let sk = hx_crypto::sealed::RecipientSecretKey::from_bytes(raw)
        .map_err(|_| InstallError::internal("the sealed privd-recipient key is not valid"))?;
    let pk = sk.public_key();
    Ok((crate::cli::text::hex(pk.as_bytes()), pk.key_id()))
}

/// Done-check: all four credentials are there (0600) and what they should be.
pub fn check(ctx: &mut Ctx<'_>) -> Result<bool> {
    if ctx.paths.at(paths::PEPPER_KEY).exists() {
        return Ok(false);
    }
    for n in CREDENTIALS {
        if !is_private_file(&ctx.paths.at(&cred_abs(n))) {
            return Ok(false);
        }
        let Ok(v) = unseal(ctx, n) else {
            return Ok(false);
        };
        let good = match n {
            "backup-key" => is_backup_key_text(&v),
            _ => v.len() == LEN,
        };
        if !good {
            return Ok(false);
        }
        if n == "privd-recipient" {
            match recipient_public(&v) {
                Ok((hex, id))
                    if hex == ctx.state.recipient_public_key
                        && id == ctx.state.recipient_key_id => {}
                _ => return Ok(false),
            }
        }
    }
    Ok(!ctx.state.server_public_key.is_empty())
}

/// The four credentials, in the order the stage makes them.
pub const CREDENTIALS: [&str; 4] = ["pepper", "identity", "backup-key", "privd-recipient"];

fn restart_privd_and_wait(ctx: &mut Ctx<'_>) -> Result<()> {
    ctx.run_ok(Call::new(Tool::Systemctl, &["restart", "hx-privd.service"]).timeout_secs(120))?;
    let mut last = InstallError::unavailable("hx-privd did not answer");
    for _ in 0..60 {
        match ctx.daemons.hello() {
            Ok(_) => return Ok(()),
            Err(e) => last = e,
        }
        ctx.probe.sleep(std::time::Duration::from_millis(500));
    }
    Err(last)
}

fn migrate_pepper(ctx: &mut Ctx<'_>, key_path: &Path) -> Result<()> {
    let key = {
        let b = std::fs::read(key_path)?;
        Zeroizing::new(b)
    };
    if key.len() != LEN {
        return Err(InstallError::internal(
            "the old pepper.key is not 32 bytes; refusing to migrate it",
        ));
    }
    let mac1 = ctx
        .daemons
        .pepper_enrol(LockoutPurpose::Pin, &CHECK_INPUT)?;
    seal(ctx, "pepper", &key)?;
    let after = restart_privd_and_wait(ctx)
        .and_then(|()| ctx.daemons.pepper_enrol(LockoutPurpose::Pin, &CHECK_INPUT));
    let same = after
        .as_ref()
        .is_ok_and(|m2| m2.len() == mac1.len() && bool::from(m2.ct_eq(&mac1)));
    if !same {
        let _ = remove_file(&ctx.paths.at(&cred_abs("pepper")));
        return Err(InstallError::tool(
            "the sealed pepper does not give the same MACs as pepper.key; the key was kept and the sealed copy removed",
        ));
    }
    wipe_file(key_path)?;
    Ok(())
}

/// Seals the pepper, the identity key, the backup key and privd's recipient key.
pub fn run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    let key_path = ctx.paths.at(paths::PEPPER_KEY);
    let pepper_cred = ctx.paths.at(&cred_abs("pepper"));
    match (key_path.exists(), present(&pepper_cred)?) {
        (true, false) => migrate_pepper(ctx, &key_path)?,
        (true, true) => {
            let plain = unseal(ctx, "pepper")?;
            let key = Zeroizing::new(std::fs::read(&key_path)?);
            if plain.len() == key.len() && bool::from(plain.ct_eq(&key)) {
                wipe_file(&key_path)?;
            } else {
                let stamp = (ctx.now)();
                let orphan = key_path.with_file_name(format!("pepper.key.orphaned-{stamp}"));
                std::fs::rename(&key_path, &orphan)?;
                ctx.warn(
                    "credentials",
                    "pepper.key differs from the sealed pepper; it was renamed to pepper.key.orphaned-<time> and kept",
                );
            }
        }
        (false, false) => {
            let p = random32()?;
            seal(ctx, "pepper", &*p)?;
        }
        (false, true) => {}
    }
    let identity_cred = ctx.paths.at(&cred_abs("identity"));
    let seed = if present(&identity_cred)? {
        unseal(ctx, "identity")?
    } else {
        let key = hx_crypto::IdentityKey::generate().map_err(|e| {
            InstallError::internal(format!("cannot generate the identity key: {e}"))
        })?;
        let seed = Zeroizing::new(key.seed().to_vec());
        seal(ctx, "identity", &seed)?;
        seed
    };
    let mut arr = Zeroizing::new([0u8; 32]);
    if seed.len() != 32 {
        return Err(InstallError::internal(
            "the sealed identity key is not 32 bytes",
        ));
    }
    arr.copy_from_slice(&seed);
    let key = hx_crypto::IdentityKey::from_seed(&arr)
        .map_err(|_| InstallError::internal("the sealed identity key is not valid"))?;
    ctx.state.server_public_key = crate::cli::text::hex(key.public().as_bytes());

    // The backup key (docs/ipc.md 2): base64url text, never regenerated. An existing one is only
    // checked; one that is not what it should be fails the stage and is left alone.
    if present(&ctx.paths.at(&cred_abs("backup-key")))? {
        let v = unseal(ctx, "backup-key")?;
        if !is_backup_key_text(&v) {
            return Err(InstallError::internal(
                "the sealed backup key is not 43 base64url characters; it is never regenerated, because backups made with it could not be read again",
            ));
        }
    } else {
        refuse_new_backup_key_if_a_repository_may_exist(ctx)?;
        let raw = random32()?;
        let text = base64url(&*raw);
        seal(ctx, "backup-key", &text)?;
    }

    // privd's sealing key (decision 34): the X25519 secret, 32 bytes. Its public half is kept.
    let recipient = if present(&ctx.paths.at(&cred_abs("privd-recipient")))? {
        let v = unseal(ctx, "privd-recipient")?;
        if v.len() != LEN {
            return Err(InstallError::internal(
                "the sealed privd-recipient key is not 32 bytes; it is never regenerated, because clients pin its public half",
            ));
        }
        v
    } else {
        let sk = hx_crypto::sealed::RecipientSecretKey::generate().map_err(|e| {
            InstallError::internal(format!("cannot generate the recipient key: {e}"))
        })?;
        let bytes = sk.to_bytes();
        seal(ctx, "privd-recipient", &bytes[..])?;
        Zeroizing::new(bytes.to_vec())
    };
    let (pub_hex, key_id) = recipient_public(&recipient)?;
    ctx.state.recipient_public_key = pub_hex;
    ctx.state.recipient_key_id = key_id;
    // Converge the mode of every credential, existing or new: 0600 (a credential is never
    // regenerated, but a loosened mode is put back, and the done-check requires it).
    for n in CREDENTIALS {
        let p = ctx.paths.at(&cred_abs(n));
        if p.exists() {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(Outcome::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_the_rfc_vectors_and_the_backup_key_shape() {
        // RFC 4648 section 10, in the URL-safe alphabet and without padding.
        for (plain, want) in [
            (&b""[..], ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (b"fooba", "Zm9vYmE"),
            (b"foobar", "Zm9vYmFy"),
            (&[0xfb, 0xff, 0xfe], "-__-"),
        ] {
            assert_eq!(&base64url(plain)[..], want.as_bytes());
        }
        let t = base64url(&[0xff; 32]);
        assert!(is_backup_key_text(&t), "{}", String::from_utf8_lossy(&t));
        assert_eq!(t.len(), 43);
        assert!(!is_backup_key_text(b"short"));
        assert!(!is_backup_key_text(&[b'+'; 43]));
        assert!(!is_backup_key_text(&[b'a'; 44]));
    }

    #[test]
    fn wiping_zeroes_then_removes() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("k");
        std::fs::write(&p, [7u8; 32]).unwrap();
        wipe_file(&p).unwrap();
        assert!(!p.exists());
    }
}
