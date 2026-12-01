//! `BeginSecretUpload` and `SetBackupCredentials` (docs/ipc.md 5.2, 6.14, W5c-3).
//!
//! * [`begin_secret_upload`] issues the one-time nonce a sealed secret is bound to
//!   ([`crate::privd::nonce`]).
//! * [`set_backup_credentials`] stores the Drive refresh token as the sealed credential
//!   `drive-token.cred`, in the order of the contract: the slot's nonce is **consumed first** (a
//!   sealed slot only), then the owner key, the recipient key and the key id are checked and the box
//!   is opened; the value is checked against the character rule; the desktop lock and **every
//!   desktop's job slot** are taken (a running job is `JOB_RUNNING`); the token JSON is built by
//!   hand and sealed by the sealing unit; the credential is written with the `.old` rule; the Drive
//!   helper is stopped and `DRIVE_RECONNECT` cleared; one audit line is written.
//!
//! Failure texts are fixed and carry no content. The refresh token exists only in `Zeroizing`
//! buffers: the opened (or plain) value, the hand-built JSON handed to the sealing client. It is
//! never in an error, a log line, the audit log or a progress frame.

use hx_crypto::sealed::{NONCE_LEN, SealedKind, open_secret};
use hx_ipc::privd::pb::{self, ErrorDetail, Role, SecretKind, response};
use hx_ipc::privd::{drive_token_json, is_drive_token_value};
use hx_provision::incus::Transport;
use zeroize::Zeroizing;

use crate::privd::audit::role_name;
use crate::privd::backup::creds::store_drive_token_with;
use crate::privd::backup::slot::kind_name;
use crate::privd::credseal::{self, Limits, SealError};
use crate::privd::daemon::{Ctx, Daemon, Reply};
use crate::privd::error::CmdError;
use crate::privd::log;
use crate::privd::nonce::{IssueError, NONCE_TTL_S};
use crate::privd::recipient;
use crate::privd::state::Flag;

/// The fixed text of every failure to open a sealed secret (ipc.md 5.2): which check failed is
/// not an oracle for a compromised gatewayd.
const NOT_ACCEPTED: &str = "the sealed secret was not accepted";

fn refused() -> CmdError {
    CmdError::denied(NOT_ACCEPTED)
}

fn desktop_known<T: Transport + Clone + 'static>(d: &Daemon<T>, id: &str) -> bool {
    crate::privd::is_safe_desktop_id(id) && d.read_state(|s| s.desktops.contains_key(id))
}

/// `BeginSecretUpload` (class A, both roles): a nonce for `kind` and `desktop_id`, from the
/// caller's role store, with privd's clock for the client's `not_after`. It needs no owner key and
/// no recipient key, and never logs the nonce.
pub fn begin_secret_upload<T: Transport + Clone + 'static>(
    d: &Daemon<T>,
    ctx: &Ctx,
    r: pb::BeginSecretUploadRequest,
) -> Result<Reply, CmdError> {
    // The nonce for RECOVERY_KEY comes with 2C; any other kind was refused at decode.
    if !matches!(
        SecretKind::try_from(r.kind),
        Ok(SecretKind::DriveToken | SecretKind::RecoveryAck)
    ) {
        return Err(CmdError::invalid("begin_secret_upload.kind"));
    }
    if !desktop_known(d, &r.desktop_id) {
        return Err(CmdError::not_found("unknown desktop"));
    }
    match d.nonces.issue(ctx.role, r.kind, &r.desktop_id) {
        Ok(nonce) => Ok(response::Result::BeginSecretUpload(
            pb::BeginSecretUploadResult {
                upload_nonce: nonce.to_vec().into(),
                expires_in_s: NONCE_TTL_S,
                server_time_unix: d.now(),
            },
        )),
        Err(IssueError::Full { retry_after_ms }) => Err(CmdError::exhausted(
            "too many upload nonces are outstanding; use one or wait for the oldest to expire",
            retry_after_ms,
        )),
        Err(IssueError::NoRole) => Err(CmdError::denied("no role")),
        Err(IssueError::Random) => Err(CmdError::internal("no randomness")),
    }
}

/// Opens a sealed slot of `kind` (a `DRIVE_TOKEN`, ipc.md 5.2, 6.14 step 1; a `RECOVERY_ACK`,
/// `ConfirmRecoveryKey`). The nonce is looked up and removed **first**; every later failure of
/// nonce, key id and open is the one `PERMISSION_DENIED`.
pub(crate) fn open_sealed<T: Transport + Clone + 'static>(
    d: &Daemon<T>,
    ctx: &Ctx,
    desktop: &str,
    slot: &pb::SecretSlot,
    sealed: &[u8],
    kind: SealedKind,
) -> Result<Zeroizing<Vec<u8>>, CmdError> {
    if !d
        .nonces
        .take(ctx.role, slot.kind, desktop, &slot.upload_nonce)
    {
        return Err(refused());
    }
    let owner = recipient::read_owner_key(&d.store.path("owner-key"))
        .key()
        .ok_or_else(|| {
            CmdError::precondition(
                ErrorDetail::OwnerKeyNotEnrolled,
                "no owner key is enrolled; enrol one (hx-agent owner enrol) or set the token on the server (hx-agent backup drive-token)",
            )
        })?;
    let secret_key = d.recipient.secret().ok_or_else(|| {
        CmdError::precondition(
            ErrorDetail::BackupNotConfigured,
            "sealed secrets are not set up on this server (the installer must run again)",
        )
    })?;
    if slot.signer_key_id != owner.key_id() {
        return Err(refused());
    }
    let nonce: [u8; NONCE_LEN] = slot.upload_nonce[..].try_into().map_err(|_| refused())?;
    open_secret(secret_key, &owner, desktop, kind, &nonce, sealed, d.now()).map_err(|_| refused())
}

fn job_running<T: Transport + Clone + 'static>(d: &Daemon<T>, busy: &str) -> CmdError {
    let msg = match d.backups().current(busy) {
        Some(s) => format!(
            "a {} job is running; try again when the job ends (nothing is queued)",
            kind_name(s.kind)
        ),
        None => "a backup job or an admission is in progress; try again when it ends (nothing is queued)".to_string(),
    };
    let mut e = CmdError::exhausted(msg, 0).with_detail(ErrorDetail::JobRunning);
    e.retryable = true;
    e
}

/// `SetBackupCredentials` (class A; sealed from either role, plain from Admin only).
pub async fn set_backup_credentials<T: Transport + Clone + 'static>(
    d: &Daemon<T>,
    ctx: &mut Ctx,
    r: pb::SetBackupCredentialsRequest,
) -> Result<Reply, CmdError> {
    let desktop = r.desktop_id;
    if !desktop_known(d, &desktop) {
        return Err(CmdError::not_found("unknown desktop"));
    }
    let slot = match ctx.slots.as_slice() {
        [s] if s.slot == 0 && s.kind == SecretKind::DriveToken as i32 => s.clone(),
        _ => {
            return Err(CmdError::invalid(
                "set_backup_credentials: slot 0 must be the only slot and a DRIVE_TOKEN",
            ));
        }
    };
    // Defence in depth: `gateway_denied` refuses this before the command runs.
    if !slot.sealed && ctx.role != Role::Admin {
        return Err(CmdError::denied(
            "set_backup_credentials: a plain DRIVE_TOKEN is Admin only",
        ));
    }
    let given = ctx
        .take_secret(0)
        .ok_or_else(|| CmdError::invalid("set_backup_credentials: the secret is missing"))?;

    // Step 1: the value. A sealed box spends its nonce here, before any key check. The sender is
    // authenticated by the time the value is checked (or is Admin), so a bad value is the
    // caller's mistake, `INVALID_ARGUMENT` for both forms.
    let bad_value = || {
        CmdError::invalid(
            "set_backup_credentials: the token must be 16 to 1024 characters of A-Z a-z 0-9 . _ ~ / + = -",
        )
    };
    let (json, at) = if slot.sealed {
        let value = open_sealed(
            d,
            ctx,
            &desktop,
            &slot,
            given.expose(),
            SealedKind::DriveToken,
        )?;
        drop(given);
        if !is_drive_token_value(&value) {
            return Err(bad_value());
        }
        drive_token_json(&value)
    } else {
        if !is_drive_token_value(given.expose()) {
            return Err(bad_value());
        }
        let built = drive_token_json(given.expose());
        drop(given);
        built
    };

    // Step 2: the desktop's lock, then every desktop's job slot. Nothing is written if a job runs.
    let _lock = d.lock_desktop(ctx, &desktop, true).await?;
    let slots = d
        .backups()
        .take_all_slots()
        .map_err(|busy| job_running(d, &busy))?;
    // A deadline or cancel that comes before step 3 refuses the request; from here the command
    // runs to its end.
    ctx.check_cancelled()?;

    // Step 3: seal, then write with the `.old` rule.
    let sealed = credseal::seal(d.cfg.credseal_socket.clone(), json, at, Limits::PRODUCTION)
        .await
        .map_err(|e| match e {
            SealError::NotInstalled => CmdError::precondition(
                ErrorDetail::BackupNotConfigured,
                "the sealing unit is not set up on this server (the installer must run again)",
            ),
            SealError::Unavailable(why) => {
                log::warn(&format!("set_backup_credentials: {why}"));
                let mut e = CmdError::unavailable("the sealing unit did not seal the token");
                e.retry_after_ms = 5_000;
                e
            }
        })?;
    let cred = d.cfg.creds_dir.join("drive-token.cred");
    let fault = d.dir_sync_fault();
    let stored = store_drive_token_with(&cred, &sealed, &|dir| {
        if fault {
            return Err(std::io::Error::other("injected directory sync failure"));
        }
        std::fs::File::open(dir)?.sync_all()
    })
    .map_err(|e| {
        log::error(&format!(
            "set_backup_credentials: cannot write the credential: {}",
            e.kind()
        ));
        CmdError::internal("the sealed credential could not be written")
    })?;
    // The `rename` has succeeded: the new credential is the credential. A directory sync that
    // failed after it is a warning, and steps 4 and 5 still run (ipc.md 2.2).
    if let Some(kind) = stored.dir_sync_error {
        log::warn(&format!(
            "set_backup_credentials: the directory sync after the rename failed: {kind}"
        ));
    }
    let replaced = stored.replaced;
    drop(sealed);

    // Step 4: make the running state follow. A failed stop is not an error for this command, but
    // `stop_drive_helper` then marks the helper stale: no job is served by it (decision 52).
    if let Err(why) = d.backups().stop_drive_helper().await {
        log::warn(&format!(
            "set_backup_credentials: cannot stop the Drive helper: {why}"
        ));
    }
    if d.flags_for(&desktop).contains(&Flag::DriveReconnect) {
        d.set_flag(None, Flag::DriveReconnect, false);
        d.audit_notice("needs_attention=DRIVE_RECONNECT cleared (a new drive token was stored)");
    }
    drop(slots);

    // Step 5: the audit line, never the value, the nonce or the box.
    d.audit_notice(&format!(
        "drive token replaced by {} ({})",
        role_name(ctx.role),
        if slot.sealed { "sealed" } else { "plain" }
    ));
    Ok(response::Result::SetBackupCredentials(
        pb::SetBackupCredentialsResult { replaced },
    ))
}
