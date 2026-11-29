//! Validation rules of `docs/ipc.md` sections 4, 5.2 and 6 that depend only on the message.
//!
//! What this checks: structure ("exactly one variant"), string and byte lengths, enum values the
//! receiver knows, fixed-size fields, the syntax of ids, names and versions, and the secret slot
//! layout of each command. What it does not check, because it needs privd's state: roles,
//! phase, rate limits, host-dependent bounds, uniqueness of `request_id` on a connection.
//!
//! Errors name the offending field and never include its value.

use std::net::{IpAddr, Ipv4Addr};

use super::commands::{
    is_valid_desktop_id, is_valid_snapshot_name, is_valid_update_version, is_valid_username_syntax,
};
use super::pb::{self, SecretKind, request::Command};
use super::{
    DRIVE_TOKEN_MAX_LEN, DRIVE_TOKEN_MIN_LEN, JOB_ID_LEN, MAC_LEN, MAX_BACKUP_TEXT_LEN,
    MAX_ERROR_MESSAGE_LEN, MAX_LAST_JOBS, MAX_LIST_BACKUPS, MAX_PASSWORD_BYTES,
    MAX_PROGRESS_STEP_LEN, MAX_REMOVE_KEY_IDS, MAX_SECRET_BYTES, MAX_SECRET_SLOTS,
    MAX_SOFTWARE_LEN, MAX_UNINSTALL_ITEMS, MAX_UNINSTALL_TEXT_LEN, MAX_WATCH_S, RECOVERY_BOX_LEN,
    RUSTIC_KEY_ID_LEN, SEALED_OVERHEAD, SEALED_RECOVERY_ACK_LEN, SEALED_RECOVERY_KEY_LEN,
    SNAPSHOT_ID_LEN, Side, UPLOAD_NONCE_LEN, X25519_KEY_LEN,
};
use crate::error::FrameError;
use crate::secret::Secret;

type Check = Result<(), FrameError>;

fn invalid(what: &'static str) -> Check {
    Err(FrameError::Invalid(what))
}

fn require(cond: bool, what: &'static str) -> Check {
    if cond { Ok(()) } else { invalid(what) }
}

/// `v` must be a defined, non-zero value of enum `E`.
fn known<E: TryFrom<i32>>(v: i32, what: &'static str) -> Check {
    require(v != 0 && E::try_from(v).is_ok(), what)
}

/// `v` must be zero or a defined value of enum `E`.
fn known_or_unset<E: TryFrom<i32>>(v: i32, what: &'static str) -> Check {
    require(v == 0 || E::try_from(v).is_ok(), what)
}

/// Checks one decoded kind-1 frame that is about to be accepted by, or sent to, `to`.
pub fn validate_frame(frame: &pb::Frame, to: Side) -> Check {
    use pb::frame::Frame as F;
    let Some(variant) = &frame.frame else {
        return invalid("frame: no variant set");
    };
    let towards_server = matches!(
        variant,
        F::Hello(_) | F::Request(_) | F::Cancel(_) | F::Ping(_) | F::Pong(_)
    );
    let towards_client = matches!(
        variant,
        F::HelloAck(_) | F::Progress(_) | F::Response(_) | F::Ping(_) | F::Pong(_)
    );
    let allowed = match to {
        Side::Server => towards_server,
        Side::Client => towards_client,
    };
    require(allowed, "frame: variant not valid in this direction")?;
    match variant {
        F::Hello(h) => require(h.software.len() <= MAX_SOFTWARE_LEN, "hello.software"),
        F::HelloAck(a) => {
            require(
                a.privd_version.len() <= MAX_SOFTWARE_LEN,
                "hello_ack.privd_version",
            )?;
            known_or_unset::<pb::Phase>(a.phase, "hello_ack.phase")?;
            known_or_unset::<pb::Role>(a.role, "hello_ack.role")
        }
        F::Request(r) => validate_request(r),
        F::Cancel(_) | F::Ping(_) | F::Pong(_) => Ok(()),
        F::Progress(p) => {
            require(p.step.len() <= MAX_PROGRESS_STEP_LEN, "progress.step")?;
            require(p.percent <= 100 || p.percent == 255, "progress.percent")?;
            known_or_unset::<pb::ProgressStage>(p.stage, "progress.stage")
        }
        F::Response(r) => validate_response(r),
    }
}

fn validate_response(r: &pb::Response) -> Check {
    use pb::response::Result as R;
    match &r.result {
        None => invalid("response: no result set"),
        Some(R::Error(e)) => {
            known::<pb::ErrorCode>(e.code, "error.code")?;
            known_or_unset::<pb::ErrorDetail>(e.detail, "error.detail")?;
            require(e.message.len() <= MAX_ERROR_MESSAGE_LEN, "error.message")?;
            match e.stage {
                Some(s) => known::<pb::ProgressStage>(s, "error.stage"),
                None => Ok(()),
            }
        }
        Some(R::Uninstall(u)) => {
            for (list, what) in [
                (&u.removed, "uninstall.removed"),
                (&u.kept, "uninstall.kept"),
                (&u.warnings, "uninstall.warnings"),
            ] {
                require(
                    list.len() <= MAX_UNINSTALL_ITEMS
                        && list.iter().all(|t| t.len() <= MAX_UNINSTALL_TEXT_LEN),
                    what,
                )?;
            }
            Ok(())
        }
        Some(R::BeginSecretUpload(r)) => require(
            r.upload_nonce.len() == UPLOAD_NONCE_LEN && r.server_time_unix != 0,
            "begin_secret_upload",
        ),
        Some(R::GenerateRecoveryKey(r)) => {
            require(r.job_id.len() == JOB_ID_LEN, "generate_recovery_key.job_id")?;
            require(
                matches!(
                    pb::BackupJobKind::try_from(r.kind),
                    Ok(pb::BackupJobKind::Init | pb::BackupJobKind::Keys)
                ),
                "generate_recovery_key.kind",
            )
        }
        Some(R::GetRecoveryKeyBox(r)) => {
            require(
                r.rustic_key_id.len() == RUSTIC_KEY_ID_LEN,
                "get_recovery_key_box.rustic_key_id",
            )?;
            require(
                r.sealed.len() == RECOVERY_BOX_LEN,
                "get_recovery_key_box.sealed",
            )
        }
        Some(R::BackupRun(r)) => require(r.job_id.len() == JOB_ID_LEN, "backup_run.job_id"),
        Some(R::VerifyBackup(r)) => require(r.job_id.len() == JOB_ID_LEN, "verify_backup.job_id"),
        Some(R::PruneBackups(r)) => require(r.job_id.len() == JOB_ID_LEN, "prune_backups.job_id"),
        Some(R::RestoreStart(r)) => require(r.job_id.len() == JOB_ID_LEN, "restore_start.job_id"),
        Some(R::BackupCancel(r)) => {
            require(
                r.job_id.is_empty() || r.job_id.len() == JOB_ID_LEN,
                "backup_cancel.job_id",
            )?;
            known_or_unset::<pb::BackupJobKind>(r.kind, "backup_cancel.kind")
        }
        Some(R::BackupStatus(r)) => validate_backup_status(r),
        Some(R::ListBackups(r)) => {
            require(
                r.entries.len() <= MAX_LIST_BACKUPS as usize,
                "list_backups.entries",
            )?;
            for e in &r.entries {
                require(
                    e.snapshot_id.len() == SNAPSHOT_ID_LEN && e.job_id.len() == JOB_ID_LEN,
                    "list_backups.entries.id",
                )?;
            }
            Ok(())
        }
        Some(R::RestoreStatus(r)) => {
            known_or_unset::<pb::RestoreState>(r.state, "restore_status.state")?;
            for j in r.current.iter().chain(r.last.iter()) {
                validate_backup_job(j)?;
            }
            validate_recovery(r.recovery.as_ref())?;
            if let Some(k) = &r.kept {
                require(
                    k.snapshot_id.len() == SNAPSHOT_ID_LEN && k.job_id.len() == JOB_ID_LEN,
                    "restore_status.kept",
                )?;
                require(
                    k.target
                        .as_ref()
                        .is_none_or(|t| t.len() <= MAX_BACKUP_TEXT_LEN),
                    "restore_status.kept.target",
                )?;
            }
            Ok(())
        }
        Some(_) => Ok(()),
    }
}

fn validate_backup_status(r: &pb::BackupStatusResult) -> Check {
    require(r.last.len() <= MAX_LAST_JOBS, "backup_status.last")?;
    for j in r.current.iter().chain(r.last.iter()) {
        validate_backup_job(j)?;
    }
    validate_recovery(r.recovery.as_ref())?;
    known_or_unset::<pb::BackoffReason>(r.backoff_reason, "backup_status.backoff_reason")?;
    require(
        r.last_verified_read_data_percent <= 100,
        "backup_status.last_verified_read_data_percent",
    )
}

fn validate_recovery(r: Option<&pb::BackupRecovery>) -> Check {
    require(
        r.is_none_or(|r| {
            r.reason
                .as_ref()
                .is_none_or(|t| t.len() <= MAX_BACKUP_TEXT_LEN)
        }),
        "backup_recovery.reason",
    )
}

fn validate_backup_job(j: &pb::BackupJob) -> Check {
    require(j.job_id.len() == JOB_ID_LEN, "backup_job.job_id")?;
    known_or_unset::<pb::BackupJobKind>(j.kind, "backup_job.kind")?;
    known_or_unset::<pb::BackupJobState>(j.state, "backup_job.state")?;
    if let Some(p) = &j.progress {
        require(
            p.step.len() <= MAX_PROGRESS_STEP_LEN,
            "backup_job.progress.step",
        )?;
        require(
            p.percent <= 100 || p.percent == 255,
            "backup_job.progress.percent",
        )?;
    }
    if let Some(o) = &j.outcome {
        require(
            o.snapshot_id.is_empty() || o.snapshot_id.len() == SNAPSHOT_ID_LEN,
            "backup_outcome.snapshot_id",
        )?;
        known_or_unset::<pb::BackupFailure>(o.failure, "backup_outcome.failure")?;
        known_or_unset::<pb::BackupErrorClass>(o.repo_class, "backup_outcome.repo_class")?;
        known_or_unset::<pb::BackupWorkerError>(o.worker_error, "backup_outcome.worker_error")?;
    }
    Ok(())
}

/// The desktop id carried by a command, if it has one.
fn desktop_id(cmd: &Command) -> Option<&str> {
    Some(match cmd {
        Command::CreateDesktop(r) => &r.desktop_id,
        Command::GetDesktop(r) => &r.desktop_id,
        Command::StartDesktop(r) => &r.desktop_id,
        Command::StopDesktop(r) => &r.desktop_id,
        Command::RestartDesktop(r) => &r.desktop_id,
        Command::SetLimits(r) => &r.desktop_id,
        Command::SetUserPassword(r) => &r.desktop_id,
        Command::EnableDocker(r) => &r.desktop_id,
        Command::DisableDocker(r) => &r.desktop_id,
        Command::CreateSnapshot(r) => &r.desktop_id,
        Command::ListSnapshots(r) => &r.desktop_id,
        Command::DeleteSnapshot(r) => &r.desktop_id,
        Command::ProvisionSessionLink(r) => &r.desktop_id,
        Command::InstallSession(r) => &r.desktop_id,
        Command::RestartSession(r) => &r.desktop_id,
        Command::DestroyDesktop(r) => &r.desktop_id,
        Command::BeginSecretUpload(r) => &r.desktop_id,
        Command::SetBackupCredentials(r) => &r.desktop_id,
        Command::GenerateRecoveryKey(r) => &r.desktop_id,
        Command::GetRecoveryKeyBox(r) => &r.desktop_id,
        Command::ConfirmRecoveryKey(r) => &r.desktop_id,
        Command::BackupRun(r) => &r.desktop_id,
        Command::BackupCancel(r) => &r.desktop_id,
        Command::BackupStatus(r) => &r.desktop_id,
        Command::ListBackups(r) => &r.desktop_id,
        Command::VerifyBackup(r) => &r.desktop_id,
        Command::PruneBackups(r) => &r.desktop_id,
        Command::RestoreStart(r) => &r.desktop_id,
        Command::RestoreStatus(r) => &r.desktop_id,
        Command::DiscardRestore(r) => &r.desktop_id,
        Command::SetClientPresence(r) => &r.desktop_id,
        _ => return None,
    })
}

/// Checks a `Request`: non-zero id, one command, argument syntax, and the secret slot layout.
pub fn validate_request(req: &pb::Request) -> Check {
    require(req.request_id != 0, "request.request_id")?;
    let Some(cmd) = &req.command else {
        return invalid("request: no command set");
    };
    if let Some(id) = desktop_id(cmd) {
        require(is_valid_desktop_id(id), "desktop_id")?;
    }
    validate_arguments(cmd)?;
    validate_slots(&req.secret_slots, cmd)
}

fn validate_arguments(cmd: &Command) -> Check {
    match cmd {
        Command::BeginSetup(r) => require(
            r.expires_in_s == 0 || (60..=86_400).contains(&r.expires_in_s),
            "begin_setup.expires_in_s",
        ),
        Command::ExtendSetup(r) => require(
            (60..=86_400).contains(&r.extend_by_s),
            "extend_setup.extend_by_s",
        ),
        Command::SetupHost(r) => validate_setup_host(r),
        Command::CreateDesktop(r) => validate_create_desktop(r),
        Command::SetLimits(r) => {
            let l = r.limits.as_ref();
            require(
                l.is_some_and(|l| l.cpu != 0 && l.memory_mib != 0 && l.disk_gib != 0),
                "set_limits.limits",
            )
        }
        Command::EnableDocker(r) => {
            require(
                r.acknowledged_isolation_warning,
                "enable_docker.acknowledged_isolation_warning",
            )?;
            known_or_unset::<pb::DockerMode>(r.mode, "enable_docker.mode")
        }
        Command::DeleteSnapshot(r) => {
            require(is_valid_snapshot_name(&r.name), "delete_snapshot.name")
        }
        Command::ApplyUpdate(r) => {
            require(is_valid_update_version(&r.version), "apply_update.version")
        }
        Command::DestroyDesktop(r) => require(r.confirm_destroy, "destroy_desktop.confirm_destroy"),
        Command::Uninstall(r) => require(
            r.keep_desktop || r.confirm_destroy,
            "uninstall.confirm_destroy",
        ),
        Command::ResetLockout(r) => known::<pb::LockoutPurpose>(r.purpose, "reset_lockout.purpose"),
        Command::EnrolOwnerKey(r) => require(
            r.public_key.len() == X25519_KEY_LEN,
            "enrol_owner_key.public_key",
        ),
        Command::PepperVerify(r) => {
            known::<pb::LockoutPurpose>(r.purpose, "pepper_verify.purpose")?;
            require(
                r.expected_verifier.len() == MAC_LEN,
                "pepper_verify.expected_verifier",
            )
        }
        Command::PepperEnrol(r) => known::<pb::LockoutPurpose>(r.purpose, "pepper_enrol.purpose"),
        Command::RecordEvent(r) => {
            known::<pb::AuditEvent>(r.event, "record_event.event")?;
            require(r.label.len() <= 64, "record_event.label")?;
            require(
                r.device_id.as_ref().is_none_or(|d| d.len() == 16),
                "record_event.device_id",
            )
        }
        // The nonce for RECOVERY_KEY is added with 2C (docs/ipc.md section 6.14).
        Command::BeginSecretUpload(r) => require(
            matches!(
                SecretKind::try_from(r.kind),
                Ok(SecretKind::DriveToken | SecretKind::RecoveryAck)
            ),
            "begin_secret_upload.kind",
        ),
        Command::ConfirmRecoveryKey(r) => {
            require(r.job_id.len() == JOB_ID_LEN, "confirm_recovery_key.job_id")?;
            require(
                r.rustic_key_id.len() == RUSTIC_KEY_ID_LEN,
                "confirm_recovery_key.rustic_key_id",
            )
        }
        Command::GenerateRecoveryKey(r) => {
            require(
                r.recipient_public_key
                    .as_ref()
                    .is_none_or(|k| k.len() == X25519_KEY_LEN),
                "generate_recovery_key.recipient_public_key",
            )?;
            require(
                r.remove_key_ids.len() <= MAX_REMOVE_KEY_IDS
                    && r.remove_key_ids
                        .iter()
                        .all(|k| k.len() == RUSTIC_KEY_ID_LEN),
                "generate_recovery_key.remove_key_ids",
            )?;
            // docs/ipc.md section 28 forbids duplicate ids in a KEYS job's removal list.
            require(
                r.remove_key_ids
                    .iter()
                    .enumerate()
                    .all(|(i, k)| !r.remove_key_ids[..i].contains(k)),
                "generate_recovery_key.remove_key_ids: duplicate",
            )
        }
        Command::GetRecoveryKeyBox(r) => {
            require(r.job_id.len() == JOB_ID_LEN, "get_recovery_key_box.job_id")
        }
        Command::BackupCancel(r) => require(
            r.job_id.is_empty() || r.job_id.len() == JOB_ID_LEN,
            "backup_cancel.job_id",
        ),
        Command::BackupStatus(r) => {
            require(
                r.job_id.is_empty() || r.job_id.len() == JOB_ID_LEN,
                "backup_status.job_id",
            )?;
            require(r.watch_s <= MAX_WATCH_S, "backup_status.watch_s")
        }
        Command::RestoreStatus(r) => {
            require(
                r.job_id.is_empty() || r.job_id.len() == JOB_ID_LEN,
                "restore_status.job_id",
            )?;
            require(r.watch_s <= MAX_WATCH_S, "restore_status.watch_s")
        }
        Command::ListBackups(r) => require(r.limit <= MAX_LIST_BACKUPS, "list_backups.limit"),
        Command::VerifyBackup(r) => require(
            r.read_data_percent <= 100,
            "verify_backup.read_data_percent",
        ),
        Command::PruneBackups(r) => {
            known::<pb::RetentionPreset>(r.retention, "prune_backups.retention")
        }
        Command::RestoreStart(r) => require(
            r.snapshot_id.len() == SNAPSHOT_ID_LEN,
            "restore_start.snapshot_id",
        ),
        _ => Ok(()),
    }
}

/// An absolute path under `/dev/` with no empty, `.` or `..` component, no trailing slash and
/// no NUL (privd still opens it with the checks of section 6.4; this keeps traversal text out).
pub fn is_normalized_dev_path(p: &str) -> bool {
    let Some(rest) = p.strip_prefix("/dev/") else {
        return false;
    };
    p.len() <= 255
        && !p.bytes().any(|b| b == 0)
        && !rest.is_empty()
        && rest
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// RFC 1918 space, the private ranges section 6.4 requires for `ipv4`.
fn is_private_v4(a: Ipv4Addr) -> bool {
    a.is_private()
}

fn validate_setup_host(r: &pb::SetupHostRequest) -> Check {
    require(
        r.pool_size_gib == 0 || (12..=200).contains(&r.pool_size_gib),
        "setup_host.pool_size_gib",
    )?;
    if let Some(dev) = &r.pool_device {
        require(is_normalized_dev_path(dev), "setup_host.pool_device")?;
    }
    if let Some(list) = &r.extra_host_addresses {
        require(
            list.addresses.len() <= 16
                && list.addresses.iter().all(|a| a.parse::<IpAddr>().is_ok()),
            "setup_host.extra_host_addresses",
        )?;
    }
    if let Some(v4) = &r.ipv4 {
        let ok = v4 == "auto"
            || v4.split_once('/').is_some_and(|(a, n)| {
                a.parse::<Ipv4Addr>().is_ok_and(is_private_v4)
                    && n.len() <= 2
                    && n.parse::<u8>().is_ok_and(|n| (16..=29).contains(&n))
            });
        require(ok, "setup_host.ipv4")?;
    }
    Ok(())
}

fn validate_create_desktop(r: &pb::CreateDesktopRequest) -> Check {
    known::<pb::Distro>(r.distro, "create_desktop.distro")?;
    known::<pb::DesktopKind>(r.desktop, "create_desktop.desktop")?;
    known::<pb::Preset>(r.preset, "create_desktop.preset")?;
    require(
        is_valid_username_syntax(&r.username),
        "create_desktop.username",
    )?;
    known_or_unset::<pb::ImageMode>(r.image_mode, "create_desktop.image_mode")?;
    require(
        !r.docker || r.docker_isolation_acknowledged,
        "create_desktop.docker_isolation_acknowledged",
    )?;
    if let Some(f) = &r.image_file {
        require(
            super::commands::is_valid_image_file_name(f),
            "create_desktop.image_file",
        )?;
    }
    Ok(())
}

/// Secret kinds each command expects, by slot position, and how many are required.
fn expected_slots(cmd: &Command) -> (&'static [SecretKind], usize) {
    match cmd {
        Command::CreateDesktop(_) => (&[SecretKind::UserPassword], 1),
        Command::SetUserPassword(_) => {
            (&[SecretKind::UserPassword, SecretKind::CurrentPassword], 1)
        }
        Command::PepperVerify(_) | Command::PepperEnrol(_) => (&[SecretKind::MacInput], 1),
        // One slot, sealed or (Admin only, decided by privd) plain; the withdrawn BACKUP_KEY has
        // no command, and RECOVERY_KEY none before 2C.
        Command::SetBackupCredentials(_) => (&[SecretKind::DriveToken], 1),
        // The owner's acknowledgement: one sealed RECOVERY_ACK (decision 46).
        Command::ConfirmRecoveryKey(_) => (&[SecretKind::RecoveryAck], 1),
        _ => (&[], 0),
    }
}

fn validate_slots(slots: &[pb::SecretSlot], cmd: &Command) -> Check {
    let (kinds, min) = expected_slots(cmd);
    // A secret of the wrong kind, or outside a declared slot, is INVALID_ARGUMENT (section 7, rule 9).
    require(slots.len() <= MAX_SECRET_SLOTS, "secret_slots: too many")?;
    require(
        slots.len() >= min && slots.len() <= kinds.len(),
        "secret_slots: count does not match the command",
    )?;
    for (i, s) in slots.iter().enumerate() {
        require(
            s.slot as usize == i,
            "secret_slots: slot numbers must be 0, 1, ...",
        )?;
        require(
            SecretKind::try_from(s.kind).ok() == Some(kinds[i]),
            "secret_slots: wrong kind for this slot",
        )?;
        validate_slot(s)?;
    }
    Ok(())
}

/// Structural rules of one declared slot (section 5.2 table): which kinds may be sealed, length
/// bounds, and the nonce.
fn validate_slot(s: &pb::SecretSlot) -> Check {
    let kind =
        SecretKind::try_from(s.kind).map_err(|_| FrameError::Invalid("secret_slots.kind"))?;
    let len = s.length as usize;
    require(len >= 1, "secret_slots.length")?;
    match (kind, s.sealed) {
        (SecretKind::UserPassword, false) => {
            require(len <= MAX_PASSWORD_BYTES, "secret_slots.length")?
        }
        (SecretKind::CurrentPassword, false) => {
            require(len <= MAX_PASSWORD_BYTES, "secret_slots.length")?
        }
        (SecretKind::MacInput, false) => require(len == MAC_LEN, "secret_slots.length")?,
        (SecretKind::UserPassword, true) => {
            require(len <= MAX_SECRET_BYTES, "secret_slots.length")?
        }
        // A plain DRIVE_TOKEN is the Admin exception of section 5.2 (decision 31): which role
        // sends it is checked by `commands::gateway_denied`, not here.
        (SecretKind::DriveToken, false) => require(
            (DRIVE_TOKEN_MIN_LEN..=DRIVE_TOKEN_MAX_LEN).contains(&len),
            "secret_slots.length",
        )?,
        // A sealed box is `enc` (32) + `not_after` (8) + the value + the tag (16).
        (SecretKind::DriveToken, true) => require(
            (SEALED_OVERHEAD + DRIVE_TOKEN_MIN_LEN..=SEALED_OVERHEAD + DRIVE_TOKEN_MAX_LEN)
                .contains(&len),
            "secret_slots.length",
        )?,
        // The recovery key has a fixed format (30 characters), so its box has one length.
        (SecretKind::RecoveryKey, true) => {
            require(len == SEALED_RECOVERY_KEY_LEN, "secret_slots.length")?
        }
        // The acknowledgement's value is a 32-byte key id: one length again. Sealed only.
        (SecretKind::RecoveryAck, true) => {
            require(len == SEALED_RECOVERY_ACK_LEN, "secret_slots.length")?
        }
        // CurrentPassword and MacInput are plain only; RECOVERY_KEY is sealed only; BACKUP_KEY
        // was withdrawn in v0.5 and is refused in both forms.
        _ => return invalid("secret_slots.sealed"),
    }
    if s.sealed {
        require(
            s.upload_nonce.len() == UPLOAD_NONCE_LEN,
            "secret_slots.upload_nonce",
        )
    } else {
        require(s.upload_nonce.is_empty(), "secret_slots.upload_nonce")?;
        require(s.signer_key_id == 0, "secret_slots.signer_key_id")
    }
}

/// One character of a refresh token: `[A-Za-z0-9._~/+=-]`, nothing that would need escaping in the
/// JSON that privd builds by hand around it (docs/ipc.md sections 5.2 and 29 b).
pub fn is_drive_token_char(b: u8) -> bool {
    matches!(
        b,
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'~' | b'/' | b'+' | b'=' | b'-'
    )
}

/// Whether `value` is a refresh token privd may use: 16 to 1 024 [`is_drive_token_char`]
/// characters. Applied to a plain slot at decode time (the length is the slot's) and again to the
/// value of an opened sealed box, which privd cannot see before it opens it.
pub fn is_drive_token_value(value: &[u8]) -> bool {
    (DRIVE_TOKEN_MIN_LEN..=DRIVE_TOKEN_MAX_LEN).contains(&value.len())
        && value.iter().all(|b| is_drive_token_char(*b))
}

/// The text before the token in the credential's JSON (docs/ipc.md 29 b).
const TOKEN_JSON_PREFIX: &[u8] = br#"{"refresh_token": ""#;
/// The text after it.
const TOKEN_JSON_SUFFIX: &[u8] = br#""}"#;

/// Builds the Drive token credential `{"refresh_token": "<value>"}` **by hand**, in one
/// `Zeroizing` buffer (no `serde_json`, which would leave copies), and returns it with the range
/// where `value` sits. `value` must already satisfy [`is_drive_token_value`]: nothing in that set
/// needs escaping. The Drive helper's `Token::parse` reads this shape (tested in
/// `hx-backup-worker`).
pub fn drive_token_json(value: &[u8]) -> (zeroize::Zeroizing<Vec<u8>>, std::ops::Range<usize>) {
    let mut json = zeroize::Zeroizing::new(Vec::with_capacity(
        TOKEN_JSON_PREFIX.len() + value.len() + TOKEN_JSON_SUFFIX.len(),
    ));
    json.extend_from_slice(TOKEN_JSON_PREFIX);
    let start = json.len();
    json.extend_from_slice(value);
    let end = json.len();
    json.extend_from_slice(TOKEN_JSON_SUFFIX);
    (json, start..end)
}

/// Checks a received secret against the slot that declared it: exact length, and for plain
/// passwords no `\n`, `\r` or NUL (the `hx_provision::Secrets::with_user_password` rules).
///
/// Call after the frame arrived; a failure rejects the whole request.
pub fn check_secret_against_slot(slot: &pb::SecretSlot, secret: &Secret) -> Check {
    require(
        secret.len() == slot.length as usize,
        "secret: length differs from the declared slot",
    )?;
    let plain_password = !slot.sealed
        && matches!(
            SecretKind::try_from(slot.kind),
            Ok(SecretKind::UserPassword | SecretKind::CurrentPassword)
        );
    let plain_drive_token =
        !slot.sealed && SecretKind::try_from(slot.kind) == Ok(SecretKind::DriveToken);
    if plain_drive_token {
        // The refresh token rule of docs/ipc.md section 29 b: privd builds the credential's JSON
        // around these bytes by hand, so nothing that needs escaping may get in.
        require(
            secret.expose().iter().all(|b| is_drive_token_char(*b)),
            "secret: forbidden character",
        )?;
    }
    if plain_password {
        require(
            !secret
                .expose()
                .iter()
                .any(|b| matches!(b, b'\n' | b'\r' | 0)),
            "secret: forbidden control character",
        )?;
    }
    Ok(())
}
