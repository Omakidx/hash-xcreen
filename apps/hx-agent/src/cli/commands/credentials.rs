//! `owner enrol` and `backup drive-token` (docs/ipc.md 5.2, 6.13, 6.14; decision 49).
//!
//! * `owner enrol <key> [--replace]`: privd `EnrolOwnerKey` as Admin. The key is a **public**
//!   X25519 key, so it is an argument; the output carries its key id (the first 4 bytes, big-endian,
//!   of SHA-256 over the key) for the operator to compare with the one the app shows.
//! * `backup drive-token [--desktop <id>]`: the Google Drive refresh token is read **once** at a
//!   hidden prompt on `/dev/tty` into a `Zeroizing` buffer, checked against the rule of ipc.md 5.2
//!   before anything is sent, and sent as the plain `DRIVE_TOKEN` secret frame of
//!   `SetBackupCredentials` (the Admin exception). It is never an argument, an environment
//!   variable, a file or standard input, and never in the output.

use hx_ipc::privd::pb::{self, request::Command, response::Result as R};
use hx_ipc::privd::{DRIVE_TOKEN_MAX_LEN, is_drive_token_value};
use serde_json::json;

use super::privd;
use crate::cli::error::CliError;
use crate::cli::privd::{OutSecret, unexpected};
use crate::cli::{Env, Outcome};

/// `owner enrol`.
pub(super) fn owner_enrol(
    env: &mut Env<'_>,
    key: [u8; 32],
    replace: bool,
) -> Result<Outcome, CliError> {
    let mut p = privd(env)?;
    match p.simple(Command::EnrolOwnerKey(pb::EnrolOwnerKeyRequest {
        public_key: key.to_vec().into(),
        replace,
    }))? {
        R::EnrolOwnerKey(_) => {}
        _ => return Err(unexpected("EnrolOwnerKey")),
    }
    let id = format!("{:08x}", hx_crypto::sealed::key_id(&key));
    Ok(Outcome::ok(
        format!("owner key enrolled; key id {id} (compare it with the id the app shows)\n"),
        json!({"enrolled": true, "key_id": id, "replace": replace}),
    ))
}

/// `backup drive-token`.
pub(super) fn drive_token(env: &mut Env<'_>, desktop_id: &str) -> Result<Outcome, CliError> {
    // Connect first: a server that is down or a caller that is not root is told before a token is
    // typed.
    let mut p = privd(env)?;
    // Not dumpable and no core, before the token is typed (the binary does it at start too).
    crate::privd::hardening::disable_dumps()
        .map_err(|e| CliError::failed(format!("cannot harden the process: {e}")))?;
    let token = env.prompt.secret(
        "Google Drive refresh token (input hidden): ",
        DRIVE_TOKEN_MAX_LEN,
    )?;
    if !is_drive_token_value(&token) {
        // Nothing of the input is shown.
        return Err(CliError::Usage(
            "that is not a refresh token: it is 16 to 1024 characters of A-Z a-z 0-9 . _ ~ / + = -"
                .into(),
        ));
    }
    let r = p.call(
        Command::SetBackupCredentials(pb::SetBackupCredentialsRequest {
            desktop_id: desktop_id.to_owned(),
        }),
        &[OutSecret {
            kind: pb::SecretKind::DriveToken,
            bytes: &token,
        }],
        &mut |_| {},
    );
    drop(token);
    let replaced = match r? {
        R::SetBackupCredentials(s) => s.replaced,
        _ => return Err(unexpected("SetBackupCredentials")),
    };
    Ok(Outcome::ok(
        if replaced {
            "the drive token was replaced; the Drive helper was stopped and the next backup uses it\n"
        } else {
            "the drive token was stored\n"
        },
        json!({"stored": true, "replaced": replaced, "desktop": desktop_id}),
    ))
}
