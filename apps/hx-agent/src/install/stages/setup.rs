//! The stages that talk to privd and gatewayd as `Admin`: `setup-window`, `host`, `pairing-token`,
//! `desktop`, `verifiers`, `owner-key`, `backup`, `pairing` and `finish` (design D3, D5, C2).
//!
//! Where each secret goes:
//!
//! * the **password**: `CreateDesktop` secret slot 0, and (as the Argon2id input of a verifier)
//!   `PepperEnrol(PASSWORD)` then `SetPasswordVerifier`;
//! * the **PIN**: Argon2id, `PepperEnrol(PIN)`, `SetPinVerifier{all}`;
//! * the **token**: `CreatePairingToken` (a secret frame), as the last step of an `--ssh` install
//!   so that its 15-minute lifetime starts after the desktop build; for `--pair` and `--token` at
//!   stage `pairing-token`;
//! * the **owner key**: `EnrolOwnerKey`.
//!
//! Nothing here puts a secret in a log line, a message, the state or an argument.

use argon2::{Algorithm, Argon2, Params, Version};
use hx_ipc::admin::pb as apb;
use hx_ipc::privd::pb::{self, LockoutPurpose};
use serde_json::Value;
use zeroize::Zeroizing;

use super::Outcome;
use crate::cli::text::hex;
use crate::install::ctx::Ctx;
use crate::install::daemons::Daemons;
use crate::install::error::{InstallError, Result};
use crate::install::options::Mode;
use crate::install::progress::{DesktopOut, PairingOut};
use crate::install::runner::{Call, Tool};
use crate::install::state::{DesktopReport, ImageReport};

/// The desktop id of v1.
pub const DESKTOP_ID: &str = "main";
/// Lifetime of the pairing token or code.
pub const PAIR_TTL_S: u32 = 900;
/// Default length of the setup window.
pub const WINDOW_S: u32 = 7200;

// ----- setup-window ---------------------------------------------------------------------------

/// Done-check: the window is open, or the install is already past needing one.
pub fn window_check(ctx: &mut Ctx<'_>) -> Result<bool> {
    let h = ctx.daemons.hello()?;
    Ok(match h.phase {
        pb::Phase::SetupOpen => true,
        pb::Phase::Ready => ctx.mode.builds_desktop(),
        _ => false,
    })
}

/// Opens the window in privd and mirrors it into gatewayd.
pub fn window_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    ctx.daemons.begin_setup(WINDOW_S)?;
    ctx.daemons
        .gateway_setup_window(apb::SetupWindowAction::Open, WINDOW_S)?;
    Ok(Outcome::Done)
}

// ----- host -----------------------------------------------------------------------------------

/// `SetupHost` (idempotent in privd) and a look at what it reports.
pub fn host_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    let req = pb::SetupHostRequest {
        pool_size_gib: 0,
        pool_device: ctx.opts.storage_device.clone(),
        allow_private_networks: Some(ctx.opts.allow_private_networks),
        extra_host_addresses: None,
        ipv4: None,
    };
    {
        let progress = &mut ctx.progress;
        ctx.daemons
            .setup_host(req, &mut |p| progress.step("host", p))?;
    }
    let info = ctx.daemons.host_info()?;
    if !info.pool.as_ref().is_some_and(|p| p.exists) {
        return Err(InstallError::tool(
            "privd reports no storage pool after SetupHost",
        ));
    }
    if !info.host_firewall_loaded {
        return Err(InstallError::tool(
            "the host firewall (table inet hx) is not loaded after SetupHost",
        ));
    }
    if !info.sysctl_ok {
        ctx.warn("host", "the sysctl values for Incus could not be verified");
    }
    if let Some(v) = &info.incus_version {
        let min = if ctx.opts.docker {
            super::incus::DOCKER_MIN_VERSION
        } else {
            super::incus::MIN_VERSION
        };
        if !super::incus::at_least(v, min) {
            return Err(InstallError::preflight(format!(
                "the Incus on this host ({}) is too old{}",
                crate::cli::text::peer(v, 40),
                if ctx.opts.docker {
                    " for --docker (6.0.5 is needed)"
                } else {
                    " (6.0.0 is needed)"
                }
            )));
        }
    }
    Ok(Outcome::Done)
}

// ----- pairing-token (--pair, --token) ---------------------------------------------------------

/// Installs the pairing token of `--pair` or `--token` (never skipped on resume: a token must be
/// fresh).
pub fn token_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    let Some(t) = ctx.secrets.token.as_ref() else {
        return Err(InstallError::usage(
            "no pairing token: run again with --pair (type it at the prompt) or --token <t>",
        ));
    };
    let expires = ctx.daemons.create_pairing_token(t, PAIR_TTL_S)?;
    ctx.report.pairing = PairingOut {
        kind: "token",
        expires_at_unix_s: expires,
    };
    Ok(Outcome::Done)
}

// ----- desktop --------------------------------------------------------------------------------

fn distro(name: &str) -> pb::Distro {
    match name {
        "ubuntu-26.04" => pb::Distro::Ubuntu2604,
        "debian-12" => pb::Distro::Debian12,
        "debian-13" => pb::Distro::Debian13,
        _ => pb::Distro::Ubuntu2404,
    }
}

fn usable(state: i32) -> bool {
    matches!(
        pb::DesktopState::try_from(state),
        Ok(pb::DesktopState::Ready
            | pb::DesktopState::Running
            | pb::DesktopState::Stopped
            | pb::DesktopState::Starting)
    )
}

fn wanted_limits(ctx: &Ctx<'_>) -> pb::Limits {
    pb::Limits {
        cpu: ctx.opts.cpu.unwrap_or(0),
        memory_mib: ctx.opts.memory_mib.unwrap_or(0),
        disk_gib: ctx.opts.disk_gib.unwrap_or(0),
    }
}

fn limits_differ(want: &pb::Limits, have: &pb::Limits) -> bool {
    (want.cpu != 0 && want.cpu != have.cpu)
        || (want.memory_mib != 0 && want.memory_mib != have.memory_mib)
        || (want.disk_gib != 0 && want.disk_gib != have.disk_gib)
}

/// Done-check: the desktop exists, is usable, and has the limits asked for.
pub fn desktop_check(ctx: &mut Ctx<'_>) -> Result<bool> {
    let Some(d) = ctx.daemons.get_desktop(DESKTOP_ID)? else {
        return Ok(false);
    };
    let want = wanted_limits(ctx);
    Ok(usable(d.state) && !limits_differ(&want, &d.limits.unwrap_or_default()))
}

/// Creates the desktop, or only applies new limits to an existing one.
pub fn desktop_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    if let Some(d) = ctx.daemons.get_desktop(DESKTOP_ID)?
        && usable(d.state)
    {
        let have = d.limits.unwrap_or_default();
        let want = wanted_limits(ctx);
        if limits_differ(&want, &have) {
            let merged = pb::Limits {
                cpu: if want.cpu != 0 { want.cpu } else { have.cpu },
                memory_mib: if want.memory_mib != 0 {
                    want.memory_mib
                } else {
                    have.memory_mib
                },
                disk_gib: if want.disk_gib != 0 {
                    want.disk_gib
                } else {
                    have.disk_gib
                },
            };
            ctx.daemons.set_limits(DESKTOP_ID, merged)?;
        }
        return Ok(Outcome::Done);
    }
    {
        let Some(pw) = ctx.secrets.password.as_ref() else {
            return Err(InstallError::usage(
                "the desktop's Linux password is needed to create it: run again with --ssh (secrets on stdin) or --interactive",
            ));
        };
        if let Some(why) = crate::install::options::password_problem(pw) {
            return Err(InstallError::usage(why));
        }
    }
    let Some(user) = ctx.opts.user.clone() else {
        return Err(InstallError::usage(
            "--user is required to create the desktop",
        ));
    };
    if ctx.image_file.is_some() && ctx.image_src.is_none() {
        return Err(InstallError::internal(
            "--image-file was not verified by preflight",
        ));
    }
    let o = &ctx.opts;
    let settings = (!o.settings_empty()).then(|| pb::DesktopSettings {
        hostname: o.hostname.clone().unwrap_or_default(),
        timezone: o.timezone.clone().unwrap_or_default(),
        locale: o.locale.clone().unwrap_or_default(),
        keyboard: o.keyboard.clone().unwrap_or_default(),
    });
    let req = pb::CreateDesktopRequest {
        desktop_id: DESKTOP_ID.into(),
        distro: distro(&o.distro) as i32,
        desktop: pb::DesktopKind::Xfce as i32,
        preset: if o.apps == "developer" {
            pb::Preset::Developer
        } else {
            pb::Preset::Basic
        } as i32,
        username: user,
        image_mode: match o.image.as_str() {
            "build" => pb::ImageMode::Build,
            "prebuilt" => pb::ImageMode::Prebuilt,
            _ => pb::ImageMode::Auto,
        } as i32,
        limits: Some(wanted_limits(ctx)),
        docker: ctx.opts.docker,
        docker_isolation_acknowledged: ctx.opts.docker,
        settings,
        image_file: ctx.image_src.as_ref().map(|v| v.name.clone()),
    };
    // The offline image goes where privd reads it before privd is asked (it unlinks the three
    // files after a successful import).
    if let Some(v) = ctx.image_src.clone() {
        crate::install::image_file::stage_into_import(ctx, &v)?;
    }
    let Some(pw) = ctx.secrets.password.as_ref() else {
        return Err(InstallError::internal("the password disappeared"));
    };
    let res = {
        let progress = &mut ctx.progress;
        let daemons = &mut *ctx.daemons;
        daemons.create_desktop(req, pw, &mut |p| progress.step("desktop", p))?
    };
    let path = pb::PathTaken::try_from(res.path_taken)
        .map(|p| {
            p.as_str_name()
                .strip_prefix("PATH_TAKEN_")
                .unwrap_or("UNKNOWN")
        })
        .unwrap_or("UNKNOWN");
    let mut warnings: Vec<String> = res
        .warnings
        .iter()
        .map(|w| crate::cli::text::peer(w, 256))
        .collect();
    // `--docker` was asked for: a Docker that did not come up must not pass silently.
    if let Some(w) = res.docker.as_ref().and_then(docker_warning) {
        warnings.push(w);
    }
    for w in &warnings {
        ctx.warn("desktop", w);
    }
    let reason_code = pb::ImageReason::try_from(res.reason_code)
        .map(|r| {
            r.as_str_name()
                .strip_prefix("IMAGE_REASON_")
                .unwrap_or("UNSPECIFIED")
                .to_ascii_lowercase()
        })
        .unwrap_or_else(|_| "unspecified".to_owned());
    let image = res.image.as_ref().map(|i| ImageReport {
        build_id: crate::cli::text::peer(&i.build_id, 24),
        created_unix: i.created_unix,
        size: i.size,
        release_bps: i.release_bps,
        mirror_bps: i.mirror_bps,
    });
    let report = DesktopReport {
        id: crate::cli::text::peer(&res.desktop_id, 16),
        path_taken: path.to_owned(),
        reason: crate::cli::text::peer(&res.reason, 256),
        reason_code,
        image,
        warnings,
    };
    ctx.report.desktop = Some(DesktopOut::from(&report));
    ctx.state.desktop = Some(report);
    Ok(Outcome::Done)
}

/// The warning for a Docker outcome that is not `Enabled` (`None` when Docker works).
/// `CreateDesktop` answers a failed self-test or an unsupported Incus as a normal outcome, so the
/// install itself succeeds; the warning is how the result line says Docker is not usable.
pub fn docker_warning(o: &pb::DockerOutcome) -> Option<String> {
    use pb::docker_outcome::Outcome as O;
    let text = match o.outcome.as_ref()? {
        O::Enabled(_) => return None,
        O::UnsupportedIncus(u) => format!(
            "Docker was requested but is not enabled: the Incus is too old (found {}, needs {})",
            crate::cli::text::peer(&u.found, 24),
            crate::cli::text::peer(&u.required, 24)
        ),
        O::SelfTestFailed(f) => format!(
            "Docker was requested but its self-test failed ({}); nesting and syscall interception {} (retry: hx-agent docker enable)",
            crate::cli::text::peer(&f.hint, 80),
            if f.isolation_restored {
                "are off again"
            } else {
                "could NOT be switched off: run hx-agent docker disable"
            }
        ),
    };
    Some(crate::cli::text::peer(&text, 256))
}

// ----- verifiers ------------------------------------------------------------------------------

/// `hx-pv1$m=..,t=..,p=..$<salt>$<mac>` for `secret` (`docs/ipc.md` 5.3): Argon2id here, the
/// pepper's MAC from privd's `PepperEnrol`. Only the Argon2id output reaches privd.
pub fn build_verifier(
    d: &mut dyn Daemons,
    purpose: LockoutPurpose,
    secret: &[u8],
    params: hx_crypto::PinParams,
) -> Result<Vec<u8>> {
    let mut salt = [0u8; 16];
    rustix::rand::getrandom(&mut salt, rustix::rand::GetRandomFlags::empty())
        .map_err(|e| InstallError::internal(format!("no randomness: {e}")))?;
    let p = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| InstallError::internal("the Argon2id parameters are invalid"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(secret, &salt, &mut *out)
        .map_err(|_| InstallError::internal("hashing failed"))?;
    let mac = d.pepper_enrol(purpose, &*out)?;
    if mac.len() != 32 {
        return Err(InstallError::internal(
            "hx-privd returned a MAC that is not 32 bytes",
        ));
    }
    let record = format!(
        "{}$m={},t={},p={}${}${}",
        crate::gateway::verifier::PREFIX,
        params.memory_kib,
        params.iterations,
        params.parallelism,
        hex(&salt),
        hex(&mac)
    )
    .into_bytes();
    crate::gateway::verifier::VerifierRecord::parse(&record)
        .map_err(|e| InstallError::internal(format!("built a malformed verifier: {e}")))?;
    Ok(record)
}

/// Sets the PIN verifier for every device and the password verifier.
pub fn verifiers_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    let (Some(pin), Some(pw)) = (ctx.secrets.pin.as_ref(), ctx.secrets.password.as_ref()) else {
        return Err(InstallError::usage(
            "the password and the PIN are needed to set the verifiers: run again with --ssh or --interactive",
        ));
    };
    let params = ctx.verifier_params;
    let pin_record = build_verifier(ctx.daemons, LockoutPurpose::Pin, pin, params)?;
    ctx.daemons.set_pin_verifier_all(pin_record)?;
    let pw_record = build_verifier(ctx.daemons, LockoutPurpose::Password, pw, params)?;
    ctx.daemons.set_password_verifier(pw_record)?;
    Ok(Outcome::Done)
}

// ----- owner-key, backup ----------------------------------------------------------------------

/// `EnrolOwnerKey` when the app sent one; otherwise the stage is skipped.
pub fn owner_key_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    match ctx.secrets.owner_key.as_ref() {
        Some(k) => {
            ctx.daemons.enrol_owner_key(k)?;
            Ok(Outcome::Done)
        }
        None => Ok(Outcome::Skipped),
    }
}

/// The Drive token, when the app sent one (stdin record 5, `--ssh`): `SetBackupCredentials` for the
/// desktop `main` as Admin with the plain token (ipc.md 5.2, 5.4; decision 51). Without one the
/// stage is `deferred`: backups are not configured, and the operator is told how to set them up.
/// The backup schedule (`--backup`) is only recorded in the options (Phase 2: `SetBackupSchedule`
/// is `UNIMPLEMENTED`).
pub fn backup_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    // Taken out of the context: the token is not held after this stage, whatever its outcome.
    match ctx.secrets.drive_token.take() {
        Some(token) => {
            // A refusal (the sealing unit missing, a running job) fails the stage with privd's
            // error: the app asked for the token to be stored, and a resume sends it again.
            ctx.daemons.set_backup_credentials(DESKTOP_ID, &token)?;
            // The digest of what was stored, recorded only now that privd accepted it: a resume
            // with another token runs this stage again (decision 51).
            ctx.state.drive_token_sha256 = crate::install::fsx::sha256_hex(&token);
            drop(token);
            Ok(Outcome::Done)
        }
        None if drive_token_stored(ctx) => {
            // A credential is already there (stored outside the installer, or by an earlier run):
            // nothing to do, so it is not work and records no digest.
            if ctx.mode.builds_desktop() {
                ctx.progress
                    .human_out("\nThe Google Drive token is stored; backups start once a recovery key has been issued and read.\n");
            }
            Ok(Outcome::Skipped)
        }
        None => {
            if ctx.mode.builds_desktop() {
                ctx.progress.human_out(
                    "\nBackups are not set up: no Google Drive token was given. \
                     Store one with: sudo hx-agent backup drive-token\n",
                );
            }
            Ok(Outcome::Deferred)
        }
    }
}

/// Whether the sealed Drive token credential is on the host (a regular file; its content is
/// never read).
fn drive_token_stored(ctx: &Ctx<'_>) -> bool {
    let p = ctx.paths.at(&format!(
        "{}/drive-token.cred",
        crate::install::paths::CREDS_DIR
    ));
    std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
}

/// Done-check of `backup`: skipped on a resume when it is recorded `done`, the credential exists
/// **and** either no token came or its SHA-256 equals the one recorded when a token was stored
/// (decision 51); a different token runs the stage. A token still in memory is dropped when the
/// stage is skipped, so that it is not held through the long stages that follow.
pub fn backup_check(ctx: &mut Ctx<'_>) -> Result<bool> {
    let same_token = match ctx.secrets.drive_token.as_ref() {
        None => true,
        Some(t) => crate::install::fsx::sha256_hex(t) == ctx.state.drive_token_sha256,
    };
    let skip = ctx.state.is_done("backup") && drive_token_stored(ctx) && same_token;
    if skip {
        ctx.secrets.drive_token = None;
    }
    Ok(skip)
}

// ----- pairing, finish ------------------------------------------------------------------------

/// The global addresses of `ip -j addr` output, without our bridge, Docker's and veth devices.
pub fn parse_addresses(json: &str) -> Vec<String> {
    let Ok(Value::Array(ifs)) = serde_json::from_str::<Value>(json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in &ifs {
        let name = i.get("ifname").and_then(Value::as_str).unwrap_or("");
        if ["hxbr", "docker", "br-", "veth", "incus", "lo"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        for a in i
            .get("addr_info")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if a.get("scope").and_then(Value::as_str) == Some("global")
                && let Some(l) = a.get("local").and_then(Value::as_str)
                && l.parse::<std::net::IpAddr>().is_ok()
                && !out.iter().any(|x| x == l)
            {
                out.push(l.to_owned());
            }
        }
    }
    out
}

/// Looks up the host's global addresses (best effort).
pub fn addresses(ctx: &mut Ctx<'_>) -> Vec<String> {
    ctx.run(Call::new(
        Tool::Ip,
        &["-j", "addr", "show", "scope", "global"],
    ))
    .ok()
    .filter(|o| o.ok())
    .map(|o| parse_addresses(&o.out_text()))
    .unwrap_or_default()
}

/// The last step: a pairing code (`--interactive`) or the app's token (`--ssh`). Never skipped on
/// resume.
pub fn pairing_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    match ctx.mode {
        Mode::Interactive => {
            let (code, expires) = ctx.daemons.create_pairing_code(PAIR_TTL_S)?;
            let addrs = addresses(ctx);
            ctx.report.addresses = addrs.clone();
            ctx.report.pairing = PairingOut {
                kind: "code",
                expires_at_unix_s: expires,
            };
            let port = ctx.opts.port;
            let until = crate::cli::text::time(expires);
            ctx.progress
                .human_out("\nThe server is ready. Enter this code in the app to pair:\n");
            // Straight from the zeroizing buffer to the terminal.
            ctx.progress.secret_line("  pairing code: ", &code);
            drop(code);
            let at = if addrs.is_empty() {
                "(no global address found)".to_owned()
            } else {
                addrs
                    .iter()
                    .map(|a| format!("{a} port {port}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            ctx.progress.human_out(&format!(
                "  address: {at}\n  valid until {until} (15 minutes), single use. A new code: hx-agent pairing code\n"
            ));
            Ok(Outcome::Done)
        }
        Mode::Ssh => {
            if let Some(t) = ctx.secrets.token.as_ref() {
                let expires = ctx.daemons.create_pairing_token(t, PAIR_TTL_S)?;
                ctx.report.pairing = PairingOut {
                    kind: "token",
                    expires_at_unix_s: expires,
                };
            }
            Ok(Outcome::Done)
        }
        Mode::Pair | Mode::Token => Ok(Outcome::Skipped),
    }
}

/// Closes the setup window (privd and gatewayd). Never skipped on resume.
pub fn finish_run(ctx: &mut Ctx<'_>) -> Result<Outcome> {
    ctx.daemons.finish_setup(false)?;
    ctx.daemons
        .gateway_setup_window(apb::SetupWindowAction::Close, 0)?;
    Ok(Outcome::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_the_global_ones_of_real_interfaces() {
        let j = r#"[
          {"ifname":"lo","addr_info":[{"local":"127.0.0.1","scope":"host"}]},
          {"ifname":"eth0","addr_info":[{"local":"203.0.113.5","scope":"global"},{"local":"fe80::1","scope":"link"},{"local":"2001:db8::5","scope":"global"}]},
          {"ifname":"hxbr0","addr_info":[{"local":"10.9.0.1","scope":"global"}]},
          {"ifname":"docker0","addr_info":[{"local":"172.17.0.1","scope":"global"}]}]"#;
        assert_eq!(parse_addresses(j), ["203.0.113.5", "2001:db8::5"]);
        assert!(parse_addresses("nope").is_empty());
    }

    #[test]
    fn a_docker_that_is_not_enabled_becomes_a_warning() {
        use pb::docker_outcome::Outcome as O;
        let wrap = |o| pb::DockerOutcome { outcome: Some(o) };
        assert_eq!(docker_warning(&pb::DockerOutcome { outcome: None }), None);
        assert_eq!(
            docker_warning(&wrap(O::Enabled(pb::DockerEnabled {
                docker_version: "Docker version 27".into()
            }))),
            None
        );
        let w = docker_warning(&wrap(O::UnsupportedIncus(pb::DockerUnsupportedIncus {
            found: "6.0.4".into(),
            required: "6.0.5".into(),
            fallbacks: vec![],
        })))
        .unwrap();
        assert!(w.contains("6.0.4") && w.contains("6.0.5") && w.contains("not enabled"));
        let failed = |restored| {
            docker_warning(&wrap(O::SelfTestFailed(pb::DockerSelfTestFailed {
                isolation_restored: restored,
                hint: "pull failed".into(),
                output_tail: "SECRET-TAIL".into(),
                fallbacks: vec![],
            })))
            .unwrap()
        };
        assert!(failed(true).contains("self-test failed") && failed(true).contains("off again"));
        assert!(failed(false).contains("NOT be switched off"));
        assert!(
            !failed(true).contains("SECRET-TAIL"),
            "the output tail stays out"
        );
        assert!(failed(true).len() <= 256);
    }

    #[test]
    fn the_distro_names_map_to_the_wire_enum() {
        assert_eq!(distro("debian-13"), pb::Distro::Debian13);
        assert_eq!(distro("ubuntu-24.04"), pb::Distro::Ubuntu2404);
        assert_eq!(distro("ubuntu-26.04"), pb::Distro::Ubuntu2604);
        assert_eq!(distro("debian-12"), pb::Distro::Debian12);
    }

    #[test]
    fn limits_only_differ_where_they_were_asked_for() {
        let have = pb::Limits {
            cpu: 4,
            memory_mib: 4096,
            disk_gib: 50,
        };
        assert!(!limits_differ(&pb::Limits::default(), &have));
        assert!(!limits_differ(
            &pb::Limits {
                cpu: 4,
                ..Default::default()
            },
            &have
        ));
        assert!(limits_differ(
            &pb::Limits {
                cpu: 2,
                ..Default::default()
            },
            &have
        ));
        assert!(limits_differ(
            &pb::Limits {
                disk_gib: 80,
                ..Default::default()
            },
            &have
        ));
    }
}
