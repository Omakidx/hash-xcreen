# hx-privd

The root daemon that serves the fixed, typed command set of [docs/ipc.md](../../../../docs/ipc.md)
Part 1 over `/run/hx/privd.sock`. `hx-gatewayd`, the root CLI and the installer drive Incus only
through it. The code is the library module `hx_agent::privd`; `src/bin/hx-privd.rs` is a thin
`main`.

## Running it

```text
hx-privd.socket   (systemd creates /run/hx/privd.sock, root:hx-gatewayd 0660)
  └─ hx-privd.service   (root, started through the socket; no arguments, no environment)
```

Units and tmpfiles are in `apps/hx-agent/systemd/`; a test parses them and asserts the values of
ipc.md section 3. Startup order of the binary: `umask 0077`; process hardening (a failure is
fatal); configuration (the gateway uid from the `hx-gatewayd` passwd entry); the inherited socket;
the daemon (state directory, pepper, audit log); the account-policy self-checks (must pass). The
daemon takes **no** command-line argument and reads **no** environment variable that changes its
behaviour: every path and the gateway user are compiled in (`PrivdConfig::production`).

## Public library API

| Item | Use |
|---|---|
| `PrivdConfig::production()` | Paths and the gateway identity, from constants and `/etc/passwd` |
| `activation::from_env(path)` | The activated socket (`sd_listen_fds`), checked to be a listening unix stream socket bound to `path` |
| `hardening::apply()` | `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `mlockall` |
| `Daemon::system(cfg)` | The production daemon (real Incus socket, runner, probe, clock, audit log) |
| `Daemon::new(cfg, incus, Deps)` | A daemon over any `hx_provision::incus::Transport` and collaborators |
| `Daemon::run_self_checks()` | Re-runs the ipc.md section 3 account-policy checks; sets or clears `HOST_ACCOUNT_POLICY` |
| `Daemon::handle(request, Ctx)` | One request end to end (authorize, rate-limit, run, audit) |
| `serve(daemon, listener, ServeOptions, shutdown)` | The accept loop |
| `auth::authorize(role, request, phase)` | The pure authorization decision, table-tested |
| `privd::testing` (feature `test-support`) | `FakeIncus`, `FakeRunner`, `FakeProbe`, `Harness`, `RawClient` |

**Test-only constructors.** `PrivdConfig::for_tests`, `Daemon::new_with_catalog` and the
`testing` module exist only with the `test-support` feature. The crate enables it for its own tests
through a dev-dependency on itself; the binary never has it. The gateway uid is injected only
through `PrivdConfig::for_tests` (a test passes its own uid to be the Gateway).

## On-disk state

All under `/var/lib/hx` (the unit's `StateDirectory=hx`, 0700, root). Every write is atomic
(temporary file, `fsync`, `rename`, `fsync` of the directory). A file that exists but does not parse
is an error: privd refuses to start rather than reset a lockout or a window.

| File | Content | Mode |
|---|---|---|
| `privd-state` | JSON: phase and setup window (`return_to`, start, expiry), desktop registry with per-desktop attention flags, host-wide flags, the last `SetupHost` options | 0600 |
| `ratelimit` | JSON: `PepperVerify` failure times per purpose and the locks, `PepperEnrol` call times, current-password check times | 0600 |
| `pepper.key` | 32 random bytes, the verifier pepper, **only when there is no systemd credential** (a development run, or a host that has not migrated yet; see "The pepper") | 0600 |
| `owner-key` | the enrolled owner public key: the type byte `0x01` (X25519) and the 32 raw bytes of the key (33 bytes; a 32-byte file of W5c-2 is still read as X25519), checked by `EnrolOwnerKey` and again at start (`recipient.rs`, one reader for all uses); a file that fails the check is treated as not enrolled, with one journal warning | 0644 |
| `uninstall-state` | JSON: present once an `Uninstall` has begun (see "Uninstall"); while it exists privd refuses everything but `Uninstall` and Admin reads | 0600 |
| `updates-state` | JSON: highest accepted manifest timestamp, the verified version, a `pending` update awaiting its health check, the last automatic rollback | 0600 |
| `staging/` | privd's own verified copies: the staged manifest and signature (the artifact is an unnamed `O_TMPFILE`, never a name here) | dir 0700 |
| `updates/` | what the fetcher left: **hostile**, root-owned mode 1733, bind-mounted into the fetcher's unit, swept before every fetch | dir 1733 |

Other files privd writes: `/etc/hx/host-firewall.nft` (0600, the generated ruleset, loaded at boot
by `hx-host-firewall.service`), `/etc/sysctl.d/90-hx-incus.conf` (0644), `/var/log/hx/audit.log`
(append-only, 0640). Instance metadata is in the Incus instance config (`user.hx.state`,
`username`, `recipe`, `created`, `docker_ack`, `session_version`).

The registry exists because `hx-provision`'s client has no "list instances" call: privd manages
exactly the desktops it created (an id is written before its instance exists, so a crash leaves a
record to clean up) and never touches an instance it did not.

## The recipient key

privd's sealing key (ipc.md 2, 5.2, 6.2) is the systemd credential `privd-recipient`
(`$CREDENTIALS_DIRECTORY/privd-recipient`, exactly 32 raw bytes, an X25519 secret), made by the
installer's `credentials` stage and loaded by `LoadCredentialEncrypted=privd-recipient:...` in the
unit. `recipient.rs` reads it once at start under the rules of the backup key and the pepper (a
regular file, a link refused, owned by root, no group or other permission). A unit without the line
(a Phase 1 host that only self-updated) or a malformed file does not stop privd: `GetRecipientKey`
and the sealed-secret commands answer `FAILED_PRECONDITION` (`BACKUP_NOT_CONFIGURED`), and a
malformed file is one journal warning naming the credential, never its content.

## The pepper

privd reads the pepper of the PIN and password verifiers (ipc.md 5.3) from the systemd credential
`pepper` (`$CREDENTIALS_DIRECTORY/pepper`, accepted only under `/run/credentials/`) when the unit has
one, else (development and test builds only; a `release-build` binary refuses to start without the credential) from the root-only `/var/lib/hx/pepper.key`, creating that file on first use (written to a
temporary file, synced, hard-linked into place, so it never exists half written; owner and mode are
checked on every load). A credential that is present but has the wrong length, owner or mode is an
error, never a silent fallback. The shipped unit has
`LoadCredentialEncrypted=pepper:/etc/hx/creds/pepper.cred`, so on a host that follows the steps below
the plaintext file is never created.

For the installer (1E):

* **First install:** before enabling the units, `head -c 32 /dev/urandom | systemd-creds encrypt
  --name=pepper - /etc/hx/creds/pepper.cred` (root, file 0600; sealed to the TPM where there is one,
  else to the host key). The unit does not start without the file.
* **Migrating a host that ran with `pepper.key`:** the existing pepper must be kept, or every stored
  verifier becomes invalid: `systemd-creds encrypt --name=pepper /var/lib/hx/pepper.key
  /etc/hx/creds/pepper.cred`, restart privd (the log says nothing about the source; check
  `systemctl show -p LoadCredentialEncrypted hx-privd`), then `shred -u /var/lib/hx/pepper.key`.
* Until this is done on a host with a TPM, the pepper is only as protected as a root-only file: a
  stolen disk image yields it. That is a release blocker for 1E.

## Authorization

`Daemon::handle` runs, in order: `hx_ipc` validation (done when the frame is decoded) → the
uninstall gate (`UNINSTALLING`, see "Uninstall") → class →
`hx_ipc::privd::gateway_denied` (class `X`, Admin-only arguments by presence, `DeleteSnapshot` kinds,
the `SetUserPassword` current password) → phase gates (`A`: READY or SETUP_OPEN; `S`: SETUP_OPEN only;
`EnableDocker` after setup is `PERMISSION_DENIED`) → `UNIMPLEMENTED` for reserved commands → rate
limits → the command, which re-checks the rules that need state (`ISOLATION_NOT_RESTORED`, locks,
caps, ownership). The role is the peer uid and nothing else; no message has a role field.

A request that decodes but breaks a validation rule is answered `INVALID_ARGUMENT` naming the field
(ipc.md section 4 error table) and the connection stays usable: the secret frames it announced are
swallowed. `hx_ipc::privd::decode` reports such a request as a violation without a request id, so
the server re-decodes a rejected body (at most 4 KiB, where skipping `hx-ipc`'s pre-scan costs
nothing) to find the id. Anything that breaks the framing (length, kind, truncation, garbage,
ancillary data) closes the connection without a reply.

## Setup window, verifiers, audit

* **Window.** `BeginSetup` (Admin) opens it for 2 hours by default (`return_to` remembers the phase it
  came from); `ExtendSetup` (Admin) clamps the total to 24 hours; expiry closes it lazily on the next
  request and is persisted; `FinishSetup` needs a `ready` desktop unless Admin passes `force`.
* **`PepperVerify`** answers `ok` only. Failures are counted globally per purpose (PIN 10/h and
  50/day, PASSWORD 5/h and 20/day); reaching a cap locks the purpose until Admin's `ResetLockout`.
  The failure that reaches the cap is answered `ok: false`; the next call is `RESOURCE_EXHAUSTED`
  (`LOCKED`). The check, the comparison and the count happen under one lock, so concurrent callers
  cannot overshoot the cap. Wrong current passwords of `SetUserPassword` are charged to the same
  PASSWORD budget (and refused while it is locked). All counts are written to disk on every change.
* **`PepperEnrol`** returns the MAC (the only command that does): Gateway 5/day after setup and
  60/hour during `SETUP_OPEN`, Admin unlimited.
* **Audit log.** One `key=value` line per completed request (`request_id`, role, uid, pid, command,
  desktop id, outcome, duration), plus `RecordEvent` entries and notices; labels are sanitized and
  quoted, argument values are never logged.

## Cancellation and deadlines

`Cancel`, a closed connection and an expired deadline (the command's maximum from
`hx_ipc::privd::command_info`, shortened by `deadline_ms`) stop the running command:

* Secret sections (`SetUserPassword`, `PepperVerify`, `PepperEnrol`) are **shielded**: they run to
  completion; privd keeps polling `change_user_password`, holds the `desktop:<id>` lock until it
  resolves, and only then answers `CANCELLED` or `DEADLINE_EXCEEDED` (the effect of a finished
  change stands).
* Everything else is dropped, the request's Incus operations are cancelled and waited for (at most
  30 s); if one will not end, the answer is `INTERNAL` and the desktop gets `STUCK_OPERATION`.
* `CreateDesktop`: Incus 6.0.0 refuses to cancel exec operations, so privd cancels what it can,
  force-stops and deletes the unfinished instance (which ends the rest), waits for the operations and
  removes the registry record, **then** answers `CANCELLED` (or the error that stopped it).

One request per connection is in flight; one command at a time per desktop (a lock with at most 4
waiters and a 10 s wait). `Ping` is answered at once, at most 10 times a second.

## Command coverage

| Command | Status |
|---|---|
| GetHostInfo | implemented (Incus down leaves `incus_version` unset) |
| GetRecipientKey | `UNIMPLEMENTED`: sealed secrets (HPKE) are Phase 2 |
| BeginSetup, ExtendSetup, FinishSetup | implemented |
| SetupHost | implemented: `ensure_host`, the ruleset (`nft -c -f`, `nft -f`, persisted), sysctl, `DOCKER-USER`; `pool_device` is verified (block device, whole disk, not mounted or held, `blkid -p`) |
| CreateDesktop | implemented for the build path; `PREBUILT` and `image_file` are `UNIMPLEMENTED` (they need the fetcher and signature verification) |
| GetDesktop, ListDesktops | implemented |
| StartDesktop, StopDesktop, RestartDesktop | implemented |
| SetLimits | implemented; the disk floor is the configured size (see follow-ups) |
| SetUserPassword | implemented |
| EnableDocker, DisableDocker | implemented; `HOST_NETWORK_ONLY` is `UNIMPLEMENTED` |
| CreateSnapshot, ListSnapshots, DeleteSnapshot | implemented (`size_bytes` is 0: no size API) |
| ProvisionSessionLink | implemented |
| InstallSession | implemented; `FAILED_PRECONDITION` while the host has no `hx-session` package for the distro |
| RestartSession | implemented |
| CheckUpdate, ApplyUpdate, RollbackUpdate | implemented (see "Self-update"); a build whose `release-keys/` are `UNPROVISIONED` answers `FAILED_PRECONDITION` |
| DestroyDesktop | implemented |
| Uninstall | implemented, narrowed to what privd created (see "Uninstall"); the CLI removes units, credentials, binaries and gatewayd's state |
| ResetLockout, EnrolOwnerKey | implemented |
| BackupRun, BackupCancel, BackupStatus, ListBackups, VerifyBackup, PruneBackups, RestoreStart, RestoreStatus, DiscardRestore, SetClientPresence | implemented over the job runner (ipc.md 6.14, W5b-1 and W5b-2; `cmd/backup.rs`; see "The backup job runner"); `SetClientPresence` feeds the upload cap and a `BACKUP` runs the quota check first (ipc.md 29) |
| BeginSecretUpload, SetBackupCredentials | implemented (W5c-3, ipc.md 5.2, 6.14; `cmd/credentials.rs`): the nonce store (`nonce.rs`, 12 Gateway and 4 Admin, 10 minutes, single use, consumed first), the sealed open (`hx_crypto::sealed::open_secret`) or the Admin plain token, every desktop's job slot (`JOB_RUNNING`), the sealing unit (`credseal.rs`, `/run/hx/credseal.sock`: connect 5 s, answer 20 s and at most 8 KiB, validated before anything is replaced), `drive-token.cred` written atomically with the `.old` rule (`backup/creds.rs`; the next successful `OpenRepo` removes `.old`), the Drive helper stopped, `DRIVE_RECONNECT` cleared. A sealed slot of any other command or kind stays `UNIMPLEMENTED` |
| GenerateRecoveryKey, GetRecoveryKeyBox, ConfirmRecoveryKey | implemented (W5c-4, ipc.md 6.14, 34, 2.3, decisions 53 to 59; `cmd/recovery.rs`, `backup/keys.rs`, `keybox.rs`): `keys.json` (the host key, the history of issued keys, orphan and unknown ids, `repository_missing`; one mutex per desktop, atomic, unknown fields refused), an `INIT` the first time and an add-only `KEYS` afterwards, the Gateway cap and the Admin removal rules, the key from `getrandom` held only for the job (the runner's completion hook seals it to the owner key with privd as the sender and drops it), the box kept in memory for an hour, the sealed `RECOVERY_ACK`, the precheck of `BackupRun`, `VerifyBackup`, `PruneBackups` and `RestoreStart` (`BACKUP_NOT_CONFIGURED`, `NO_REPOSITORY`) and `KEY_JOB` for a Gateway `BackupCancel` |
| UpgradeIncus, SetBackupSchedule, RestoreConfirm | `UNIMPLEMENTED` (reserved) |
| PepperVerify, PepperEnrol, RecordEvent | implemented |

## The backup job runner

`privd::backup` (ipc.md Part 3, sections 24 to 36) is privd's side of the repository link: given a
job kind and its spec it takes the job slot, writes the job record, opens the job's Drive session,
creates the snapshot and the ephemeral helper container, runs the sandboxed worker over the link,
relays its requests to the Drive helper (the section 30 policy on every request, SHA-256 of every
write), maps its progress, enforces liveness, deadlines and cancel, and cleans up. The client
commands of ipc.md 6.14 (W5b-1) are thin over the runner's internal API: they start jobs detached,
watch them and read the records, and no request cancel ever cancels a job.

| Item | Use |
|---|---|
| `Daemon::backups()` | the `JobRunner` (`start`, `status`, `current`, `watch`, `cancel_job`, `history`, `backoff`, `completed`, `resume_point`, `discard_resume`) |
| `JobRunner::start(JobRequest)` | admission, then the job runs in the background; returns a `JobHandle` (`status`, `watch`, `progress`, `cancel`, `finished`) |
| `Daemon::recover_backups()` | crash recovery; `serve` starts it, and `start` refuses jobs until it has finished |
| `Daemon::backup_teardown(desktops)` | what `DestroyDesktop` and `Uninstall` run first: cancels the active job, removes helpers, restore targets (all of them), sockets and records |
| `JobRunner::set_client_presence`, `upload_status`, `quota` | the upload cap (client presence, the rate, the estimate; `backup/upload.rs`) and the last quota the `BACKUP` check read (ipc.md 29) |
| `BackupHost`, `BackupEnv` | the seams (Incus and systemd; audit, flags, alerts, the desktop lock), faked in `privd::backup::testing` |

Files, all under `/var/lib/hx/backup/` (root, 0700; every write atomic): `server-id` (32 hex digits),
`uplink.json` (the smoothed uplink estimate behind the upload cap; absent or unreadable means no
estimate), and per desktop `job.json` (the slot's record, present only while a job runs or its cleanup
failed), `completed.json` (the backups privd completed: the **only** input of retention),
`resume.json` (a kept restore target), `backoff.json` (writing jobs are refused until then) and
`history.json` (the last finished job of each kind and the last successful check, what `BackupStatus`
shows; informational, a new file no older privd reads).
The exact fields are in ipc.md section 35. A record that does not parse is never reset: that
desktop refuses jobs and an administrator looks at the file.

The runner uses the unit's credentials directory for `backup-key` (ipc.md 34), `/etc/hx/creds/
drive-token.cred` only for its existence (a missing file sets `needs_attention=DRIVE_RECONNECT`
and starts nothing), `/run/hx/backup/` (root 0700, tmpfiles) for the job sockets and
`/run/hx/drive.sock`. The two `LoadCredentialEncrypted` lines and `hx-drive.socket` are enabled by
the installer's Phase 2 work (W5c); until then no job can start on a real host.

## Self-update

ipc.md 6.12 is the contract; this is how it is built (code in `update/`, `cmd/update.rs`,
`cmd/update_resume.rs`, the fetcher in `src/fetcher/`).

* **Fetch.** `systemctl start hx-update-fetcher@manifest-<channel>.service` (or `@artifact-<version>`)
  runs `hx-update-fetcher` as a dynamic user with no capabilities and only `AF_INET`/`AF_INET6`; the
  instance is its whole argument vector. It writes `manifest.json`, `manifest.json.minisig` or
  `artifact.tar.gz` into `/var/lib/hx/updates`, bind-mounted at `/var/lib/hx-update`. privd sweeps the
  directory with `unlinkat` before every fetch and reads the three fixed names only, through a
  descriptor opened once and `openat2(RESOLVE_BENEATH|NO_SYMLINKS|NO_MAGICLINKS)`, checking the open
  file (regular, one link, size). The manifest is read into memory, the artifact is copied into an
  unnamed `O_TMPFILE` in `staging/` while being hashed; nothing is read twice.
* **Verify.** minisign (prehashed only) against the keys of `release-keys/current.pub` and `next.pub`,
  compiled in; then every manifest field; then the freshness counter (`updates-state`); then, at
  `ApplyUpdate`, size and SHA-256 of the artifact against the signed manifest. A build whose key files
  say `UNPROVISIONED` verifies nothing. 1E must put the real keys there.
* **Unpack and switch.** `extract` unpacks the verified `.tar.gz` into `/usr/lib/hx/.incoming-<v>-<rand>`
  with `openat2`, renames it to `/usr/lib/hx/<v>` after checking it is complete, then points
  `previous` at the old `current` and `current` at the new one (`symlinkat` + `renameat`, atomic).
  Two versions are kept; the rest are removed when an update is confirmed.
* **Re-exec and judge.** The old process records `pending` in `updates-state`, answers
  `restarting`, restarts gatewayd and then `hx-privd.service` itself (`--no-block`; the socket unit
  keeps the socket). The **new** process runs `Daemon::resume_update` from `serve`: privd answers on
  its socket, gatewayd is active with one `MainPID` for 30 s, gatewayd's admin socket answers
  `Status`, all within 90 s of the switch. Otherwise the links flip back, both units restart again
  and `needs_attention=UPDATE_ROLLED_BACK` is set. A new privd that starts three times without
  succeeding is rolled back too, and so is one running a version other than the one switched in.
* **Not covered by `resume_update`.** A new `hx-privd` binary that cannot start at all (a missing
  library, a bad ELF) is never seen by `resume_update`. That case is the rescue helper's: see
  "The rescue helper" below. Unit files are not part of an artifact: a release that needs a changed
  unit needs the installer, not self-update.
* **Tests** never restart a unit or connect to a daemon: `FakeSystemd`, a fake health probe and the
  test keys are injected through `Daemon::set_update_deps`, which exists only with `test-support`.

### What 1E (the installer and release pipeline) must provide

* **Keys.** Real minisign public keys in `release-keys/current.pub` and `next.pub`, embedded in the installer too, and a **release-only build gate that fails while either file's content is `UNPROVISIONED`** (current at least).
* **Build.** Release binaries with `cargo build -p hx-agent --bins` only. Never `--all-targets`, `--tests` or `--workspace` with dev-dependencies: they unify the crate's own dev-dependency features (`test-support`) into the binaries.
* **Versions.** `CARGO_PKG_VERSION` of the built binaries equals the manifest `version` and the artifact's `VERSION` file (the health check compares what privd and gatewayd report with the pending version).
* **Layout.** `/usr/lib/hx/<version>/` from the same artifact, root 0755, with **relative** `current` and `previous` symlinks; `/usr/lib/hx/current/<binary>` in every unit.
* **Units.** Install `hx-update-fetcher@.service`, `var-lib-hx-updates.mount` and the updated `tmpfiles.d/hx.conf`; add an installer-written `hx-update-fetcher@.service.d/resolvers.conf` with `IPAddressAllow=` for the host's real upstream resolvers (the shipped unit allows only systemd-resolved's stubs; on Google Cloud the link-local metadata resolver needs this too).
* **Safety net.** `hx-privd.service` carries `OnFailure=hx-privd-rescue.service`, `StartLimitIntervalSec=300` and `StartLimitBurst=5` (more than `MAX_ATTEMPTS`, which a test enforces). The installer must put the `hx-privd-rescue` binary at `/usr/lib/hx-rescue/hx-privd-rescue` (root, 0755, **outside** `/usr/lib/hx`, so pruning never removes it) and install `hx-privd-rescue.service`. See "The rescue helper".
* **Release hosting.** `channel-<stable|beta>/manifest-<arch>.json` and `.minisig`, and `v<version>/hx-<version>-<arch>.tar.gz`, under the repository's releases.

## Prebuilt images (1D)

`CreateDesktop` can install from a signed prebuilt image (`src/privd/image/`, ipc.md 6.5 and 6.12).

- **`choose`** (`image/choose.rs`) is the algorithm of ipc.md 6.5 step 3; every outcome carries an
  `ImageReason` and a fixed-template reason string. `auto` builds with a reason where `prebuilt`
  fails (`FAILED_PRECONDITION` detail `IMAGE` or `POOL`, `UNAVAILABLE` for an unavailable list).
- **Keys** (`image/keys.rs`): `image-keys/{current,next}.pub`, a pair separate from the release keys,
  `UNPROVISIONED` until the maintainer supplies them. `release-build` fails to compile while either
  is unprovisioned, and with `test-image-key`; `test-image-key` adds the key of
  `HX_TEST_IMAGE_PUBKEY` for the installer VM tests and image CI. The trusted comment must be exactly
  `hx-images-manifest schema=1 arch=<arch> timestamp=<T>` (what CI signs), and its `arch` and
  `timestamp` must equal the manifest's own.
- **Fetch** (`image/fetch.rs`): jobs of `hx-image-fetcher@.service` through the `Systemd` trait
  (`start_image_job`, `image_job_state`, `stop_image_job`); chunks read through the directory
  descriptor with `openat2`, exactly the signed size, copied once into one `O_TMPFILE` in staging
  while hashing; the directory is swept before and after every job.
- **Offline** (`image/offline.rs`): `image_file` is a file name in `/var/lib/hx/import/` (root 0700)
  with the signed manifest beside it; no replay counter; the three files are unlinked after import.
- **State** (`image/state.rs`, `images-state`): highest online manifest timestamp and the imported
  `hx-img-*` images; the record is written before the import. The image is kept until `ready`, then
  deleted; `Uninstall` deletes every recorded image in both modes (step `images`).
- **Fall back** (`cmd/create.rs`): in `auto`, a failure before the post stage destroys the instance
  and the imported image and builds on the server (`FELL_BACK`) if 25 of the 45 minutes remain.
- Tests: `tests/privd_image*.rs` (online, hostile directory, offline, HTTPS with the real fetcher,
  units, uninstall). Nothing in them needs root or a real Incus.

## The rescue helper

`hx-privd-rescue` (`src/bin/hx-privd-rescue.rs`, logic in `privd::rescue`) is what
`hx-privd.service` runs through `OnFailure=` once its start limit is reached. With
`Restart=on-failure`, systemd enters "failed" only then, so a new privd that crashes at start gets
`StartLimitBurst` tries (including its own three-start rollback) before the helper runs. It takes
no arguments and reads no environment. It:

1. opens `/var/lib/hx` and `updates-state` with `O_NOFOLLOW` and requires a directory owned by root
   and not writable by others, and a regular file owned by root, mode exactly 0600, at most 1 MiB
   (anything else is refused and nothing changes);
2. reads **only** `pending.version` and `pending.previous`, both checked with the release-version
   syntax of ipc.md 6.12 rule 1 before they reach a path;
3. does nothing (exit 0) without a `pending` update: privd failed for another reason;
4. otherwise calls `Layout::restore(previous, version)`, the call `rollback_now` makes, and
   **never writes `updates-state`** (an older helper must not drop fields a newer privd added).
   If `current` names neither the failed version nor its predecessor, someone moved it since and
   the links are left alone;
5. runs `systemctl reset-failed hx-privd.service hx-privd.socket` and `systemctl start
   hx-privd.socket hx-privd.service` (absolute path, fixed argument vector, cleared environment,
   60 s timeout).

The old privd then starts with `pending` still set, finds `running_version != pending.version` and
runs `rollback_now`: bookkeeping (`rolled_back`, `UPDATE_ROLLED_BACK`) and a restart of both units
(`tests/privd_rescue.rs` runs this hand-over end to end). The helper's own unit allows 3 runs an
hour, so a privd that fails for a reason a rollback does not fix cannot loop for ever. The unit has
`ProtectSystem=strict`, `ReadWritePaths=/usr/lib/hx`, no capabilities, no network.

**Not yet seen under real systemd:** the empty capability set rests on root's connection to
systemd's private socket being authorised by uid. If a host refuses it, widen
`CapabilityBoundingSet=` in `hx-privd-rescue.service` and say why here.

## Uninstall

privd's sandbox (`ProtectSystem=strict`, no `CAP_DAC_OVERRIDE`) cannot remove units, users or
gatewayd's state, so `Uninstall` (Admin only, host lock plus every desktop lock) removes **only
what privd created**; `hx-agent uninstall` does the rest (units, `/etc/hx/creds`, `/usr/lib/hx`,
`/var/lib/hx-gatewayd`, the user, the port rule).

* **State and gate.** `/var/lib/hx/uninstall-state` (JSON: `mode`, `started`, `done` steps,
  `privd_done`, `removed`) is written first. While it exists, every Gateway command and every Admin
  mutation other than `Uninstall` answers `FAILED_PRECONDITION` with detail `UNINSTALLING`; the
  check runs before the phase gates, again when a command takes the host or a desktop lock, and in
  the background host refresh. Admin reads still work. privd never deletes the file (the CLI removes
  `/var/lib/hx` whole), so the gate survives a restart of privd.
* **Keep mode** (`keep_desktop=true`): the session-link proxy device of each registry desktop,
  only on an instance with the `user.hx.*` marker. The desktop, pool, bridge, ACL, profiles, the
  nft table, the ruleset file, the `DOCKER-USER` rules and the sysctl file stay.
* **Destroy mode** (`confirm_destroy` required): additionally `teardown::destroy_desktop` for each
  registry desktop (marker-checked, its `hx-` snapshots first), `teardown::teardown_host` with the
  compiled-in names (profiles, bridge, ACL, pool, each only with the marker), `nft delete table inet
  hx` if present, the ruleset file, both `DOCKER-USER` rules (`-C` then `-D` until `-C` fails), and
  `/etc/sysctl.d/90-hx-incus.conf`. The **live sysctl values are not reverted**: they go at the next
  boot, and the result says so (`kept`).
* **Never** touches Incus itself, units, `/etc/hx/creds` or `/var/lib/hx-gatewayd`. An object with
  our name but no marker is left alone and reported in `kept` and `warnings`. Files are unlinked
  relative to a directory descriptor opened `O_NOFOLLOW` (a symlink at the path is removed, never
  followed).
* **Idempotent and resumable.** Every step inspects the host and acts on what is there; a failed
  step leaves the state file, and calling `Uninstall` again finishes. `removed` accumulates across
  runs. Keep may become destroy; destroy to keep is refused (`UNINSTALLING`) until a destroy has
  converged (`privd_done`), after which a keep request is answered from it (`keep_desktop=false`,
  a warning) without doing anything. Incus being unreachable fails the step that needs it
  (`UNAVAILABLE`): leaving a proxy device behind would stop the desktop from starting once
  `/run/hx/link` is gone.
* **Result.** `UninstallResult { keep_desktop, removed, kept, warnings }`, at most 64 entries of 256
  bytes: `kind:name` such as `session-link:main`, `desktop:main`, `network:hxbr0`,
  `nft-table:inet hx`, `docker-user-rules:2`, `file:/etc/hx/host-firewall.nft`. Progress frames use
  stage `UNINSTALL`.

## The firewall units

`hx-host-firewall.service` and `hx-docker-user.service` are installed and enabled by the **installer**
(1E), not by privd: its sandbox cannot write unit directories. privd only writes the ruleset file
`/etc/hx/host-firewall.nft` (and loads it with `nft -f`) and applies the `DOCKER-USER` rules itself
when `SetupHost` runs.

## Test-only features

`test-support` (constructors that inject a gateway uid and fakes) and `privd-test-hooks`: a failed
`sysctl -p`, for example EPERM in a nested VM or an unprivileged container, or values that did not
take effect, become an audited warning and `SetupHostResult.sysctl_applied=false` instead of an
error. **Never in a release build**; no crate enables it, including this crate's own dev-dependency.
The release gate must reject it.

## Measuring privd's memory

`MemoryMax=` of `hx-privd.service` is a decision of its own under `mlockall` (ipc.md section 36, decision 24), so it comes from a measurement. The harness is `tests/privd_memory_measure.rs`; it is `#[ignore]`d (CI does not run it, and a plain `cargo test` of its binary skips it), moves several GiB through unix sockets and needs `ulimit -l` of at least 4 GiB (or unlimited) for the locked mappings of the default `instances` mode. Run it in release mode, one cargo at a time:

```text
cargo test --release -j 4 -p hx-agent --test privd_memory_measure -- --ignored --nocapture privd_memory_worst_case
```

It re-executes the test binary as the measured process (`privd_memory_child`, marker `HX_PRIVD_MEASURE_CHILD`), so only privd's side is measured: it calls `hardening::apply()` (`mlockall`; a failure fails the run), builds a 4-worker runtime like `bin/hx-privd.rs`, and runs 4 BACKUP jobs through the real `JobRunner` plus 8 concurrent Incus requests, while the fake workers, Drive helper and Incus live in the parent. The parent samples `/proc/<pid>/status` every 10 ms. Knobs (environment): `HX_MEASURE_INCUS` (`instances` by default: `Client::list_restore_targets()` on synthetic instance records of about 6 KiB up to the Incus cap, `MAX_BODY`, 4 MiB; `images`: `Client::list_images()`, the cheapest decode; `raw`: the body only; `off`), `HX_MEASURE_INCUS_MIB` (body size in MiB, at most the cap), `HX_MEASURE_RELAY` (`on` or `off`), `HX_MEASURE_ROUNDS` (writes per slot per job, default 3), `HX_MEASURE_INCUS_ROUNDS`. `HX_MEASURE_INCUS=off` gives the relay's CPU per GiB. The binary's text is larger than `hx-privd`'s, so the figures overestimate.

## Unit hardening

`hx-privd.service` runs as root because it drives Incus, loads nftables and writes sysctl drop-ins.
`systemd-analyze security --offline` rates it 2.8 OK. What is set and why:

* `ProtectSystem=strict` with `ReadWritePaths=/etc/hx /etc/sysctl.d`, `-/run/xtables.lock` and
  `-/usr/lib/hx` (the release directory self-update unpacks into): the only host files it writes
  besides its own `StateDirectory` and `LogsDirectory`. `/etc/hx` and
  `/run/xtables.lock` are created by tmpfiles so that the namespace setup cannot fail.
* `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_IPC_LOCK` and `IPAddressDeny=any`: nft and
  iptables; `mlockall` as a second line next to `LimitMEMLOCK=infinity`. `CAP_DAC_OVERRIDE` is gone:
  every path privd touches (state, `/etc/hx`, `/etc/sysctl.d`, block device nodes `root:disk 0660`,
  the Incus socket `root:incus-admin 0660`, `/proc`, `/sys`, the credential directory) is owned by
  root or world-readable. The daemon sends no IP packet itself. `NoNewPrivileges`, `RestrictSUIDSGID`, `LockPersonality`,
  `MemoryDenyWriteExecute`, `RestrictRealtime`, `RestrictNamespaces`,
  `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6` (iptables-legacy needs inet),
  `SystemCallFilter=@system-service`, `ProtectHome`, `PrivateTmp`, `ProtectKernelModules`,
  `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`.
* **Not set, deliberately:** `ProtectKernelTunables` (`sysctl -p` writes `/proc/sys`),
  `PrivateDevices` (blkid reads host block devices), `ProcSubset=pid` (the daemon reads
  `/proc/meminfo` and `/proc/self/mountinfo`), `PrivateNetwork` (nft and iptables act on the host
  network), `RuntimeDirectory` (it would delete `/run/hx` and the socket at stop).
* `LimitCORE=0`, `UMask=0077`, `TimeoutStopSec=60s` (a cancel waits up to 30 s).

## If `hx-host-firewall.service` fails

The unit loads `/etc/hx/host-firewall.nft` before `incus.service` but is only ordered, not required:
a failure (a bad ruleset file, `nft` missing, the kernel module not loadable) does **not** stop Incus,
so desktops can start at boot without the host ruleset. The Incus network ACL on the desktop bridge
still applies (it blocks the host's unicast addresses), but not the broadcast, multicast, link-local
and forwarding rules of the ruleset (architecture 4.2). What privd does about it: at start it
re-applies the ruleset (`refresh_host`, from what the last `SetupHost` recorded) and again after a
host address change; `GetHostInfo.host_firewall_loaded` is `false` while the table is missing, which
the installer's verification and `hx-agent status` surface; and `SetupHost` can be re-run at any
time. It does not stop desktops on its own: failing closed there would take a user's desktop down
for a host firewall fault. An administrator who wants that adds `Requires=hx-host-firewall.service`
to `incus.service` through a drop-in.

## Deviations and follow-ups

* The pepper is sealed: the unit loads it with `LoadCredentialEncrypted=` (see "The pepper") and
  does not start without `/etc/hx/creds/pepper.cred`. The plaintext `pepper.key` fallback exists
  only in non-release builds (a development run); a release build refuses to start without it.
* Host addresses are enumerated with `ip -j address show` (fixed argv, parsed with `serde_json`), not
  with a netlink socket of our own.
* Security-relevant budgets are written on every change (rarer than once a second by construction)
  rather than once a second; in-memory rate buckets are not persisted.
* `/etc/hx/privd.toml` (ipc.md section 2) is read for `[update] channel` only (a private, root-owned
  file; anything else means `stable`); the desktop cap is the compiled-in 1.
* `CreateDesktop` warns instead of failing when the host has no `hx-session` package for the distro
  (the packaging of `hx-session` and the signed artifact store are not in this release), so a desktop
  still becomes `ready`; `InstallSession` installs it later. The current-password helper ships in that
  package, so until then a current-password check outside the setup window fails closed (`INTERNAL`).
* `hx-provision` has no instance listing, disk-usage or snapshot-size API; the registry, the
  configured-size disk floor of `SetLimits` and `size_bytes: 0` follow from that.
* The automatic re-run of steps 1 to 3 of `SetupHost` (at start and 30 s after a host address
  changes) is implemented and uses what the last `SetupHost` recorded; it is covered by
  `Daemon::refresh_host` but its timing loop is not exercised by a test.
