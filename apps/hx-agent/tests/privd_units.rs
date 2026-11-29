//! The shipped systemd units and tmpfiles match docs/ipc.md section 3 and the daemon's constants.

use std::collections::BTreeMap;

use hx_agent::privd::cmd::hostsetup::docker_user_rules;
use hx_agent::privd::config::{AUDIT_LOG, FIREWALL_FILE, SOCKET_PATH, STATE_DIR, SYSCTL_FILE};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/systemd");

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// `section -> key -> every value, in order` (a unit file may repeat a key).
type Unit = BTreeMap<String, BTreeMap<String, Vec<String>>>;

fn parse(text: &str) -> Unit {
    let mut u = Unit::new();
    let mut section = String::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s.to_string();
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not a key=value line: {line}"));
        u.entry(section.clone())
            .or_default()
            .entry(k.trim().to_string())
            .or_default()
            .push(v.trim().to_string());
    }
    u
}

fn one<'a>(u: &'a Unit, section: &str, key: &str) -> &'a str {
    let v = u
        .get(section)
        .and_then(|s| s.get(key))
        .unwrap_or_else(|| panic!("[{section}] {key} is missing"));
    assert_eq!(v.len(), 1, "[{section}] {key} must appear once");
    &v[0]
}

fn words(u: &Unit, section: &str, key: &str) -> Vec<String> {
    u.get(section)
        .and_then(|s| s.get(key))
        .map(|vs| {
            vs.iter()
                .flat_map(|v| v.split_whitespace().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_socket_unit_is_exactly_ipc_md_section_3() {
    let u = parse(&read("hx-privd.socket"));
    assert_eq!(one(&u, "Socket", "ListenStream"), SOCKET_PATH);
    assert_eq!(one(&u, "Socket", "ListenStream"), "/run/hx/privd.sock");
    assert_eq!(one(&u, "Socket", "SocketUser"), "root");
    assert_eq!(one(&u, "Socket", "SocketGroup"), "hx-gatewayd");
    assert_eq!(one(&u, "Socket", "SocketMode"), "0660");
    assert_eq!(one(&u, "Socket", "Accept"), "no");
    // It orders itself after systemd-tmpfiles-setup.service, which creates /run/hx.
    assert!(words(&u, "Unit", "After").contains(&"systemd-tmpfiles-setup.service".to_string()));
    // Nothing else is listened on, and nothing widens the access.
    let socket = &u["Socket"];
    for k in socket.keys() {
        assert!(
            [
                "ListenStream",
                "SocketUser",
                "SocketGroup",
                "SocketMode",
                "Accept",
                "Service"
            ]
            .contains(&k.as_str()),
            "unexpected [Socket] key {k}"
        );
    }
}

#[test]
fn tmpfiles_creates_the_runtime_directories_of_section_3() {
    let text = read("tmpfiles.d/hx.conf");
    let lines: Vec<Vec<&str>> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect())
        .collect();
    assert!(lines.contains(&vec!["d", "/run/hx", "0755", "root", "root", "-"]));
    assert!(lines.contains(&vec![
        "d",
        "/run/hx/link",
        "0750",
        "root",
        "hx-gatewayd",
        "-"
    ]));
    // The repository link's sockets (docs/ipc.md 24): root only.
    assert!(lines.contains(&vec!["d", "/run/hx/backup", "0700", "root", "root", "-"]));
    // No other path is created under /run/hx, and nothing is removed.
    for l in &lines {
        assert!(matches!(l[0], "d" | "f"), "unexpected tmpfiles type {l:?}");
        if l[1].starts_with("/run/hx") {
            assert!(
                matches!(l[1], "/run/hx" | "/run/hx/link" | "/run/hx/backup"),
                "{l:?}"
            );
        }
    }
}

#[test]
fn the_service_is_root_hardened_and_matches_the_daemons_paths() {
    let u = parse(&read("hx-privd.service"));
    assert_eq!(one(&u, "Service", "User"), "root");
    assert_eq!(one(&u, "Unit", "Requires"), "hx-privd.socket");
    assert!(words(&u, "Unit", "After").contains(&"hx-privd.socket".to_string()));
    // ipc.md 5.2: mlockall must succeed and no core file.
    assert_eq!(one(&u, "Service", "LimitMEMLOCK"), "infinity");
    assert_eq!(one(&u, "Service", "LimitCORE"), "0");
    // Decision 24: a hard cap from the measurement (2 x (284 + 192) MiB, rounded up to 1 GiB), and no
    // MemoryHigh (locked pages cannot be reclaimed) or swap setting (mlockall already prevents swap).
    assert_eq!(one(&u, "Service", "MemoryMax"), "1G");
    for k in ["MemoryHigh", "MemorySwapMax", "MemoryLow", "MemoryMin"] {
        assert!(!u["Service"].contains_key(k), "{k} must not be set");
    }
    // State and audit log directories are the daemon's constants.
    assert_eq!(STATE_DIR, "/var/lib/hx");
    assert_eq!(one(&u, "Service", "StateDirectory"), "hx");
    assert_eq!(one(&u, "Service", "StateDirectoryMode"), "0700");
    assert_eq!(AUDIT_LOG, "/var/log/hx/audit.log");
    assert_eq!(one(&u, "Service", "LogsDirectory"), "hx");
    // The unit must not own /run/hx (RuntimeDirectory would delete it at stop, with the socket).
    assert!(!u["Service"].contains_key("RuntimeDirectory"));
    // Files the daemon writes outside its own directories are in ReadWritePaths.
    assert_eq!(one(&u, "Service", "ProtectSystem"), "strict");
    let rw = words(&u, "Service", "ReadWritePaths");
    for path in [FIREWALL_FILE, SYSCTL_FILE] {
        let dir = std::path::Path::new(path)
            .parent()
            .unwrap()
            .to_str()
            .unwrap();
        assert!(rw.iter().any(|p| p == dir), "{dir} must be writable");
    }
    // Hardening that must stay on.
    for (k, v) in [
        ("NoNewPrivileges", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("LockPersonality", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("RestrictRealtime", "yes"),
        ("RestrictNamespaces", "yes"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
    ] {
        assert_eq!(one(&u, "Service", k), v, "{k}");
    }
    // Hardening that would break sysctl, blkid or nft stays off.
    for k in [
        "ProtectKernelTunables",
        "PrivateDevices",
        "PrivateNetwork",
        "ProcSubset",
    ] {
        assert!(
            !u["Service"].contains_key(k),
            "{k} would break the daemon's work"
        );
    }
    // Capabilities: only what nft, iptables, blkid and mlockall need.
    let caps = words(&u, "Service", "CapabilityBoundingSet");
    assert!(!caps.is_empty());
    for c in &caps {
        assert!(
            ["CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK"].contains(&c.as_str()),
            "{c}"
        );
    }
    // N7: the pepper comes from a systemd credential; so do the backup key and privd's sealing key
    // (docs/ipc.md decisions 34 and 37): all three lines are always there, in this order, plain.
    assert_eq!(
        u["Service"]["LoadCredentialEncrypted"],
        [
            "pepper:/etc/hx/creds/pepper.cred",
            "backup-key:/etc/hx/creds/backup-key.cred",
            "privd-recipient:/etc/hx/creds/privd-recipient.cred"
        ]
    );
    // N10: no packet leaves or reaches the daemon itself, and DAC_OVERRIDE is gone.
    assert_eq!(one(&u, "Service", "IPAddressDeny"), "any");
    assert!(
        !words(&u, "Service", "CapabilityBoundingSet").contains(&"CAP_DAC_OVERRIDE".to_string())
    );
    // No environment is passed and the command is not a shell line (ipc.md 5.2, 7 rule 3).
    assert!(!u["Service"].contains_key("Environment"));
    assert!(!u["Service"].contains_key("EnvironmentFile"));
    let exec = one(&u, "Service", "ExecStart");
    assert_eq!(exec, "/usr/lib/hx/current/hx-privd");
}

#[test]
fn the_host_firewall_unit_loads_the_file_privd_writes_before_incus() {
    let u = parse(&read("hx-host-firewall.service"));
    let exec = one(&u, "Service", "ExecStart");
    assert_eq!(exec, format!("/usr/sbin/nft -f {FIREWALL_FILE}"));
    assert!(words(&u, "Unit", "Before").contains(&"incus.service".to_string()));
    assert_eq!(one(&u, "Service", "Type"), "oneshot");
}

#[test]
fn the_docker_user_unit_applies_the_rules_privd_applies() {
    let u = parse(&read("hx-docker-user.service"));
    let exec = one(&u, "Service", "ExecStart").to_string();
    for rule in docker_user_rules("hxbr0") {
        let joined = rule.join(" ");
        assert!(
            exec.contains(&format!("-C DOCKER-USER {joined}")),
            "check of `{joined}` missing"
        );
        assert!(
            exec.contains(&format!("-I DOCKER-USER 1 {joined}")),
            "insert of `{joined}` missing"
        );
    }
    assert!(words(&u, "Unit", "After").contains(&"docker.service".to_string()));
    // L5: it follows Docker and never pulls it in.
    assert!(!u["Unit"].contains_key("Requires"));
    assert!(!u["Unit"].contains_key("Wants"));
    assert_eq!(words(&u, "Unit", "PartOf"), ["docker.service"]);
    assert_eq!(words(&u, "Install", "WantedBy"), ["docker.service"]);
}

#[test]
fn m2_the_audit_log_is_rotated_with_a_sighup_to_privd() {
    let text = read("logrotate.d/hx-audit");
    assert!(text.contains(AUDIT_LOG));
    assert!(text.contains("create 0640 root root"));
    assert!(text.contains("postrotate"));
    assert!(text.contains("--signal=HUP hx-privd.service"));
}

#[test]
fn the_privd_service_hands_a_failed_update_to_the_rescue_helper() {
    use hx_agent::privd::cmd::update_resume::MAX_ATTEMPTS;
    let u = parse(&read("hx-privd.service"));
    assert_eq!(
        words(&u, "Unit", "OnFailure"),
        ["hx-privd-rescue.service"],
        "OnFailure must name the helper and nothing else"
    );
    assert_eq!(one(&u, "Unit", "StartLimitIntervalSec"), "300");
    let burst: u32 = one(&u, "Unit", "StartLimitBurst").parse().unwrap();
    // privd's own crash-loop rollback needs MAX_ATTEMPTS starts first; systemd must not give up
    // before that.
    assert!(
        burst > MAX_ATTEMPTS,
        "StartLimitBurst {burst} must exceed MAX_ATTEMPTS {MAX_ATTEMPTS}"
    );
    assert_eq!(burst, 5);
    // The limit only ever fires with Restart= in play.
    assert_eq!(one(&u, "Service", "Restart"), "on-failure");
    // The options are in [Unit]: in [Service] systemd ignores them (with a warning).
    assert!(!u["Service"].contains_key("StartLimitBurst"));
    assert!(!u["Service"].contains_key("StartLimitIntervalSec"));
}

#[test]
fn the_rescue_unit_is_a_locked_down_oneshot_that_can_only_move_the_release_links() {
    let u = parse(&read("hx-privd-rescue.service"));
    assert_eq!(one(&u, "Service", "Type"), "oneshot");
    // Outside /usr/lib/hx, so that pruning and updates never touch it.
    assert_eq!(
        one(&u, "Service", "ExecStart"),
        "/usr/lib/hx-rescue/hx-privd-rescue"
    );
    assert!(
        !one(&u, "Service", "ExecStart").starts_with("/usr/lib/hx/"),
        "the helper must live outside the release directory"
    );
    assert_eq!(one(&u, "Service", "User"), "root");
    // The release directory is the only writable path.
    assert_eq!(one(&u, "Service", "ProtectSystem"), "strict");
    assert_eq!(words(&u, "Service", "ReadWritePaths"), ["/usr/lib/hx"]);
    // No arguments, no environment, no shell line.
    for k in ["Environment", "EnvironmentFile", "PassEnvironment"] {
        assert!(!u["Service"].contains_key(k), "{k}");
    }
    assert!(!one(&u, "Service", "ExecStart").contains(' '));
    // No capability at all, and nothing that could regain one.
    assert_eq!(one(&u, "Service", "CapabilityBoundingSet"), "");
    assert_eq!(one(&u, "Service", "AmbientCapabilities"), "");
    for (k, v) in [
        ("NoNewPrivileges", "yes"),
        ("PrivateNetwork", "yes"),
        ("PrivateDevices", "yes"),
        ("PrivateTmp", "yes"),
        ("ProtectHome", "yes"),
        ("MemoryDenyWriteExecute", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("RestrictNamespaces", "yes"),
        ("LockPersonality", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectControlGroups", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("IPAddressDeny", "any"),
    ] {
        assert_eq!(one(&u, "Service", k), v, "{k}");
    }
    // A loop is bounded: it cannot restart privd more than 3 times an hour.
    assert_eq!(one(&u, "Unit", "StartLimitIntervalSec"), "3600");
    assert_eq!(one(&u, "Unit", "StartLimitBurst"), "3");
    // Nothing installs or pulls it in except OnFailure= of the privd unit.
    assert!(!u.contains_key("Install"));
    assert!(!u["Unit"].contains_key("Requires") && !u["Unit"].contains_key("Wants"));
    // The two ends agree.
    let privd = parse(&read("hx-privd.service"));
    assert_eq!(
        words(&privd, "Unit", "OnFailure"),
        ["hx-privd-rescue.service"]
    );
}

#[test]
fn the_rescue_helper_restarts_exactly_the_privd_units_with_fixed_arguments() {
    use hx_agent::privd::rescue::{RESET_ARGS, START_ARGS};
    for args in [RESET_ARGS, START_ARGS] {
        for a in &args[1..] {
            assert!(
                ["hx-privd.service", "hx-privd.socket"].contains(a),
                "{a} is not a privd unit"
            );
        }
    }
    assert_eq!(RESET_ARGS[0], "reset-failed");
    assert_eq!(START_ARGS[0], "start");
}

// ----- the sealing unit (docs/ipc.md section 2.2, decision 30) ---------------------------------

#[test]
fn the_credseal_socket_is_root_only_one_instance_per_connection_and_always_enabled() {
    use hx_agent::install::units::{self, Enable};
    let u = parse(&read("hx-credseal.socket"));
    assert_eq!(one(&u, "Socket", "ListenStream"), "/run/hx/credseal.sock");
    assert_eq!(one(&u, "Socket", "SocketUser"), "root");
    assert_eq!(one(&u, "Socket", "SocketMode"), "0600");
    assert_eq!(one(&u, "Socket", "Accept"), "yes");
    assert_eq!(one(&u, "Socket", "MaxConnections"), "2");
    // No group or other access can be added, and the template is the service (no Service= line).
    assert!(!u["Socket"].contains_key("SocketGroup"));
    assert!(!u["Socket"].contains_key("Service"));
    // /run/hx comes from tmpfiles.
    assert!(words(&u, "Unit", "After").contains(&"systemd-tmpfiles-setup.service".to_string()));
    // Only the socket is enabled, and always (not conditional on drive-client.json).
    assert_eq!(
        units::find("hx-credseal.socket").unwrap().enable,
        Enable::Now
    );
    assert_eq!(
        units::find("hx-credseal@.service").unwrap().enable,
        Enable::No,
        "the template is started by a connection and never enabled"
    );
}

#[test]
fn the_credseal_instance_runs_one_fixed_command_with_the_documented_hardening() {
    let u = parse(&read("hx-credseal@.service"));
    let s = &u["Service"];
    // One fixed command: nothing in a connection can change the argv, the name, the key mode or
    // the output. No instance specifier reaches it, and there is no environment.
    assert_eq!(
        one(&u, "Service", "ExecStart"),
        "/usr/bin/systemd-creds encrypt --name=drive-token - -"
    );
    assert!(!one(&u, "Service", "ExecStart").contains('%'));
    for k in ["Environment", "EnvironmentFile", "PassEnvironment"] {
        assert!(!s.contains_key(k), "{k}");
    }
    assert!(
        !one(&u, "Service", "ExecStart").contains("--with-key"),
        "the key mode stays at its default"
    );
    assert_eq!(one(&u, "Service", "StandardInput"), "socket");
    assert_eq!(one(&u, "Service", "StandardOutput"), "socket");
    // A systemd-creds warning must never land in the ciphertext stream.
    assert_eq!(one(&u, "Service", "StandardError"), "journal");
    assert_eq!(one(&u, "Service", "User"), "root");
    // The one capability, to open the TPM device; not the tss group (a missing group fails the start).
    assert_eq!(
        one(&u, "Service", "CapabilityBoundingSet"),
        "CAP_DAC_OVERRIDE"
    );
    assert!(!s.contains_key("SupplementaryGroups"));
    // The device policy: the resource-manager node only.
    assert_eq!(one(&u, "Service", "DevicePolicy"), "closed");
    assert_eq!(one(&u, "Service", "DeviceAllow"), "/dev/tpmrm0 rw");
    for (k, v) in [
        ("NoNewPrivileges", "yes"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "yes"),
        ("PrivateTmp", "yes"),
        ("PrivateNetwork", "yes"),
        ("IPAddressDeny", "any"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("SystemCallFilter", "@system-service"),
        ("SystemCallArchitectures", "native"),
        ("MemoryDenyWriteExecute", "yes"),
        ("LockPersonality", "yes"),
        ("RestrictNamespaces", "yes"),
        ("RestrictSUIDSGID", "yes"),
        ("RestrictRealtime", "yes"),
        ("ProtectKernelTunables", "yes"),
        ("ProtectKernelModules", "yes"),
        ("ProtectKernelLogs", "yes"),
        ("ProtectControlGroups", "yes"),
        ("ProtectClock", "yes"),
        ("ProtectHostname", "yes"),
        ("ProtectProc", "invisible"),
        ("KeyringMode", "private"),
        ("LimitCORE", "0"),
        ("MemoryMax", "64M"),
        ("RuntimeMaxSec", "20"),
        ("CollectMode", "inactive-or-failed"),
        ("PrivateIPC", "yes"),
    ] {
        assert_eq!(one(&u, "Service", k), v, "{k}");
    }
    // The agent's own directories are out of sight (systemd-creds needs the credential store key
    // and the TPM, not these).
    assert_eq!(
        words(&u, "Service", "InaccessiblePaths"),
        ["-/etc/hx", "-/var/lib/hx", "-/var/lib/hx-gatewayd"],
        "each with the - prefix: a missing path must not fail the unit"
    );
    // It writes nothing and installs nothing: no writable path, no [Install] section.
    assert!(!s.contains_key("ReadWritePaths"));
    assert!(!u.contains_key("Install"));
}
