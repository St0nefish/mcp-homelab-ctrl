//! Linux capability names, as docker's `cap_add` takes them (§10.4, §10.6).
//!
//! The one vocabulary the tenant allowance's `cap_add` validation, the compose
//! content check and the privileged-container definition all read, so a capability
//! is spelled and judged the same way by each.

/// Every Linux capability, without docker's `CAP_` prefix.
pub const CAPABILITIES: &[&str] = &[
    "AUDIT_CONTROL",
    "AUDIT_READ",
    "AUDIT_WRITE",
    "BLOCK_SUSPEND",
    "BPF",
    "CHECKPOINT_RESTORE",
    "CHOWN",
    "DAC_OVERRIDE",
    "DAC_READ_SEARCH",
    "FOWNER",
    "FSETID",
    "IPC_LOCK",
    "IPC_OWNER",
    "KILL",
    "LEASE",
    "LINUX_IMMUTABLE",
    "MAC_ADMIN",
    "MAC_OVERRIDE",
    "MKNOD",
    "NET_ADMIN",
    "NET_BIND_SERVICE",
    "NET_BROADCAST",
    "NET_RAW",
    "PERFMON",
    "SETFCAP",
    "SETGID",
    "SETPCAP",
    "SETUID",
    "SYS_ADMIN",
    "SYS_BOOT",
    "SYS_CHROOT",
    "SYS_MODULE",
    "SYS_NICE",
    "SYS_PACCT",
    "SYS_PTRACE",
    "SYS_RAWIO",
    "SYS_RESOURCE",
    "SYS_TIME",
    "SYS_TTY_CONFIG",
    "SYSLOG",
    "WAKE_ALARM",
];

/// Added capabilities that make a container privileged (§10.6), without
/// docker's `CAP_` prefix. Each is a known route from inside the container
/// to the host or past its file permissions: mounts and namespaces
/// (`SYS_ADMIN`), tracing host-visible processes (`SYS_PTRACE`), loading
/// kernel modules (`SYS_MODULE`), raw device and I/O-port access
/// (`SYS_RAWIO`), rebooting the host or loading a new kernel (`SYS_BOOT`),
/// reading any file by handle (`DAC_READ_SEARCH`), ignoring file permission
/// checks on whatever is mounted (`DAC_OVERRIDE`), and kernel BPF programs
/// (`BPF`). `ALL` counts too. A capability that only reconfigures the
/// container's own namespaces (`NET_ADMIN`, `NET_RAW`) or its own clock and
/// ownership bookkeeping (`SYS_TIME`, `CHOWN`) is not listed.
pub const PRIVILEGED_CAPS: &[&str] = &[
    "SYS_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "SYS_RAWIO",
    "SYS_BOOT",
    "DAC_READ_SEARCH",
    "DAC_OVERRIDE",
    "BPF",
    "ALL",
];

/// A capability as docker reads it (`CAP_SYS_ADMIN`, `sys_admin`, any case,
/// with or without the prefix), in the form [`CAPABILITIES`] spells it.
/// Anything else is returned upper-cased and matches nothing there.
pub fn bare(cap: &str) -> String {
    let up = cap.to_ascii_uppercase();
    match up.strip_prefix("CAP_") {
        Some(rest) => rest.to_string(),
        None => up,
    }
}

/// Whether an added capability as docker reads it is one of
/// [`PRIVILEGED_CAPS`].
pub fn is_privileged_cap(cap: &str) -> bool {
    PRIVILEGED_CAPS.contains(&bare(cap).as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_bare_upper_case_and_privileged_ones_are_capabilities() {
        for c in CAPABILITIES {
            assert_eq!(bare(c), *c);
        }
        for c in PRIVILEGED_CAPS.iter().filter(|c| **c != "ALL") {
            assert!(CAPABILITIES.contains(c), "{c}");
        }
        assert_eq!(bare("cap_net_admin"), "NET_ADMIN");
        assert_eq!(bare("Net_Admin"), "NET_ADMIN");
        assert!(is_privileged_cap("CAP_SYS_ADMIN"));
        assert!(is_privileged_cap("all"));
        assert!(!is_privileged_cap("NET_ADMIN"));
    }
}
