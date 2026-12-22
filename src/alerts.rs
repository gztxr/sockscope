//! Simple rules that flag connections worth a second look. They are hints,
//! not verdicts: every one of them has legitimate explanations.

use std::net::IpAddr;

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Alert {
    pub severity: Severity,
    pub reason: &'static str,
}

const SHELLS: &[&str] =
    &["sh", "bash", "zsh", "dash", "fish", "ksh", "nc", "ncat", "netcat", "socat"];
/// Defaults of common reverse-shell and remote-access tooling.
const ODD_PORTS: &[u16] = &[1337, 4444, 5555, 6666, 9001, 31337];

/// Returns the most severe rule that matches.
pub fn check(comm: &str, exe: Option<&str>, remote: IpAddr, port: u16) -> Option<Alert> {
    let alert = |severity, reason| Some(Alert { severity, reason });
    let public = is_public(remote);

    if let Some(exe) = exe {
        if exe.starts_with("/memfd:") {
            return alert(Severity::High, "program runs from memory, not from a file");
        }
        if ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|d| exe.starts_with(d)) {
            return alert(Severity::High, "program runs from a temporary directory");
        }
    }
    let file_name = exe.and_then(|e| e.rsplit('/').next()).unwrap_or(comm);
    if public && SHELLS.contains(&file_name) {
        return alert(Severity::High, "shell or netcat talking to the internet");
    }
    if public && ODD_PORTS.contains(&port) {
        return alert(Severity::Medium, "port often used by remote-access tools");
    }
    if exe.is_some_and(|e| e.ends_with(" (deleted)")) {
        return alert(Severity::Low, "program file was deleted or upgraded");
    }
    None
}

/// Documentation ranges count as public so that demo mode can show alerts.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            let shared = a == 100 && (64..128).contains(&b); // carrier NAT, Tailscale
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || a == 0
                || shared)
        }
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn severity(comm: &str, exe: Option<&str>, ip: &str, port: u16) -> Option<Severity> {
        check(comm, exe, ip.parse().unwrap(), port).map(|a| a.severity)
    }

    #[test]
    fn normal_traffic_is_quiet() {
        assert_eq!(severity("firefox", Some("/usr/lib/firefox/firefox"), "1.1.1.1", 443), None);
        assert_eq!(severity("curl", None, "1.1.1.1", 443), None);
    }

    #[test]
    fn temp_and_memfd_programs_are_high() {
        assert_eq!(severity("x", Some("/tmp/x"), "10.0.0.1", 80), Some(Severity::High));
        assert_eq!(severity("x", Some("/memfd:x (deleted)"), "1.1.1.1", 80), Some(Severity::High));
        assert_eq!(severity("x", Some("/tmpfoo/x"), "1.1.1.1", 80), None);
    }

    #[test]
    fn shells_only_matter_on_public_addresses() {
        assert_eq!(severity("bash", Some("/usr/bin/bash"), "1.1.1.1", 443), Some(Severity::High));
        assert_eq!(severity("bash", Some("/usr/bin/bash"), "192.168.1.2", 443), None);
        assert_eq!(severity("bash", None, "1.1.1.1", 443), Some(Severity::High));
    }

    #[test]
    fn odd_ports_and_deleted_files() {
        assert_eq!(severity("x", None, "1.1.1.1", 4444), Some(Severity::Medium));
        assert_eq!(severity("x", None, "127.0.0.1", 4444), None);
        assert_eq!(
            severity("x", Some("/usr/bin/x (deleted)"), "1.1.1.1", 443),
            Some(Severity::Low)
        );
    }

    #[test]
    fn public_address_ranges() {
        for ip in [
            "10.1.1.1",
            "172.16.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "100.128.0.1", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
