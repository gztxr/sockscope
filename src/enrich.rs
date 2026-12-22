//! Facts the kernel does not give us: executable path, hostname, country.

use std::{
    collections::HashMap,
    net::IpAddr,
    path::Path,
    sync::mpsc::{Receiver, Sender, channel},
    thread,
};

use anyhow::{Context, Result};
use maxminddb::{Reader, path};

/// Process names, paths and DNS answers can be chosen by an attacker. Strip
/// control characters so they cannot drive the terminal.
pub fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

pub fn exe_path(pid: u32) -> Option<String> {
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    Some(printable(&path.to_string_lossy()))
}

pub struct GeoIp(Reader<Vec<u8>>);

impl GeoIp {
    pub fn open(file: &Path) -> Result<Self> {
        Reader::open_readfile(file)
            .map(Self)
            .with_context(|| format!("could not open GeoIP database {}", file.display()))
    }

    pub fn country(&self, ip: IpAddr) -> Option<String> {
        let code: Option<&str> =
            self.0.lookup(ip).ok()?.decode_path(&path!["country", "iso_code"]).ok()?;
        code.map(printable)
    }
}

/// Reverse DNS on a worker thread, so a slow resolver never blocks the UI.
pub struct Dns {
    cache: HashMap<IpAddr, Option<String>>,
    requests: Sender<IpAddr>,
    answers: Receiver<(IpAddr, Option<String>)>,
}

impl Dns {
    pub fn start() -> Self {
        let (requests, incoming) = channel::<IpAddr>();
        let (outgoing, answers) = channel();
        thread::spawn(move || {
            for ip in incoming {
                let name = dns_lookup::lookup_addr(&ip)
                    .ok()
                    // The resolver echoes the address back when there is no name.
                    .filter(|name| name.parse::<IpAddr>().is_err())
                    .map(|name| printable(&name));
                if outgoing.send((ip, name)).is_err() {
                    break;
                }
            }
        });
        Self { cache: HashMap::new(), requests, answers }
    }

    /// Returns the cached name, queueing a lookup the first time.
    pub fn name(&mut self, ip: IpAddr) -> Option<String> {
        self.cache.extend(self.answers.try_iter());
        if let Some(known) = self.cache.get(&ip) {
            return known.clone();
        }
        self.cache.insert(ip, None);
        if !ip.is_unspecified() && !ip.is_loopback() {
            let _ = self.requests.send(ip);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_strips_control_characters() {
        assert_eq!(printable("ok\x1b[31m\n"), "ok\u{fffd}[31m\u{fffd}");
    }

    #[test]
    fn exe_path_finds_this_process() {
        assert!(exe_path(std::process::id()).unwrap().contains("sockscope"));
        assert_eq!(exe_path(u32::MAX), None);
    }
}
