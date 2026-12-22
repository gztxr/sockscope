//! Simulated traffic for screenshots and for trying the UI without root.
//! Addresses come from the ranges reserved for documentation (RFC 5737).

use std::time::Instant;

use anyhow::Result;

use super::{FlowId, Proto, Sample, Source};

struct Peer {
    pid: u32,
    comm: &'static str,
    exe: &'static str,
    ip: &'static str,
    port: u16,
    proto: Proto,
    host: &'static str,
    country: &'static str,
    /// Typical bytes per second: up, down.
    rate: (f64, f64),
}

#[rustfmt::skip]
const PEERS: &[Peer] = &[
    Peer { pid: 2211, comm: "firefox", exe: "/usr/lib/firefox/firefox", ip: "203.0.113.10", port: 443, proto: Proto::Udp, host: "video.example.com", country: "US", rate: (42e3, 3.4e6) },
    Peer { pid: 2211, comm: "firefox", exe: "/usr/lib/firefox/firefox", ip: "203.0.113.24", port: 443, proto: Proto::Tcp, host: "cdn.example.net", country: "NL", rate: (4e3, 210e3) },
    Peer { pid: 2211, comm: "firefox", exe: "/usr/lib/firefox/firefox", ip: "198.51.100.7", port: 443, proto: Proto::Tcp, host: "news.example.org", country: "GB", rate: (1e3, 18e3) },
    Peer { pid: 3120, comm: "pacman", exe: "/usr/bin/pacman", ip: "198.51.100.80", port: 443, proto: Proto::Tcp, host: "mirror.example.de", country: "DE", rate: (15e3, 1.9e6) },
    Peer { pid: 1874, comm: "spotify", exe: "/opt/spotify/spotify", ip: "203.0.113.77", port: 4070, proto: Proto::Tcp, host: "audio.example.com", country: "SE", rate: (2e3, 41e3) },
    Peer { pid: 4402, comm: "ssh", exe: "/usr/bin/ssh", ip: "192.0.2.15", port: 22, proto: Proto::Tcp, host: "build.example.org", country: "FI", rate: (900.0, 3e3) },
    Peer { pid: 5190, comm: "rclone", exe: "/usr/bin/rclone", ip: "192.0.2.200", port: 443, proto: Proto::Tcp, host: "backup.example.net", country: "FR", rate: (820e3, 9e3) },
    Peer { pid: 611, comm: "systemd-resolve", exe: "/usr/lib/systemd/systemd-resolved", ip: "192.0.2.53", port: 53, proto: Proto::Udp, host: "dns.example.net", country: "CH", rate: (300.0, 700.0) },
    Peer { pid: 6666, comm: "kworker-upd", exe: "/tmp/.x/kworker-upd", ip: "203.0.113.166", port: 4444, proto: Proto::Tcp, host: "", country: "??", rate: (6e3, 400.0) },
];

pub struct DemoSource {
    totals: Vec<(f64, f64)>,
    started: Instant,
    last: Instant,
    rng: u64,
}

impl DemoSource {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            totals: vec![(0.0, 0.0); PEERS.len()],
            started: now,
            last: now,
            rng: 0x9e37_79b9_7f4a_7c15,
        }
    }

    /// xorshift64, scaled to 0..1.
    fn random(&mut self) -> f64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        (self.rng >> 11) as f64 / (1u64 << 53) as f64
    }
}

impl Source for DemoSource {
    fn label(&self) -> &'static str {
        "DEMO DATA"
    }

    fn poll(&mut self) -> Result<Vec<Sample>> {
        let dt = self.last.elapsed().as_secs_f64();
        self.last = Instant::now();
        let t = self.started.elapsed().as_secs_f64();

        let mut out = Vec::new();
        for (i, peer) in PEERS.iter().enumerate() {
            // The suspicious process shows up a few seconds in.
            if peer.port == 4444 && t < 4.0 {
                continue;
            }
            let wave = 0.7 + 0.5 * (t * 0.35 + i as f64 * 1.7).sin();
            let (up, down) = (self.random(), self.random());
            self.totals[i].0 += peer.rate.0 * wave * (0.4 + 1.2 * up) * dt;
            self.totals[i].1 += peer.rate.1 * wave * (0.4 + 1.2 * down) * dt;
            out.push(Sample {
                id: FlowId {
                    socket: i as u64,
                    start_ns: 0,
                    remote: peer.ip.parse()?,
                    remote_port: peer.port,
                    proto: peer.proto,
                },
                pid: peer.pid,
                comm: peer.comm.into(),
                local_port: 40000 + i as u16 * 37,
                tx: self.totals[i].0 as u64,
                rx: self.totals[i].1 as u64,
                closed: false,
                exe: Some(peer.exe.into()),
                host: (!peer.host.is_empty()).then(|| peer.host.into()),
                country: Some(peer.country.into()),
            });
        }
        Ok(out)
    }
}
