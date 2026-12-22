//! Turns running totals into connections, rates and history.

use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

use crate::{
    alerts::{self, Alert},
    enrich::{self, Dns, GeoIp},
    source::{FlowId, Sample},
};

/// Closed connections stay visible briefly so short ones can be noticed.
const LINGER: Duration = Duration::from_secs(5);
const HISTORY: usize = 120;

#[derive(Clone, Debug)]
pub struct Conn {
    pub sample: Sample,
    pub tx_rate: f64,
    pub rx_rate: f64,
    pub closed_at: Option<Instant>,
    pub alert: Option<Alert>,
}

impl Conn {
    pub fn rate(&self) -> f64 {
        self.tx_rate + self.rx_rate
    }

    pub fn remote_name(&self) -> String {
        match &self.sample.host {
            Some(host) => host.clone(),
            None if self.sample.id.remote.is_unspecified() => "*".into(),
            None => self.sample.id.remote.to_string(),
        }
    }
}

#[derive(Default)]
pub struct Tracker {
    pub conns: HashMap<FlowId, Conn>,
    /// (up, down) in bytes per second, oldest first.
    pub history: VecDeque<(f64, f64)>,
    pub geoip: Option<GeoIp>,
    pub dns: Option<Dns>,
    last_update: Option<Instant>,
}

impl Tracker {
    pub fn update(&mut self, samples: Vec<Sample>, now: Instant) {
        let dt = self.last_update.map(|t| now.duration_since(t).as_secs_f64());
        self.last_update = Some(now);
        // The first reading has no previous one to compare with.
        let per_second = |bytes: u64| dt.filter(|d| *d > 0.0).map_or(0.0, |d| bytes as f64 / d);

        for conn in self.conns.values_mut() {
            conn.tx_rate = 0.0;
            conn.rx_rate = 0.0;
        }

        for mut sample in samples {
            let previous = self.conns.get(&sample.id);
            let (old_tx, old_rx) = previous.map_or((0, 0), |c| (c.sample.tx, c.sample.rx));
            if let Some(previous) = previous {
                sample.exe = previous.sample.exe.clone();
                sample.host = previous.sample.host.clone();
                sample.country = previous.sample.country.clone();
            } else {
                sample.exe = sample.exe.or_else(|| enrich::exe_path(sample.pid));
                sample.country =
                    sample.country.or_else(|| self.geoip.as_ref()?.country(sample.id.remote));
            }

            let conn = Conn {
                tx_rate: per_second(sample.tx.saturating_sub(old_tx)),
                rx_rate: per_second(sample.rx.saturating_sub(old_rx)),
                closed_at: sample.closed.then_some(now),
                alert: alerts::check(
                    &sample.comm,
                    sample.exe.as_deref(),
                    sample.id.remote,
                    sample.id.remote_port,
                ),
                sample,
            };
            self.conns.insert(conn.sample.id, conn);
        }

        if let Some(dns) = &mut self.dns {
            for conn in self.conns.values_mut().filter(|c| c.sample.host.is_none()) {
                conn.sample.host = dns.name(conn.sample.id.remote);
            }
        }

        self.conns.retain(|_, c| c.closed_at.is_none_or(|t| now.duration_since(t) < LINGER));

        self.history.push_back(self.total_rate());
        if self.history.len() > HISTORY {
            self.history.pop_front();
        }
    }

    pub fn total_rate(&self) -> (f64, f64) {
        self.conns.values().fold((0.0, 0.0), |(up, down), c| (up + c.tx_rate, down + c.rx_rate))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::source::Proto;

    pub fn sample(socket: u64, pid: u32, tx: u64, rx: u64, closed: bool) -> Sample {
        Sample {
            id: FlowId {
                socket,
                start_ns: 1,
                remote: "192.0.2.1".parse().unwrap(),
                remote_port: 443,
                proto: Proto::Tcp,
            },
            pid,
            comm: format!("proc{pid}"),
            local_port: 5000,
            tx,
            rx,
            closed,
            exe: Some("/usr/bin/x".into()),
            host: None,
            country: None,
        }
    }

    #[test]
    fn rates_come_from_differences() {
        let (mut t, start) = (Tracker::default(), Instant::now());
        t.update(vec![sample(1, 1, 1000, 0, false)], start);
        assert_eq!(t.total_rate(), (0.0, 0.0));
        t.update(vec![sample(1, 1, 3000, 500, false)], start + Duration::from_secs(2));
        assert_eq!(t.total_rate(), (1000.0, 250.0));
        t.update(vec![sample(1, 1, 3000, 500, false)], start + Duration::from_secs(3));
        assert_eq!(t.total_rate(), (0.0, 0.0));
    }

    #[test]
    fn short_connections_are_counted_then_expire() {
        let (mut t, start) = (Tracker::default(), Instant::now());
        t.update(vec![], start);
        t.update(vec![sample(1, 1, 100, 900, true)], start + Duration::from_secs(1));
        assert_eq!(t.total_rate(), (100.0, 900.0));
        t.update(vec![], start + Duration::from_secs(2));
        assert_eq!((t.conns.len(), t.total_rate()), (1, (0.0, 0.0)));
        t.update(vec![], start + Duration::from_secs(7));
        assert!(t.conns.is_empty());
    }

    #[test]
    fn history_is_bounded() {
        let (mut t, start) = (Tracker::default(), Instant::now());
        for i in 0..500 {
            t.update(vec![], start + Duration::from_secs(i));
        }
        assert_eq!(t.history.len(), HISTORY);
    }
}
