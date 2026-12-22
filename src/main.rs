mod alerts;
mod enrich;
mod source;
mod tracker;
mod ui;

use std::{
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use clap::Parser;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use serde_json::json;

use enrich::{Dns, GeoIp};
use source::{Source, demo::DemoSource, ebpf::EbpfSource};
use tracker::Tracker;
use ui::App;

/// See which process is talking to whom, live, using eBPF.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Show simulated traffic. Needs no root and no eBPF.
    #[arg(long)]
    demo: bool,

    /// Look up hostnames. This sends the addresses you contact to your DNS resolver.
    #[arg(long)]
    dns: bool,

    /// Country lookup database in MaxMind format (.mmdb).
    #[arg(long, value_name = "FILE")]
    geoip: Option<PathBuf>,

    /// Milliseconds between updates.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..=60_000))]
    interval: u64,

    /// Record for this many seconds, print JSON and exit instead of opening the UI.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=86_400))]
    json: Option<u64>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let mut tracker = Tracker::default();
    tracker.geoip = args.geoip.as_deref().map(GeoIp::open).transpose()?;
    tracker.dns = args.dns.then(Dns::start);

    let mut source: Box<dyn Source> = if args.demo {
        Box::new(DemoSource::new())
    } else {
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            bail!("loading eBPF programs needs root. Try `sudo sockscope`, or `sockscope --demo`.");
        }
        Box::new(EbpfSource::load().context("could not start eBPF monitoring")?)
    };

    let interval = Duration::from_millis(args.interval);
    if let Some(seconds) = args.json {
        return record(&mut *source, &mut tracker, interval, Duration::from_secs(seconds));
    }

    let mut app = App::new(tracker, source.label());
    let mut terminal = ratatui::init();
    let result = run(&mut terminal, &mut app, &mut *source, interval);
    ratatui::restore();
    result
}

fn run(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
    source: &mut dyn Source,
    interval: Duration,
) -> Result<()> {
    let mut next_poll = Instant::now();
    while !app.quit {
        if Instant::now() >= next_poll {
            if !app.paused {
                app.tracker.update(source.poll()?, Instant::now());
            }
            next_poll = Instant::now() + interval;
        }
        terminal.draw(|frame| app.draw(frame))?;

        if event::poll(next_poll.saturating_duration_since(Instant::now()))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            app.on_key(key);
        }
    }
    Ok(())
}

/// Prints one JSON object per connection, including ones that ended meanwhile.
fn record(
    source: &mut dyn Source,
    tracker: &mut Tracker,
    interval: Duration,
    length: Duration,
) -> Result<()> {
    let end = Instant::now() + length;
    let mut seen = std::collections::HashMap::new();
    loop {
        tracker.update(source.poll()?, Instant::now());
        seen.extend(tracker.conns.iter().map(|(id, conn)| (*id, conn.clone())));
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        thread::sleep(left.min(interval));
    }

    let mut conns: Vec<_> = seen.into_values().collect();
    conns.sort_by_key(|c| std::cmp::Reverse(c.sample.tx + c.sample.rx));
    for conn in conns {
        let s = &conn.sample;
        println!(
            "{}",
            json!({
                "pid": s.pid,
                "process": s.comm,
                "exe": s.exe,
                "proto": s.id.proto.name(),
                "local_port": s.local_port,
                "remote": s.id.remote,
                "remote_port": s.id.remote_port,
                "host": s.host,
                "country": s.country,
                "tx_bytes": s.tx,
                "rx_bytes": s.rx,
                "closed": s.closed,
                "alert": conn.alert,
            })
        );
    }
    Ok(())
}
