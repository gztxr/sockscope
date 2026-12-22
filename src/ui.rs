//! Terminal interface: state, key handling and drawing.

use std::collections::HashMap;

use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    symbols::Marker,
    text::{Line, Span},
    widgets::{
        Axis, Block, BorderType, Cell, Chart, Dataset, GraphType, Paragraph, Row, Table, TableState,
    },
};

use crate::{
    alerts::Severity,
    enrich::Dns,
    tracker::{Conn, Tracker},
};

const UP: Color = Color::Magenta;
const DOWN: Color = Color::Cyan;
const DIM: Color = Color::DarkGray;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View {
    Connections,
    Processes,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Rate,
    Total,
    Name,
}

impl Sort {
    fn next(self) -> Self {
        match self {
            Sort::Rate => Sort::Total,
            Sort::Total => Sort::Name,
            Sort::Name => Sort::Rate,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Sort::Rate => "rate",
            Sort::Total => "total",
            Sort::Name => "name",
        }
    }
}

pub struct App {
    pub tracker: Tracker,
    source: &'static str,
    view: View,
    sort: Sort,
    filter: String,
    editing_filter: bool,
    /// Set after pressing enter on a process.
    only_pid: Option<u32>,
    pub paused: bool,
    pub quit: bool,
    table: TableState,
}

/// All connections of one process added together.
struct Process {
    pid: u32,
    comm: String,
    exe: String,
    conns: usize,
    tx_rate: f64,
    rx_rate: f64,
    total: u64,
    severity: Option<Severity>,
}

impl App {
    pub fn new(tracker: Tracker, source: &'static str) -> Self {
        Self {
            tracker,
            source,
            view: View::Connections,
            sort: Sort::Rate,
            filter: String::new(),
            editing_filter: false,
            only_pid: None,
            paused: false,
            quit: false,
            table: TableState::default().with_selected(0),
        }
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.editing_filter {
            match key.code {
                KeyCode::Enter => self.editing_filter = false,
                KeyCode::Esc => {
                    self.editing_filter = false;
                    self.filter.clear();
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('p') | KeyCode::Char(' ') => self.paused = !self.paused,
            KeyCode::Char('s') => self.sort = self.sort.next(),
            KeyCode::Char('/') => self.editing_filter = true,
            KeyCode::Char('n') => {
                if self.tracker.dns.is_none() {
                    self.tracker.dns = Some(Dns::start());
                }
            }
            KeyCode::Char('j') | KeyCode::Down => self.table.select_next(),
            KeyCode::Char('k') | KeyCode::Up => self.table.select_previous(),
            KeyCode::Char('g') | KeyCode::Home => self.table.select_first(),
            KeyCode::Char('G') | KeyCode::End => self.table.select_last(),
            KeyCode::Tab => {
                self.only_pid = None;
                self.switch(match self.view {
                    View::Connections => View::Processes,
                    View::Processes => View::Connections,
                });
            }
            KeyCode::Enter if self.view == View::Processes => {
                let selected = self.table.selected().unwrap_or(0);
                self.only_pid = self.processes().get(selected).map(|p| p.pid);
                self.switch(View::Connections);
            }
            KeyCode::Esc => {
                self.filter.clear();
                if self.only_pid.take().is_some() {
                    self.switch(View::Processes);
                }
            }
            _ => {}
        }
    }

    fn switch(&mut self, view: View) {
        self.view = view;
        self.table.select(Some(0));
    }

    fn matches(&self, conn: &Conn) -> bool {
        if self.only_pid.is_some_and(|pid| pid != conn.sample.pid) {
            return false;
        }
        let needle = self.filter.to_lowercase();
        let s = &conn.sample;
        needle.is_empty()
            || s.comm.to_lowercase().contains(&needle)
            || conn.remote_name().to_lowercase().contains(&needle)
            || s.id.remote.to_string().contains(&needle)
            || s.id.remote_port.to_string() == needle
            || s.pid.to_string() == needle
    }

    fn connections(&self) -> Vec<&Conn> {
        let mut rows: Vec<&Conn> =
            self.tracker.conns.values().filter(|c| self.matches(c)).collect();
        rows.sort_by(|a, b| {
            let order = match self.sort {
                Sort::Rate => b.rate().total_cmp(&a.rate()),
                Sort::Total => (b.sample.tx + b.sample.rx).cmp(&(a.sample.tx + a.sample.rx)),
                Sort::Name => a.sample.comm.cmp(&b.sample.comm),
            };
            // A fixed tie-break keeps idle rows from jumping around.
            order.then_with(|| {
                (a.sample.pid, a.sample.id.socket).cmp(&(b.sample.pid, b.sample.id.socket))
            })
        });
        rows
    }

    fn processes(&self) -> Vec<Process> {
        let mut by_pid: HashMap<u32, Process> = HashMap::new();
        for conn in self.tracker.conns.values().filter(|c| self.matches(c)) {
            let s = &conn.sample;
            let p = by_pid.entry(s.pid).or_insert_with(|| Process {
                pid: s.pid,
                comm: s.comm.clone(),
                exe: s.exe.clone().unwrap_or_default(),
                conns: 0,
                tx_rate: 0.0,
                rx_rate: 0.0,
                total: 0,
                severity: None,
            });
            p.conns += 1;
            p.tx_rate += conn.tx_rate;
            p.rx_rate += conn.rx_rate;
            p.total += s.tx + s.rx;
            p.severity = p.severity.max(conn.alert.as_ref().map(|a| a.severity));
        }
        let mut rows: Vec<Process> = by_pid.into_values().collect();
        rows.sort_by(|a, b| {
            let order = match self.sort {
                Sort::Rate => (b.tx_rate + b.rx_rate).total_cmp(&(a.tx_rate + a.rx_rate)),
                Sort::Total => b.total.cmp(&a.total),
                Sort::Name => a.comm.cmp(&b.comm),
            };
            order.then_with(|| a.pid.cmp(&b.pid))
        });
        rows
    }

    pub fn draw(&mut self, frame: &mut Frame) {
        let mut alerts: Vec<&Conn> =
            self.tracker.conns.values().filter(|c| c.alert.is_some()).collect();
        alerts.sort_by_key(|c| {
            let severity = c.alert.as_ref().map(|a| a.severity);
            (std::cmp::Reverse(severity), c.sample.pid, c.sample.id.socket)
        });
        let alert_height = if alerts.is_empty() { 0 } else { alerts.len().min(4) as u16 + 2 };

        let [header, chart, table, alert_area, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(if frame.area().height >= 24 { 9 } else { 0 }),
            Constraint::Min(4),
            Constraint::Length(alert_height),
            Constraint::Length(1),
        ])
        .areas(frame.area());

        self.draw_header(frame, header);
        if chart.height > 0 {
            self.draw_chart(frame, chart);
        }
        if alert_height > 0 {
            draw_alerts(frame, alert_area, &alerts);
        }
        self.draw_footer(frame, footer);
        self.draw_table(frame, table);
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let (up, down) = self.tracker.total_rate();
        let mut left =
            vec![" sockscope ".bold().black().on_cyan(), format!("  {}", self.source).fg(DIM)];
        if self.paused {
            left.push("  PAUSED".yellow().bold());
        }
        let right = Line::from(vec![
            format!("{} connections   ", self.tracker.conns.len()).fg(DIM),
            format!("▲ {}/s  ", bytes(up)).fg(UP),
            format!("▼ {}/s ", bytes(down)).fg(DOWN),
        ]);
        frame.render_widget(Line::from(left), area);
        frame.render_widget(right.right_aligned(), area);
    }

    fn draw_chart(&self, frame: &mut Frame, area: Rect) {
        let history = &self.tracker.history;
        // Newest reading sits at the right edge.
        let points = |pick: fn(&(f64, f64)) -> f64| -> Vec<(f64, f64)> {
            let offset = 120 - history.len();
            history.iter().enumerate().map(|(i, h)| ((offset + i) as f64, pick(h))).collect()
        };
        let (up, down) = (points(|h| h.0), points(|h| h.1));
        let peak = history.iter().fold(1024.0_f64, |m, h| m.max(h.0).max(h.1)) * 1.1;

        let line = |data, color| {
            Dataset::default()
                .marker(Marker::Braille)
                .graph_type(GraphType::Line)
                .style(Style::new().fg(color))
                .data(data)
        };
        let chart = Chart::new(vec![line(&down, DOWN), line(&up, UP)])
            .block(panel(" bandwidth "))
            .x_axis(Axis::default().bounds([0.0, 119.0]))
            .y_axis(Axis::default().style(Style::new().fg(DIM)).bounds([0.0, peak]).labels([
                "0".to_string(),
                bytes(peak / 2.0),
                bytes(peak),
            ]));
        frame.render_widget(chart, area);
    }

    fn draw_table(&mut self, frame: &mut Frame, area: Rect) {
        let title = match (self.view, self.only_pid) {
            (View::Connections, Some(pid)) => format!(" connections of pid {pid} "),
            (View::Connections, None) => " connections ".into(),
            (View::Processes, _) => " processes ".into(),
        };
        let (header, widths, rows): (Vec<&str>, Vec<Constraint>, Vec<Row>) = match self.view {
            View::Connections => (
                vec!["PID", "PROCESS", "PROTO", "REMOTE", "PORT", "CC", "UP/s", "DOWN/s", "TOTAL"],
                vec![
                    Constraint::Length(7),
                    Constraint::Length(16),
                    Constraint::Length(5),
                    Constraint::Min(16),
                    Constraint::Length(5),
                    Constraint::Length(2),
                    Constraint::Length(9),
                    Constraint::Length(9),
                    Constraint::Length(9),
                ],
                self.connections().into_iter().map(connection_row).collect(),
            ),
            View::Processes => (
                vec!["PID", "PROCESS", "CONNS", "PROGRAM", "UP/s", "DOWN/s", "TOTAL"],
                vec![
                    Constraint::Length(7),
                    Constraint::Length(16),
                    Constraint::Length(5),
                    Constraint::Min(16),
                    Constraint::Length(9),
                    Constraint::Length(9),
                    Constraint::Length(9),
                ],
                self.processes().iter().map(process_row).collect(),
            ),
        };

        // Rows come and go, so keep the selection inside the table.
        let last = rows.len().saturating_sub(1);
        self.table.select(Some(self.table.selected().unwrap_or(0).min(last)));

        let table = Table::new(rows, widths)
            .header(
                Row::new(header.into_iter().map(header_cell))
                    .style(Style::new().fg(DIM).add_modifier(Modifier::BOLD)),
            )
            .row_highlight_style(Style::new().fg(Color::Black).bg(DOWN))
            .block(panel(title));
        frame.render_stateful_widget(table, area, &mut self.table);
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        if self.editing_filter {
            let line = Line::from(vec![" filter: ".fg(DOWN), format!("{}█", self.filter).into()]);
            frame.render_widget(line, area);
            return;
        }
        let mut spans = Vec::new();
        let sort = format!("sort: {}", self.sort.name());
        let filter = if self.filter.is_empty() {
            "filter".to_string()
        } else {
            format!("filter: {}", self.filter)
        };
        let dns = if self.tracker.dns.is_some() { "names on" } else { "names" };
        for (key, action) in [
            ("tab", "view"),
            ("↵", "open"),
            ("s", sort.as_str()),
            ("/", filter.as_str()),
            ("n", dns),
            ("p", "pause"),
            ("q", "quit"),
        ] {
            spans.push(Span::from(format!(" {key} ")).bold());
            spans.push(Span::from(format!("{action} ")).fg(DIM));
        }
        frame.render_widget(Line::from(spans), area);
    }
}

fn panel<'a>(title: impl Into<Line<'a>>) -> Block<'a> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(DIM))
        .title(title)
}

fn severity_color(severity: Severity) -> Color {
    match severity {
        Severity::High => Color::Red,
        Severity::Medium => Color::Yellow,
        Severity::Low => Color::Blue,
    }
}

/// Numbers are right-aligned, so their headings are too.
fn header_cell(title: &str) -> Cell<'_> {
    let line = Line::from(title);
    match title {
        "UP/s" | "DOWN/s" | "TOTAL" => Cell::from(line.right_aligned()),
        _ => Cell::from(line),
    }
}

fn number(text: String, color: Color) -> Cell<'static> {
    Cell::from(Line::from(text).right_aligned()).style(Style::new().fg(color))
}

fn rate_cell(rate: f64, color: Color) -> Cell<'static> {
    if rate < 1.0 { number("-".into(), DIM) } else { number(bytes(rate), color) }
}

fn connection_row(conn: &Conn) -> Row<'static> {
    let s = &conn.sample;
    let name = match &conn.alert {
        Some(a) => Style::new().fg(severity_color(a.severity)).bold(),
        None => Style::new().bold(),
    };
    let row = Row::new(vec![
        Cell::from(s.pid.to_string()),
        Cell::from(s.comm.clone()).style(name),
        Cell::from(s.id.proto.name()).style(Style::new().fg(DIM)),
        Cell::from(conn.remote_name()),
        Cell::from(s.id.remote_port.to_string()),
        Cell::from(s.country.clone().unwrap_or_default()),
        rate_cell(conn.tx_rate, UP),
        rate_cell(conn.rx_rate, DOWN),
        number(bytes((s.tx + s.rx) as f64), Color::Reset),
    ]);
    if conn.closed_at.is_some() { row.style(Style::new().add_modifier(Modifier::DIM)) } else { row }
}

fn process_row(p: &Process) -> Row<'static> {
    let name = match p.severity {
        Some(severity) => Style::new().fg(severity_color(severity)).bold(),
        None => Style::new().bold(),
    };
    Row::new(vec![
        Cell::from(p.pid.to_string()),
        Cell::from(p.comm.clone()).style(name),
        Cell::from(p.conns.to_string()),
        Cell::from(p.exe.clone()).style(Style::new().fg(DIM)),
        rate_cell(p.tx_rate, UP),
        rate_cell(p.rx_rate, DOWN),
        number(bytes(p.total as f64), Color::Reset),
    ])
}

fn draw_alerts(frame: &mut Frame, area: Rect, alerts: &[&Conn]) {
    let lines: Vec<Line> = alerts
        .iter()
        .filter_map(|c| {
            let alert = c.alert.as_ref()?;
            let s = &c.sample;
            Some(Line::from(vec![
                Span::from(" ● ").fg(severity_color(alert.severity)),
                Span::from(format!("{} ({})", s.comm, s.pid)).bold(),
                Span::from(format!(" → {}:{}  ", c.remote_name(), s.id.remote_port)),
                Span::from(alert.reason).fg(DIM),
            ]))
        })
        .collect();
    let title = format!(" worth a look ({}) ", alerts.len());
    frame.render_widget(Paragraph::new(lines).block(panel(title)), area);
}

/// 1536 becomes "1.5 KiB".
pub fn bytes(n: f64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let (mut n, mut unit) = (n, 0);
    // 1023.95 would round up to "1024.0", so move on slightly early.
    while n >= 1023.95 && unit < UNITS.len() - 1 {
        n /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{n:.0} B") } else { format!("{n:.1} {}", UNITS[unit]) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracker::tests::sample;
    use ratatui::{Terminal, backend::TestBackend};
    use std::time::{Duration, Instant};

    fn app() -> App {
        let (mut t, now) = (Tracker::default(), Instant::now());
        t.update(vec![], now);
        t.update(
            vec![
                sample(1, 10, 100, 0, false),
                sample(2, 10, 200, 0, false),
                sample(3, 20, 250, 0, false),
            ],
            now + Duration::from_secs(1),
        );
        App::new(t, "test")
    }

    fn press(app: &mut App, keys: &[KeyCode]) {
        for key in keys {
            app.on_key((*key).into());
        }
    }

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| app.draw(f)).unwrap();
        terminal.backend().to_string()
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(bytes(0.0), "0 B");
        assert_eq!(bytes(1023.0), "1023 B");
        assert_eq!(bytes(1536.0), "1.5 KiB");
        assert_eq!(bytes(1024.0 * 1024.0 - 1.0), "1.0 MiB");
    }

    #[test]
    fn processes_add_up_their_connections() {
        let app = app();
        let rows = app.processes();
        assert_eq!((rows[0].pid, rows[0].conns, rows[0].total), (10, 2, 300));
        assert_eq!(app.connections()[0].sample.pid, 20);
    }

    #[test]
    fn enter_opens_a_process_and_escape_goes_back() {
        let mut app = app();
        press(&mut app, &[KeyCode::Tab, KeyCode::Enter]);
        assert_eq!(app.connections().len(), 2);
        press(&mut app, &[KeyCode::Esc]);
        assert!(app.view == View::Processes && app.connections().len() == 3);
    }

    #[test]
    fn typing_a_filter_does_not_trigger_shortcuts() {
        let mut app = app();
        press(&mut app, &[KeyCode::Char('/'), KeyCode::Char('q'), KeyCode::Backspace]);
        "proc20".chars().for_each(|c| press(&mut app, &[KeyCode::Char(c)]));
        assert!(!app.quit);
        assert_eq!(app.connections().len(), 1);
    }

    #[test]
    fn draws_at_any_size() {
        let mut app = app();
        assert!(screen(&mut app, 100, 30).contains("proc20"));
        for (w, h) in [(1, 1), (20, 5), (80, 24), (300, 90)] {
            screen(&mut app, w, h);
            press(&mut app, &[KeyCode::Tab]);
        }
    }
}
