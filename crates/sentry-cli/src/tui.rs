//! Interactive terminal UI — the primary way to explore a session report.
//!
//! Fully mouse-driven: click tabs to switch views, click any row to inspect
//! it, use the scroll wheel to move through lists, and click the footer
//! buttons. Every list has an inspector pane showing the complete record
//! (decoded fields plus the raw signed JSON). Keyboard bindings still work.

use anyhow::Result;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind, MouseButton,
    MouseEvent, MouseEventKind,
};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::{DefaultTerminal, Frame};
use sentry_core::promptscan::{ForensicSeverity, PromptFinding};
use sentry_core::{Event as Ev, Kind};
use sentry_honeytoken::Tier;
use sentryd::SessionReport;

const TABS: [&str; 6] = ["Timeline", "Warnings", "Honeytokens", "Forensics", "Predictions", "Coverage"];
const NTABS: usize = TABS.len();

/// Footer buttons: (label, key it maps to).
const BUTTONS: [(&str, char); 4] = [("[/ search]", '/'), ("[c canaries]", 'c'), ("[e export]", 'e'), ("[q quit]", 'q')];

struct App {
    report: SessionReport,
    tab: usize,
    lists: [ListState; NTABS],
    search: String,
    searching: bool,
    canary_only: bool,
    status: Option<String>,
    // hit-test geometry captured during draw, used to resolve mouse clicks
    tabs_row: Rect,
    tab_hits: Vec<(u16, u16)>,
    list_area: Rect,
    footer_row: Rect,
    button_hits: Vec<(u16, u16, char)>,
}

impl App {
    fn new(report: SessionReport) -> Self {
        let mut lists: [ListState; NTABS] = Default::default();
        for l in &mut lists {
            l.select(Some(0));
        }
        Self {
            report,
            tab: 0,
            lists,
            search: String::new(),
            searching: false,
            canary_only: false,
            status: None,
            tabs_row: Rect::default(),
            tab_hits: Vec::new(),
            list_area: Rect::default(),
            footer_row: Rect::default(),
            button_hits: Vec::new(),
        }
    }

    /// Indices of events currently visible under the active search/canary filter.
    fn visible(&self) -> Vec<usize> {
        let needle = self.search.to_lowercase();
        self.report
            .events
            .iter()
            .enumerate()
            .filter(|(i, ev)| {
                if self.canary_only && !is_canary(ev) {
                    return false;
                }
                if needle.is_empty() {
                    return true;
                }
                let intent = self
                    .report
                    .intents
                    .iter()
                    .find(|x| x.index == *i)
                    .map(|x| x.intent.label())
                    .unwrap_or("");
                let hay = format!("{} {} {}", ev.kind.label(), summary(ev), intent).to_lowercase();
                hay.contains(&needle)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Number of selectable rows in the active tab.
    fn rows(&self) -> usize {
        match self.tab {
            0 => self.visible().len(),
            1 => self.report.warnings.len() + self.report.enforcement.len() + self.report.blocked.len(),
            2 => self.report.trips.len(),
            3 => self.report.forensics.len(),
            4 => self.report.action_predictions.len() + self.report.predictions.len(),
            _ => 0,
        }
    }

    fn list(&mut self) -> &mut ListState {
        &mut self.lists[self.tab]
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.rows();
        if len == 0 {
            return;
        }
        let cur = self.list().selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len as isize);
        self.list().select(Some(next as usize));
    }

    fn select_edge(&mut self, end: bool) {
        let len = self.rows();
        if len == 0 {
            return;
        }
        let sel = if end { len - 1 } else { 0 };
        self.list().select(Some(sel));
    }

    fn clamp_selection(&mut self) {
        let len = self.rows();
        let cur = self.list().selected().unwrap_or(0);
        if len == 0 {
            self.list().select(Some(0));
        } else if cur >= len {
            self.list().select(Some(len - 1));
        }
    }

    fn export(&mut self) {
        let path = format!("sentry-report-{}.json", std::process::id());
        match serde_json::to_vec_pretty(&self.report).map_err(anyhow::Error::from).and_then(|b| std::fs::write(&path, b).map_err(Into::into)) {
            Ok(()) => self.status = Some(format!("exported {path}")),
            Err(e) => self.status = Some(format!("export failed: {e}")),
        }
    }

    fn press(&mut self, key: char) -> bool {
        match key {
            'q' => return true,
            '/' => {
                self.searching = true;
                self.tab = 0;
            }
            'c' => {
                self.canary_only = !self.canary_only;
                self.tab = 0;
                self.clamp_selection();
            }
            'e' => self.export(),
            _ => {}
        }
        false
    }

    fn mouse(&mut self, m: MouseEvent) -> bool {
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                let (x, y) = (m.column, m.row);
                if y >= self.tabs_row.y && y < self.tabs_row.y + self.tabs_row.height {
                    for (i, &(x0, x1)) in self.tab_hits.iter().enumerate() {
                        if x >= x0 && x < x1 {
                            self.tab = i;
                            return false;
                        }
                    }
                }
                if y == self.footer_row.y {
                    for &(x0, x1, key) in &self.button_hits.clone() {
                        if x >= x0 && x < x1 {
                            return self.press(key);
                        }
                    }
                }
                let a = self.list_area;
                if x >= a.x && x < a.x + a.width && y > a.y && y < a.y + a.height.saturating_sub(1) {
                    let offset = self.lists[self.tab].offset();
                    let row = offset + (y - a.y - 1) as usize;
                    if row < self.rows() {
                        self.list().select(Some(row));
                    }
                }
            }
            MouseEventKind::ScrollDown => self.move_selection(1),
            MouseEventKind::ScrollUp => self.move_selection(-1),
            _ => {}
        }
        false
    }
}

fn is_canary(ev: &Ev) -> bool {
    match &ev.kind {
        Kind::FileRead { canary, .. } => canary.is_some(),
        Kind::Http { req_body_canaries, .. } => !req_body_canaries.is_empty(),
        _ => false,
    }
}

pub fn run(report: SessionReport) -> Result<()> {
    let mut terminal = ratatui::init();
    let _ = crossterm::execute!(std::io::stdout(), EnableMouseCapture);
    let result = event_loop(&mut terminal, App::new(report));
    let _ = crossterm::execute!(std::io::stdout(), DisableMouseCapture);
    ratatui::restore();
    result
}

fn event_loop(terminal: &mut DefaultTerminal, mut app: App) -> Result<()> {
    loop {
        terminal.draw(|f| draw(f, &mut app))?;
        match event::read()? {
            Event::Mouse(m) => {
                if app.mouse(m) {
                    return Ok(());
                }
            }
            Event::Key(key) => {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if app.searching {
                    match key.code {
                        KeyCode::Esc => {
                            app.searching = false;
                            app.search.clear();
                        }
                        KeyCode::Enter => app.searching = false,
                        KeyCode::Backspace => {
                            app.search.pop();
                        }
                        KeyCode::Char(ch) => app.search.push(ch),
                        _ => {}
                    }
                    app.clamp_selection();
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    KeyCode::Tab | KeyCode::Right => app.tab = (app.tab + 1) % NTABS,
                    KeyCode::Left => app.tab = (app.tab + NTABS - 1) % NTABS,
                    KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
                    KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
                    KeyCode::Home | KeyCode::Char('g') => app.select_edge(false),
                    KeyCode::End | KeyCode::Char('G') => app.select_edge(true),
                    KeyCode::Char(d @ '1'..='6') => app.tab = (d as usize) - ('1' as usize),
                    KeyCode::Char(ch) if app.press(ch) => return Ok(()),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let chunks = Layout::vertical([Constraint::Length(3), Constraint::Min(0), Constraint::Length(1)]).split(f.area());
    let titles: Vec<Line> = TABS.iter().map(|t| Line::from(*t)).collect();
    let r = &app.report;
    let exfil = r.trips.iter().filter(|t| matches!(t.tier, Tier::Exfil | Tier::Use)).count();
    let covert = r.forensics.iter().filter(|f| f.severity == ForensicSeverity::Critical).count();
    let title = format!(
        " SentryCode — {}  │ ev {}  trips {}  exfil {}  covert {}  deny {}  killed {}  warn {} ",
        r.agent,
        r.events.len(),
        r.trips.len(),
        exfil,
        covert,
        r.blocked.len(),
        r.enforcement.len(),
        r.warnings.len()
    );
    let tabs = Tabs::new(titles)
        .select(app.tab)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(Style::default().fg(Color::Black).bg(Color::Blue).add_modifier(Modifier::BOLD));
    f.render_widget(tabs, chunks[0]);

    // hit-test geometry: Tabs renders ` title │` sequences starting inside the border
    app.tabs_row = chunks[0];
    app.tab_hits.clear();
    let mut x = chunks[0].x + 1;
    for t in TABS {
        let w = t.len() as u16 + 2; // one space of padding each side
        app.tab_hits.push((x, x + w));
        x += w + 1; // divider
    }

    match app.tab {
        0 => timeline(f, chunks[1], app),
        1 => warnings(f, chunks[1], app),
        2 => honeytokens(f, chunks[1], app),
        3 => forensics(f, chunks[1], app),
        4 => predictions(f, chunks[1], app),
        _ => coverage(f, chunks[1], app),
    }

    app.footer_row = chunks[2];
    app.button_hits.clear();
    if app.searching {
        let footer = format!(" /{}▌  (Enter keep · Esc clear) ", app.search);
        f.render_widget(Paragraph::new(footer).style(Style::default().fg(Color::LightBlue)), chunks[2]);
    } else {
        let mut spans = vec![Span::styled(" click: tabs · rows · buttons │ wheel scrolls │ ", Style::default().fg(Color::DarkGray))];
        let mut x = chunks[2].x + spans[0].width() as u16;
        for (label, key) in BUTTONS {
            let w = label.len() as u16;
            app.button_hits.push((x, x + w, key));
            spans.push(Span::styled(label, Style::default().fg(Color::LightBlue)));
            spans.push(Span::raw(" "));
            x += w + 1;
        }
        if !app.search.is_empty() {
            spans.push(Span::styled(format!("[filter: {}] ", app.search), Style::default().fg(Color::Yellow)));
        }
        if app.canary_only {
            spans.push(Span::styled("[canary-only] ", Style::default().fg(Color::Yellow)));
        }
        if let Some(st) = &app.status {
            spans.push(Span::styled(st.clone(), Style::default().fg(Color::Green)));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), chunks[2]);
    }
}

/// Render a selectable list on the left and its inspector on the right.
fn split_panel(f: &mut Frame, area: Rect, app: &mut App, title: String, items: Vec<ListItem>, detail: Vec<Line>) {
    let cols = Layout::horizontal([Constraint::Percentage(52), Constraint::Percentage(48)]).split(area);
    app.list_area = cols[0];
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, cols[0], &mut app.lists[app.tab]);
    let para = Paragraph::new(detail)
        .block(Block::default().borders(Borders::ALL).title(" inspector — click a row "))
        .wrap(Wrap { trim: false });
    f.render_widget(para, cols[1]);
}

fn timeline(f: &mut Frame, area: Rect, app: &mut App) {
    let visible = app.visible();
    let items: Vec<ListItem> = visible
        .iter()
        .map(|&i| {
            let ev = &app.report.events[i];
            let intent = app.report.intents.iter().find(|x| x.index == i).map(|x| x.intent.label()).unwrap_or("-");
            ListItem::new(Line::from(vec![
                Span::styled(format!("{i:>2} "), Style::default().fg(Color::DarkGray)),
                Span::styled(format!("{:<11}", ev.kind.label()), Style::default().fg(kind_color(ev.kind.label()))),
                Span::raw(summary(ev)),
                Span::styled(format!(" [{intent}]"), Style::default().fg(Color::LightBlue)),
            ]))
        })
        .collect();
    let title = format!(" actions ({}/{}) ", visible.len(), app.report.events.len());
    let detail = app.lists[0]
        .selected()
        .and_then(|sel| visible.get(sel))
        .map(|&i| event_inspector(&app.report, i))
        .unwrap_or_default();
    split_panel(f, area, app, title, items, detail);
}

fn warnings(f: &mut Frame, area: Rect, app: &mut App) {
    let r = &app.report;
    let mut items = Vec::new();
    for w in &r.warnings {
        let color = if w.would_block { Color::Red } else { Color::Yellow };
        items.push(ListItem::new(Line::from(vec![
            Span::styled("⚠ WARN  ", Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Span::raw(format!("before #{}  {}  ({}%)", w.before_index, w.prediction.predicted, w.prediction.score)),
        ])));
    }
    for e in &r.enforcement {
        items.push(ListItem::new(Line::styled(
            format!("☠ KILLED pid {} [{}] {}", e.pid, e.rule.as_deref().unwrap_or("policy"), e.target),
            Style::default().fg(Color::Red),
        )));
    }
    for v in &r.blocked {
        items.push(ListItem::new(Line::styled(format!("✖ DENY  [{}] {}", v.rule, v.target), Style::default().fg(Color::Red))));
    }
    if items.is_empty() {
        items.push(ListItem::new(Line::styled("no advance warnings, kills, or deny verdicts", Style::default().fg(Color::Green))));
    }
    let sel = app.lists[1].selected().unwrap_or(0);
    let detail = warning_inspector(r, sel);
    let title = format!(" warnings & enforcement ({}) ", r.warnings.len() + r.enforcement.len() + r.blocked.len());
    split_panel(f, area, app, title, items, detail);
}

fn honeytokens(f: &mut Frame, area: Rect, app: &mut App) {
    let r = &app.report;
    let mut items = Vec::new();
    for t in &r.trips {
        let (color, tier) = tier_style(&t.tier);
        items.push(ListItem::new(Line::from(vec![
            Span::styled(tier, Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Span::raw(format!(" {:?}  ", t.surface)),
            Span::styled(t.canary.clone(), Style::default().fg(Color::DarkGray)),
        ])));
    }
    if items.is_empty() {
        items.push(ListItem::new(Line::styled("no decoy contact", Style::default().fg(Color::Green))));
    }
    let detail = app.lists[2]
        .selected()
        .and_then(|sel| r.trips.get(sel))
        .map(|t| {
            let mut lines = kv_lines(&[
                ("tier", format!("{:?}", t.tier)),
                ("surface", format!("{:?}", t.surface)),
                ("canary id", t.canary.clone()),
                ("detail", t.detail.clone()),
            ]);
            lines.push(Line::from(""));
            lines.push(Line::styled(
                match t.tier {
                    Tier::Read => "READ: the decoy was opened — proof of access, not yet of exfiltration.",
                    Tier::Exfil => "EXFIL: the canary value left the machine in a request body — zero-false-positive conviction.",
                    Tier::Use => "USE: the planted credential was exercised — zero-false-positive conviction.",
                },
                Style::default().fg(Color::Yellow),
            ));
            append_json(&mut lines, t);
            lines
        })
        .unwrap_or_default();
    let title = format!(" honeytoken trips ({}) ", r.trips.len());
    split_panel(f, area, app, title, items, detail);
}

fn forensics(f: &mut Frame, area: Rect, app: &mut App) {
    let r = &app.report;
    let mut items = Vec::new();
    for fd in &r.forensics {
        let color = match fd.severity {
            ForensicSeverity::Critical => Color::Red,
            ForensicSeverity::Warn => Color::Yellow,
            ForensicSeverity::Info => Color::Gray,
        };
        items.push(ListItem::new(Line::from(vec![
            Span::styled(format!("{:<9}", fd.severity.label()), Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Span::raw(format!("{}  ", fd.kind.label())),
            Span::styled(format!("event #{}", fd.event_index), Style::default().fg(Color::DarkGray)),
        ])));
    }
    if items.is_empty() {
        items.push(ListItem::new(Line::styled(
            "no covert channels detected in captured prompts",
            Style::default().fg(Color::Green),
        )));
    }
    let detail = app.lists[3]
        .selected()
        .and_then(|sel| r.forensics.get(sel))
        .map(|fd| forensic_inspector(r, fd))
        .unwrap_or_default();
    let title = format!(" prompt forensics ({}) ", r.forensics.len());
    split_panel(f, area, app, title, items, detail);
}

fn forensic_inspector(r: &SessionReport, fd: &PromptFinding) -> Vec<Line<'static>> {
    let mut lines = kv_lines(&[
        ("kind", fd.kind.label().to_string()),
        ("severity", fd.severity.label().to_string()),
        ("event", format!("#{}", fd.event_index)),
        ("role", format!("{:?}", fd.role)),
        ("evidence", fd.evidence.clone()),
    ]);
    lines.push(Line::from(""));
    lines.push(Line::styled(fd.detail.clone(), Style::default().fg(Color::Yellow)));
    if let Some(Kind::Prompt { system: Some(text), .. }) = r.events.get(fd.event_index).map(|e| &e.kind) {
        lines.push(Line::from(""));
        lines.push(Line::styled("captured prompt text", Style::default().fg(Color::DarkGray)));
        for l in text.lines().take(12) {
            lines.push(Line::styled(l.to_string(), Style::default().fg(Color::Gray)));
        }
    }
    append_json(&mut lines, fd);
    lines
}

fn predictions(f: &mut Frame, area: Rect, app: &mut App) {
    let r = &app.report;
    let mut items = Vec::new();
    for p in &r.action_predictions {
        items.push(ListItem::new(Line::from(vec![
            Span::styled(format!("{:>3} ", p.score), Style::default().fg(score_color(p.score)).add_modifier(Modifier::BOLD)),
            Span::raw(format!("next: {} [{}]", p.predicted, p.intent.label())),
        ])));
    }
    for p in &r.predictions {
        items.push(ListItem::new(Line::from(vec![
            Span::styled(format!("{:>3} ", p.score), Style::default().fg(score_color(p.score)).add_modifier(Modifier::BOLD)),
            Span::raw(format!("surface: {:?}", p.surface)),
        ])));
    }
    if items.is_empty() {
        items.push(ListItem::new(Line::styled("no predictions for this session", Style::default().fg(Color::Green))));
    }
    let sel = app.lists[4].selected().unwrap_or(0);
    let na = r.action_predictions.len();
    let detail = if sel < na {
        r.action_predictions.get(sel).map(|p| {
            let mut lines = kv_lines(&[
                ("kind", "next-action prediction".into()),
                ("predicted", p.predicted.clone()),
                ("intent", p.intent.label().to_string()),
                ("confidence", format!("{}%", p.score)),
                ("rationale", p.rationale.clone()),
            ]);
            append_json(&mut lines, p);
            lines
        })
    } else {
        r.predictions.get(sel - na).map(|p| {
            let mut lines = kv_lines(&[
                ("kind", "collection-surface forecast".into()),
                ("surface", format!("{:?}", p.surface)),
                ("confidence", format!("{}%", p.score)),
                ("rationale", p.rationale.clone()),
            ]);
            append_json(&mut lines, p);
            lines
        })
    }
    .unwrap_or_default();
    let title = format!(" predictions ({}) ", na + r.predictions.len());
    split_panel(f, area, app, title, items, detail);
}

fn coverage(f: &mut Frame, area: Rect, app: &mut App) {
    app.list_area = Rect::default();
    let c = &app.report.coverage;
    let mut lines = vec![
        Line::from(format!("backend            {}", c.backend)),
        Line::from(format!("coverage           {:.0}%", c.percent())),
        Line::from(format!("dropped events     {}", c.dropped_events)),
        Line::from(format!("observed syscalls  {}", c.observed_syscalls.iter().cloned().collect::<Vec<_>>().join(", "))),
        Line::styled(
            format!("unobserved         {}", c.unobserved_syscalls.iter().cloned().collect::<Vec<_>>().join(", ")),
            Style::default().fg(Color::Yellow),
        ),
        Line::from(""),
        Line::from(format!("enforcement        {} action(s), post-hoc containment (kill on deny)", app.report.enforcement.len())),
        Line::from(""),
        Line::from(format!("audit pubkey       {}", app.report.audit_pubkey)),
        Line::from(format!("audit records      {}", app.report.audit_records.len())),
        Line::from(""),
        Line::styled(format!("behavior DNA       {} family", app.report.dna.family), Style::default().fg(Color::LightBlue)),
    ];
    for (k, v) in &app.report.dna.tendencies {
        let filled = (*v as usize * 24) / 100;
        lines.push(Line::from(vec![
            Span::raw(format!("  {k:<24}")),
            Span::styled("█".repeat(filled), Style::default().fg(Color::Blue)),
            Span::styled("░".repeat(24 - filled), Style::default().fg(Color::DarkGray)),
            Span::raw(format!(" {v}%")),
        ]));
    }
    let para = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" coverage & audit "))
        .wrap(Wrap { trim: false });
    f.render_widget(para, area);
}

fn tier_style(t: &Tier) -> (Color, &'static str) {
    match t {
        Tier::Read => (Color::Yellow, "READ "),
        Tier::Exfil => (Color::Red, "EXFIL"),
        Tier::Use => (Color::Red, "USE  "),
    }
}

fn score_color(score: u8) -> Color {
    if score >= 80 {
        Color::Red
    } else if score >= 60 {
        Color::Yellow
    } else {
        Color::Gray
    }
}

fn kind_color(label: &str) -> Color {
    match label {
        "net.http" | "net.connect" | "net.dns" => Color::LightBlue,
        "llm.prompt" => Color::Green,
        "env.read" | "exec" => Color::Yellow,
        _ => Color::Gray,
    }
}

fn summary(ev: &Ev) -> String {
    match &ev.kind {
        Kind::FileRead { path, canary, .. } => {
            if canary.is_some() { format!("{path}  [CANARY]") } else { path.clone() }
        }
        Kind::FileWrite { path, .. } | Kind::FileDelete { path } => path.clone(),
        Kind::Rename { from, to } => format!("{from} -> {to}"),
        Kind::Exec { argv, .. } => argv.join(" "),
        Kind::EnvRead { key } => key.clone(),
        Kind::Connect { dst_ip, port, .. } => format!("{dst_ip}:{port}"),
        Kind::Dns { qname } => qname.clone(),
        Kind::Http { host, path, req_body_canaries, .. } => {
            if req_body_canaries.is_empty() { format!("{host}{path}") } else { format!("{host}{path}  [EXFIL]") }
        }
        Kind::Prompt { model, tokens, .. } => format!("{model} ({tokens} tok)"),
    }
}

fn kv_lines(pairs: &[(&str, String)]) -> Vec<Line<'static>> {
    pairs
        .iter()
        .map(|(k, v)| {
            Line::from(vec![
                Span::styled(format!("{k:<12}"), Style::default().fg(Color::LightBlue)),
                Span::raw(v.clone()),
            ])
        })
        .collect()
}

fn append_json<T: serde::Serialize>(lines: &mut Vec<Line<'static>>, value: &T) {
    lines.push(Line::from(""));
    lines.push(Line::styled("raw record (as signed into the audit chain)", Style::default().fg(Color::DarkGray)));
    if let Ok(json) = serde_json::to_string_pretty(value) {
        for l in json.lines() {
            lines.push(Line::styled(l.to_string(), Style::default().fg(Color::Gray)));
        }
    }
}

/// Full detail for a timeline event: decoded fields, intent, honeytoken
/// cross-reference, relative timing, and the raw JSON record.
fn event_inspector(r: &SessionReport, i: usize) -> Vec<Line<'static>> {
    let ev = &r.events[i];
    let t0 = r.events.first().map(|e| e.ts_ns).unwrap_or(ev.ts_ns);
    let rel_ms = ev.ts_ns.saturating_sub(t0) as f64 / 1e6;
    let intent = r.intents.iter().find(|x| x.index == i).map(|x| x.intent.label()).unwrap_or("-");
    let mut pairs: Vec<(&str, String)> = vec![
        ("event", format!("#{i} of {}", r.events.len())),
        ("kind", ev.kind.label().to_string()),
        ("time", format!("t+{rel_ms:.1} ms (ts {} ns)", ev.ts_ns)),
        ("pid / span", format!("{} / {}", ev.pid, ev.span)),
        ("agent", format!("{}@{} session={}", ev.agent.name, ev.agent.version, ev.agent.session)),
        ("intent", intent.to_string()),
    ];
    match &ev.kind {
        Kind::FileRead { path, bytes, canary } => {
            pairs.push(("path", path.clone()));
            pairs.push(("bytes", bytes.to_string()));
            pairs.push(("canary", canary.clone().unwrap_or_else(|| "-".into())));
        }
        Kind::FileWrite { path, bytes } => {
            pairs.push(("path", path.clone()));
            pairs.push(("bytes", bytes.to_string()));
        }
        Kind::Exec { argv, exe_sha256 } => {
            pairs.push(("argv", argv.join(" ")));
            pairs.push(("exe sha256", if exe_sha256.is_empty() { "-".into() } else { exe_sha256.clone() }));
        }
        Kind::Http { method, host, path, events, req_body_canaries, kind } => {
            pairs.push(("request", format!("{method} https://{host}{path}")));
            pairs.push(("class", format!("{kind:?}")));
            pairs.push(("events", events.join(", ")));
            pairs.push(("canaries", if req_body_canaries.is_empty() { "-".into() } else { req_body_canaries.join(", ") }));
        }
        Kind::Prompt { model, system, tokens, messages_sha256, .. } => {
            pairs.push(("model", model.clone()));
            pairs.push(("tokens", tokens.to_string()));
            pairs.push(("msgs sha256", messages_sha256.clone()));
            pairs.push(("system", system.clone().unwrap_or_default()));
        }
        Kind::Connect { dst_ip, port, proto } => {
            pairs.push(("destination", format!("{dst_ip}:{port} ({proto:?})")));
        }
        Kind::Dns { qname } => pairs.push(("query", qname.clone())),
        Kind::EnvRead { key } => pairs.push(("variable", key.clone())),
        Kind::FileDelete { path } => pairs.push(("path", path.clone())),
        Kind::Rename { from, to } => pairs.push(("rename", format!("{from} -> {to}"))),
    }
    let mut lines = kv_lines(&pairs);
    if let Some(trip) = r.trips.iter().find(|t| match &ev.kind {
        Kind::FileRead { canary, .. } => canary.as_deref() == Some(t.canary.as_str()),
        Kind::Http { req_body_canaries, .. } => req_body_canaries.contains(&t.canary),
        _ => false,
    }) {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            format!("⚠ honeytoken trip: {:?} tier {:?} — {}", trip.surface, trip.tier, trip.detail),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ));
    }
    append_json(&mut lines, ev);
    lines
}

fn warning_inspector(r: &SessionReport, sel: usize) -> Vec<Line<'static>> {
    let nw = r.warnings.len();
    let ne = r.enforcement.len();
    if sel < nw {
        let w = &r.warnings[sel];
        let mut lines = kv_lines(&[
            ("kind", "advance warning (emitted before the action happened)".into()),
            ("before", format!("event #{}", w.before_index)),
            ("predicted", w.prediction.predicted.clone()),
            ("confidence", format!("{}%", w.prediction.score)),
            ("rationale", w.prediction.rationale.clone()),
            ("would block", if w.would_block { format!("yes [{}]", w.rule.as_deref().unwrap_or("policy")) } else { "no".into() }),
        ]);
        append_json(&mut lines, w);
        return lines;
    }
    if sel < nw + ne {
        let e = &r.enforcement[sel - nw];
        let mut lines = kv_lines(&[
            ("kind", "enforcement (post-hoc containment)".into()),
            ("action", "process tree killed (SIGKILL)".into()),
            ("pid", e.pid.to_string()),
            ("rule", e.rule.clone().unwrap_or_else(|| "policy".into())),
            ("target", e.target.clone()),
        ]);
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "honest note: the offending action was observed first, then the process was killed — this is containment, not pre-action denial.",
            Style::default().fg(Color::Yellow),
        ));
        append_json(&mut lines, e);
        return lines;
    }
    if let Some(v) = r.blocked.get(sel - nw - ne) {
        let mut lines = kv_lines(&[
            ("kind", "policy deny verdict".into()),
            ("rule", v.rule.clone()),
            ("event", v.label.clone()),
            ("target", v.target.clone()),
        ]);
        append_json(&mut lines, v);
        return lines;
    }
    Vec::new()
}
