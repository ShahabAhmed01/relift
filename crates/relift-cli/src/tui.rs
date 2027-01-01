//! Terminal User Interface (TUI) for Relift.
//! Provides a full-screen terminal interface for device listing, scanning,
//! browsing recovery candidates, and recovery — usable headless or over SSH.
//!
//! Safety model (matching the CLI):
//! - Raw device access requires explicit `--allow-raw-device` flag passed to the binary
//! - Recovery always goes through a dry-run plan review before any write
//! - Destination separation is validated before any output is created
//! - Source identity is revalidated before resume/recovery
//! - All writes use create_new and are confined to the destination directory

use anyhow::{Context, Result};
use crossterm::event::{Event, KeyCode, KeyEventKind};
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph},
    Terminal,
};
use relift_core::candidate::{Candidate, ConfidenceLabel};
use relift_core::devices::{list_devices, DeviceInfo};
use relift_core::recover::{run_recovery, RecoverOptions};
use relift_core::safety::validate_destination;
use relift_core::scan::{run_scan, ScanProgress, ScanRequest};
use relift_core::session::{load_candidates, load_header};
use relift_core::source::{looks_like_device, open_source};
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

/// Message sent from a background scan/recovery worker to the TUI loop.
#[derive(Debug, Clone)]
enum WorkerMsg {
    ScanProgress {
        phase: String,
        done: u64,
        total: u64,
    },
    ScanDone {
        ok: bool,
        message: String,
    },
    RecoveryProgress {
        index: u64,
        total: u64,
        current: String,
    },
    PlanDone {
        ok: bool,
        message: String,
    },
    RecoverDone {
        message: String,
    },
}

/// Number of entries in the main menu; must match `draw_main` and
/// `handle_main_select`.
const MAIN_MENU_ITEMS: usize = 7;

/// Which screen the TUI is currently showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Main,
    Devices,
    ScanSource,
    ScanConfirm,
    ScanProgress,
    ScanResult,
    BrowseSource,
    BrowseList,
    RecoverDest,
    RecoverPlan,
    Recovering,
    RecoverResult,
    Message,
    Quit,
}

/// A small bounded set of candidates held in memory for browsing.
#[derive(Default)]
struct CandidateList {
    items: Vec<Candidate>,
    selected: usize,
    offset: usize,
    page_size: usize,
    marked: HashSet<u64>, // candidates marked for recovery
}

impl CandidateList {
    fn page_count(&self) -> usize {
        (self.items.len() + self.page_size.saturating_sub(1)) / self.page_size.max(1)
    }
    fn visible_range(&self) -> (usize, usize) {
        let start = self.offset.min(self.items.len());
        let end = (start + self.page_size).min(self.items.len());
        (start, end)
    }
    fn selected_item(&self) -> Option<&Candidate> {
        if self.items.is_empty() {
            return None;
        }
        let idx = self.selected.min(self.items.len() - 1);
        self.items.get(idx)
    }
}

fn align_candidate_page(list: &mut CandidateList) {
    let page_size = list.page_size.max(1);
    if list.items.is_empty() {
        list.selected = 0;
        list.offset = 0;
        return;
    }
    list.selected = list.selected.min(list.items.len() - 1);
    list.offset = (list.selected / page_size) * page_size;
}

fn select_candidate(app: &mut App, index: usize) {
    app.candidates.selected = index;
    align_candidate_page(&mut app.candidates);
}

fn move_candidate_selection(app: &mut App, delta: isize) {
    if app.candidates.items.is_empty() {
        return;
    }
    let len = app.candidates.items.len() as isize;
    let current = app.candidates.selected as isize;
    let next = (current + delta).rem_euclid(len) as usize;
    select_candidate(app, next);
}

fn move_candidate_page(app: &mut App, direction: isize) {
    if app.candidates.items.is_empty() {
        return;
    }
    let page = app.candidates.page_size.max(1);
    let current = app.candidates.selected;
    let next = if direction >= 0 {
        current.saturating_add(page)
    } else {
        current.saturating_sub(page)
    };
    select_candidate(app, next.min(app.candidates.items.len() - 1));
}

/// The full TUI application state.
struct App {
    screen: Screen,
    message: String,
    allow_raw_device: bool,
    // devices
    devices: Vec<DeviceInfo>,
    dev_selected: usize,
    main_selected: usize,
    // scan
    scan_source: String,
    scan_session: PathBuf,
    scan_mode: ScanMode,
    scan_phase: String,
    scan_progress: ScanProgress,
    scan_done: bool,
    scan_ok: bool,
    scan_message: String,
    scanned_session: Option<PathBuf>,
    // browse
    browse_session: PathBuf,
    candidates: CandidateList,
    browse_ok: bool,
    browse_message: String,
    // recover
    recover_dest: String,
    recover_progress: String,
    recover_summary: Option<relift_core::recover::RecoverySummary>,
    plan_confirmed: bool,
    // worker
    rx: Option<mpsc::Receiver<WorkerMsg>>,
    worker_tx: Option<mpsc::Sender<WorkerMsg>>,
    worker_cancel: Arc<AtomicBool>,
    worker_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanMode {
    Quick,
    Deep,
    Fragmented,
}

impl Default for App {
    fn default() -> Self {
        Self {
            screen: Screen::Main,
            message: String::new(),
            allow_raw_device: false,
            devices: Vec::new(),
            dev_selected: 0,
            main_selected: 0,
            scan_source: String::new(),
            scan_session: PathBuf::from("./relift-session"),
            scan_mode: ScanMode::Quick,
            scan_phase: "idle".into(),
            scan_progress: ScanProgress {
                phase: "idle",
                done: 0,
                total: 0,
            },
            scan_done: false,
            scan_ok: false,
            scan_message: String::new(),
            scanned_session: None,
            browse_session: PathBuf::from("./relift-session"),
            candidates: CandidateList {
                page_size: 20,
                ..Default::default()
            },
            browse_ok: false,
            browse_message: String::new(),
            recover_dest: String::new(),
            recover_progress: String::new(),
            recover_summary: None,
            plan_confirmed: false,
            rx: None,
            worker_tx: None,
            worker_cancel: Arc::new(AtomicBool::new(false)),
            worker_active: false,
        }
    }
}

impl App {
    fn new(allow_raw_device: bool) -> Self {
        let mut app = Self::default();
        app.allow_raw_device = allow_raw_device;
        app
    }

    fn show_message(&mut self, message: impl Into<String>) {
        self.message = message.into();
        self.screen = Screen::Message;
    }

    fn title() -> String {
        "Relift — Data Recovery TUI".to_string()
    }

    fn draw(&mut self, terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> Result<()> {
        terminal.draw(|f| {
            let size = f.area();
            let chunks = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),
                    Constraint::Min(1),
                    Constraint::Length(3),
                ])
                .split(size);

            let title = Paragraph::new(Self::title())
                .style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )
                .block(Block::default().borders(Borders::ALL).title("Relift"));
            f.render_widget(title, chunks[0]);

            match self.screen {
                Screen::Main => self.draw_main(f, chunks[1]),
                Screen::Devices => self.draw_devices(f, chunks[1]),
                Screen::ScanSource => self.draw_scan_source(f, chunks[1]),
                Screen::ScanConfirm => self.draw_scan_confirm(f, chunks[1]),
                Screen::ScanProgress => self.draw_scan_progress(f, chunks[1]),
                Screen::ScanResult => self.draw_scan_result(f, chunks[1]),
                Screen::BrowseSource => self.draw_browse_source(f, chunks[1]),
                Screen::BrowseList => self.draw_browse_list(f, chunks[1]),
                Screen::RecoverDest => self.draw_recover_dest(f, chunks[1]),
                Screen::RecoverPlan => self.draw_recover_plan(f, chunks[1]),
                Screen::Recovering => self.draw_recovering(f, chunks[1]),
                Screen::RecoverResult => self.draw_recover_result(f, chunks[1]),
                Screen::Message => self.draw_message(f, chunks[1]),
                Screen::Quit => {}
            }

            let help = match self.screen {
                Screen::Quit => Line::from(""),
                Screen::RecoverPlan => Line::from(vec![
                    Span::raw("Type "),
                    Span::styled(
                        "RECOVER",
                        Style::default().add_modifier(Modifier::BOLD).fg(Color::Red),
                    ),
                    Span::raw(" to confirm write plan, then Enter to execute. "),
                    Span::styled("Esc", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(" to cancel."),
                ]),
                _ => Line::from(vec![
                    Span::raw("↑↓ navigate  "),
                    Span::styled("Enter", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(" select  "),
                    Span::styled("Esc", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(" back  "),
                    Span::styled("q", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(" quit (main menu)"),
                ]),
            };
            f.render_widget(
                Paragraph::new(help).block(Block::default().borders(Borders::ALL)),
                chunks[2],
            );
        })?;
        Ok(())
    }

    fn draw_main(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let items = [
            "List devices",
            "Quick scan (metadata only)",
            "Deep scan (metadata + carving)",
            "Deep scan + fragmented reassembly",
            "Browse a recovery session",
            "Recover from session (select → plan → confirm)",
            "Quit",
        ];
        self.draw_list(f, area, "Main Menu", &items, self.main_selected);
    }

    fn draw_devices(&mut self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        if self.devices.is_empty() {
            let list = list_devices();
            self.devices = list.devices;
            if !list.warnings.is_empty() {
                self.message = list.warnings.join("; ");
            }
        }
        let items: Vec<String> = self
            .devices
            .iter()
            .map(|d| {
                let acc = if d.accessible {
                    "accessible"
                } else {
                    "inaccessible"
                };
                format!(
                    "{}  [{}]  {}  {}  {}",
                    d.path,
                    d.kind,
                    acc,
                    d.size.map(human_size).unwrap_or_else(|| "-".into()),
                    d.filesystem.as_deref().unwrap_or("-")
                )
            })
            .collect();
        if self.dev_selected >= self.devices.len() && !self.devices.is_empty() {
            self.dev_selected = self.devices.len() - 1;
        }
        let selected = if self.devices.is_empty() {
            0
        } else {
            self.dev_selected
        };
        self.draw_list(
            f,
            area,
            "Devices (Enter to select for scan)",
            &items.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            selected,
        );
    }

    fn draw_scan_source(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let mode_str = match self.scan_mode {
            ScanMode::Quick => "Quick (metadata only)",
            ScanMode::Deep => "Deep (metadata + carving)",
            ScanMode::Fragmented => "Fragmented (metadata + carving + reassembly)",
        };
        let lines = vec![
            Line::from(format!("Mode: {}", mode_str)),
            Line::from(""),
            Line::from("Source image or device path:"),
            Line::from(Span::styled(
                &self.scan_source,
                Style::default().fg(Color::White),
            )),
            Line::from(""),
            Line::from("Session directory:"),
            {
                let text = self.scan_session.to_string_lossy().to_string();
                Line::from(Span::styled(text, Style::default().fg(Color::White)))
            },
            Line::from(""),
            Line::from("Tab: switch mode  Enter: confirm  Esc: back"),
        ];
        let block = Block::default().borders(Borders::ALL).title("Scan Source");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_scan_confirm(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let source = PathBuf::from(self.scan_source.trim());
        let is_raw = looks_like_device(&source);
        let mode_str = match self.scan_mode {
            ScanMode::Quick => "Quick (metadata only)",
            ScanMode::Deep => "Deep (metadata + carving)",
            ScanMode::Fragmented => "Fragmented (metadata + carving + reassembly)",
        };
        let mut lines = vec![
            Line::from(format!("Source:  {}", source.display())),
            Line::from(format!(
                "Type:    {}",
                if is_raw { "RAW DEVICE" } else { "Image file" }
            )),
            Line::from(format!("Mode:    {}", mode_str)),
            Line::from(format!("Session: {}", self.scan_session.display())),
            Line::from(""),
        ];
        if is_raw {
            lines.push(Line::from(
                "⚠ This is a raw device. A mounted filesystem may still write in the background.",
            ));
            lines.push(Line::from("Imaging first is safer."));
            if !self.allow_raw_device {
                lines.push(Line::from(Span::styled(
                    "REFUSED: pass --allow-raw-device to confirm this exact device",
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from("Enter: start scan  Esc: back"));
        let block = Block::default().borders(Borders::ALL).title("Confirm Scan");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_scan_progress(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let pct = self
            .scan_progress
            .done
            .saturating_mul(100)
            .checked_div(self.scan_progress.total)
            .unwrap_or(0);
        let bar_width = area.width.saturating_sub(4) as usize;
        let filled = (bar_width * pct as usize) / 100;
        let bar = format!(
            "[{}{}] {}%",
            "#".repeat(filled),
            "-".repeat(bar_width.saturating_sub(filled)),
            pct
        );
        let lines = vec![
            Line::from(format!(
                "Phase: {}{}",
                self.scan_phase,
                if self.worker_active {
                    " (cancelling...)"
                } else {
                    ""
                }
            )),
            Line::from(bar),
            Line::from(format!(
                "{} / {}",
                self.scan_progress.done, self.scan_progress.total
            )),
            Line::from(""),
            Line::from("Esc: cancel scan"),
        ];
        let block = Block::default().borders(Borders::ALL).title("Scanning...");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_scan_result(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let status = if self.scan_ok { "complete" } else { "failed" };
        let color = if self.scan_ok {
            Color::Green
        } else {
            Color::Red
        };
        let lines = vec![
            Line::from(Span::styled(
                format!("Scan {}", status),
                Style::default().fg(color),
            )),
            Line::from(self.scan_message.as_str()),
            Line::from(""),
            Line::from("Enter: browse results  Esc: main menu"),
        ];
        let block = Block::default().borders(Borders::ALL).title("Scan Result");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_browse_source(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let lines = vec![
            Line::from("Session directory to browse:"),
            {
                let text = self.browse_session.to_string_lossy().to_string();
                Line::from(Span::styled(text, Style::default().fg(Color::White)))
            },
            Line::from(""),
            Line::from(if self.message.is_empty() {
                "Enter: load  Esc: back"
            } else {
                self.message.as_str()
            }),
        ];
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Browse Session");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_browse_list(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let (start, end) = self.candidates.visible_range();
        let items: Vec<String> = self.candidates.items[start..end]
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mark = if self.candidates.marked.contains(&c.id) {
                    "[x]"
                } else {
                    "[ ]"
                };
                let selected_mark = if start + i == self.candidates.selected {
                    "► "
                } else {
                    "  "
                };
                let conf = match c.confidence.label {
                    ConfidenceLabel::Verified => "✓",
                    ConfidenceLabel::Likely => "~",
                    ConfidenceLabel::Partial => "?",
                    ConfidenceLabel::Unverified => "!",
                };
                format!(
                    "{}{} {} {}  {}  {}  {}",
                    selected_mark,
                    mark,
                    conf,
                    c.format,
                    human_size(c.size),
                    c.name,
                    c.path
                )
            })
            .collect();
        let current_page = self
            .candidates
            .offset
            .checked_div(self.candidates.page_size)
            .map(|page| page + 1)
            .unwrap_or(1);
        let title = format!(
            "Candidates ({}/{})  page {}/{}  marked: {}  (Space: mark  a: all  Enter: recover)",
            if self.candidates.items.is_empty() {
                0
            } else {
                self.candidates.selected + 1
            },
            self.candidates.items.len(),
            current_page,
            self.candidates.page_count().max(1),
            self.candidates.marked.len()
        );
        self.draw_list(
            f,
            area,
            &title,
            &items.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            self.candidates.selected - start,
        );
    }

    fn draw_recover_dest(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let lines = vec![
            Line::from(format!(
                "Selected candidates: {}",
                self.candidates.marked.len()
            )),
            Line::from(""),
            Line::from("Recovery destination directory:"),
            Line::from(Span::styled(
                &self.recover_dest,
                Style::default().fg(Color::White),
            )),
            Line::from(""),
            Line::from("Must be on a different volume than the source."),
            Line::from("Enter: dry-run plan  Esc: back"),
        ];
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Recovery Destination");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_recover_plan(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let mut lines = vec![];
        if let Some(summary) = &self.recover_summary {
            lines.push(Line::from(format!(
                "Session:     {}",
                self.browse_session.display()
            )));
            lines.push(Line::from(format!(
                "Destination: {}",
                if self.recover_dest.trim().is_empty() {
                    summary.destination.as_str()
                } else {
                    self.recover_dest.as_str()
                }
            )));
            lines.push(Line::from(format!(
                "Planned: {} files, {} bytes ({} skipped)",
                summary.attempted,
                human_size(summary.bytes_planned),
                summary.skipped
            )));
            for w in &summary.warnings {
                lines.push(Line::from(Span::styled(
                    format!("⚠ {}", w),
                    Style::default().fg(Color::Yellow),
                )));
            }
            lines.push(Line::from(""));
            let prompt = if self.plan_confirmed {
                "Type RECOVER to confirm, then Enter to execute"
            } else {
                "Type RECOVER to confirm write plan"
            };
            lines.push(Line::from(Span::styled(
                format!(
                    "{}: {}",
                    prompt,
                    if self.plan_confirmed { "READY" } else { "" }
                ),
                Style::default().add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::from(
                "Enter: execute (only after typing RECOVER)  Esc: cancel",
            ));
        } else {
            lines.push(Line::from("Computing read-only dry-run plan..."));
            lines.push(Line::from("Esc: cancel"));
        }
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Reviewed Write Plan");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_recovering(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let lines = vec![
            Line::from(format!(
                "{}{}",
                if self.worker_active {
                    "Cancelling... "
                } else {
                    ""
                },
                self.recover_progress
            )),
            Line::from(""),
            Line::from("Esc: cancel (already-written outputs remain)"),
        ];
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Recovering...");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_recover_result(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let lines = vec![
            Line::from(
                self.recover_summary
                    .as_ref()
                    .map(|s| {
                        format!(
                            "Done: {} ok, {} partial, {} failed, {} skipped, {} bytes",
                            s.succeeded,
                            s.partial,
                            s.failed,
                            s.skipped,
                            human_size(s.bytes_written)
                        )
                    })
                    .unwrap_or_else(|| self.message.clone()),
            ),
            Line::from(""),
            Line::from("Enter/Esc: back to candidates"),
        ];
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Recovery Result");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_message(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let lines = vec![
            Line::from(self.message.as_str()),
            Line::from(""),
            Line::from("Press any key to continue"),
        ];
        let block = Block::default().borders(Borders::ALL).title("Message");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_list(
        &self,
        f: &mut ratatui::Frame,
        area: ratatui::layout::Rect,
        title: &str,
        items: &[&str],
        selected: usize,
    ) {
        let selected = if items.is_empty() {
            0
        } else {
            selected.min(items.len() - 1)
        };
        let list_items: Vec<ListItem> = items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let style = if i == selected {
                    Style::default().bg(Color::Blue).fg(Color::White)
                } else {
                    Style::default()
                };
                ListItem::new(item.to_string()).style(style)
            })
            .collect();
        let list = List::new(list_items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(Style::default().bg(Color::Green));
        let mut state = ListState::default();
        if !items.is_empty() {
            state.select(Some(selected));
        }
        f.render_stateful_widget(list, area, &mut state);
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = bytes as f64;
    let mut idx = 0;
    while size >= 1024.0 && idx < UNITS.len() - 1 {
        size /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} {}", bytes, UNITS[idx])
    } else {
        format!("{:.2} {}", size, UNITS[idx])
    }
}

/// Run the TUI application.
/// `allow_raw_device` must be passed from the CLI --allow-raw-device flag.
pub fn run(
    source: Option<PathBuf>,
    session: Option<PathBuf>,
    allow_raw_device: bool,
) -> Result<()> {
    io::stdout().execute(EnterAlternateScreen)?;
    // Don't capture mouse - we don't use it
    crossterm::terminal::enable_raw_mode()?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut app = App::new(allow_raw_device);

    if let Some(source) = source {
        app.scan_source = source.display().to_string();
        app.screen = Screen::ScanSource;
    }
    if let Some(session) = session {
        app.browse_session = session.clone();
        app.scan_session = session;
    }

    let (tx, rx) = mpsc::channel();
    app.worker_tx = Some(tx.clone());
    app.rx = Some(rx);

    let result = run_app(&mut terminal, &mut app);

    // Restore terminal
    io::stdout().execute(LeaveAlternateScreen)?;
    crossterm::terminal::disable_raw_mode()?;

    result
}

fn run_app(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, app: &mut App) -> Result<()> {
    loop {
        // Drain worker messages
        if let Some(rx) = &app.rx {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    WorkerMsg::ScanProgress { phase, done, total } => {
                        app.scan_phase = phase;
                        app.scan_progress = ScanProgress {
                            phase: "scan",
                            done,
                            total,
                        };
                    }
                    WorkerMsg::ScanDone { ok, message } => {
                        app.scan_done = true;
                        app.scan_ok = ok;
                        app.scan_message = message;
                        app.worker_active = false;
                        app.worker_cancel.store(false, Ordering::Relaxed);
                        app.screen = Screen::ScanResult;
                    }
                    WorkerMsg::RecoveryProgress {
                        index,
                        total,
                        current,
                    } => {
                        app.recover_progress = format!("{current} ({index}/{total})");
                    }
                    WorkerMsg::PlanDone { ok, message } => {
                        app.worker_active = false;
                        app.worker_cancel.store(false, Ordering::Relaxed);
                        if ok {
                            app.screen = Screen::RecoverPlan;
                        } else {
                            app.message = message;
                            app.screen = Screen::Message;
                        }
                    }
                    WorkerMsg::RecoverDone { message } => {
                        app.worker_active = false;
                        app.worker_cancel.store(false, Ordering::Relaxed);
                        app.message = message;
                        app.screen = Screen::RecoverResult;
                    }
                }
            }
        }

        app.draw(terminal)?;

        // Poll for input with a short timeout to keep progress updating
        if crossterm::event::poll(std::time::Duration::from_millis(100))? {
            if let Event::Key(key) = crossterm::event::read()? {
                if key.kind == KeyEventKind::Press {
                    handle_key(app, key.code)?;
                }
            }
        }
        if app.screen == Screen::Quit {
            break;
        }
    }
    // Clean up any running worker
    if app.worker_active {
        app.worker_cancel.store(true, Ordering::Relaxed);
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    Ok(())
}

fn handle_key(app: &mut App, code: KeyCode) -> Result<()> {
    // Global quit handling
    match (app.screen, code) {
        (Screen::Main, KeyCode::Char('q')) | (Screen::Main, KeyCode::Esc) => {
            if app.worker_active {
                app.worker_cancel.store(true, Ordering::Relaxed);
            }
            app.screen = Screen::Quit;
            return Ok(());
        }
        (Screen::Message, _) => {
            app.message.clear();
            app.screen = Screen::Main;
            return Ok(());
        }
        (_, KeyCode::Esc) if app.worker_active => {
            app.worker_cancel.store(true, Ordering::Relaxed);
            return Ok(());
        }
        _ => {}
    }

    match (app.screen, code) {
        // Main menu
        (Screen::Main, KeyCode::Down) | (Screen::Main, KeyCode::Char('j')) => {
            app.main_selected = (app.main_selected + 1) % MAIN_MENU_ITEMS;
            Ok(())
        }
        (Screen::Main, KeyCode::Up) | (Screen::Main, KeyCode::Char('k')) => {
            app.main_selected = if app.main_selected == 0 {
                MAIN_MENU_ITEMS - 1
            } else {
                app.main_selected - 1
            };
            Ok(())
        }
        (Screen::Main, KeyCode::Enter) => {
            handle_main_select(app, app.main_selected)?;
            Ok(())
        }
        (Screen::Main, KeyCode::Char('1')) => {
            handle_main_select(app, 0)?;
            Ok(())
        }
        (Screen::Main, KeyCode::Char('2')) => {
            handle_main_select(app, 1)?;
            Ok(())
        }
        (Screen::Main, KeyCode::Char('3')) => {
            handle_main_select(app, 2)?;
            Ok(())
        }
        (Screen::Main, KeyCode::Char('4')) => {
            handle_main_select(app, 3)?;
            Ok(())
        }
        (Screen::Main, KeyCode::Char('5')) => {
            handle_main_select(app, 4)?;
            Ok(())
        }
        (Screen::Main, KeyCode::Char('6')) => {
            handle_main_select(app, 5)?;
            Ok(())
        }
        // Devices
        (Screen::Devices, KeyCode::Char('j') | KeyCode::Down) => {
            if !app.devices.is_empty() {
                app.dev_selected = (app.dev_selected + 1) % app.devices.len();
            }
            Ok(())
        }
        (Screen::Devices, KeyCode::Char('k') | KeyCode::Up) => {
            if !app.devices.is_empty() {
                app.dev_selected = if app.dev_selected == 0 {
                    app.devices.len() - 1
                } else {
                    app.dev_selected - 1
                };
            }
            Ok(())
        }
        (Screen::Devices, KeyCode::Enter) => {
            if let Some(device) = app.devices.get(app.dev_selected) {
                app.scan_source = device.path.clone();
                app.scan_mode = ScanMode::Quick;
                app.screen = Screen::ScanSource;
            }
            Ok(())
        }
        // Scan source editing
        (Screen::ScanSource, KeyCode::Tab) => {
            app.scan_mode = match app.scan_mode {
                ScanMode::Quick => ScanMode::Deep,
                ScanMode::Deep => ScanMode::Fragmented,
                ScanMode::Fragmented => ScanMode::Quick,
            };
            Ok(())
        }
        (Screen::ScanSource, KeyCode::Enter) => {
            if app.scan_source.trim().is_empty()
                || app.scan_session.to_string_lossy().trim().is_empty()
            {
                app.message = "please enter both source and session paths".into();
                app.screen = Screen::Message;
            } else {
                app.screen = Screen::ScanConfirm;
            }
            Ok(())
        }
        (Screen::ScanSource, KeyCode::Char(c)) => {
            app.scan_source.push(c);
            Ok(())
        }
        (Screen::ScanSource, KeyCode::Backspace) => {
            app.scan_source.pop();
            Ok(())
        }
        // Scan confirm
        (Screen::ScanConfirm, KeyCode::Enter) => {
            start_scan(app)?;
            Ok(())
        }
        (Screen::ScanConfirm, KeyCode::Esc) => {
            app.screen = Screen::ScanSource;
            Ok(())
        }
        // Scan progress: allow cancel
        (Screen::ScanProgress, KeyCode::Esc) => {
            if app.worker_active {
                app.worker_cancel.store(true, Ordering::Relaxed);
            }
            Ok(())
        }
        // Scan result
        (Screen::ScanResult, KeyCode::Enter) => {
            if let Some(session) = &app.scanned_session {
                app.browse_session = session.clone();
                load_candidates_for_browse(app)?;
            }
            Ok(())
        }
        (Screen::ScanResult, KeyCode::Esc) => {
            app.screen = Screen::Main;
            Ok(())
        }
        // Browse source
        (Screen::BrowseSource, KeyCode::Enter) => {
            load_candidates_for_browse(app)?;
            Ok(())
        }
        (Screen::BrowseSource, KeyCode::Char(c)) => {
            app.browse_session.push(c.to_string());
            Ok(())
        }
        (Screen::BrowseSource, KeyCode::Backspace) => {
            app.browse_session.pop();
            Ok(())
        }
        // Browse list navigation
        (Screen::BrowseList, KeyCode::Char('j') | KeyCode::Down) => {
            move_candidate_selection(app, 1);
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Char('k') | KeyCode::Up) => {
            move_candidate_selection(app, -1);
            Ok(())
        }
        (Screen::BrowseList, KeyCode::PageDown) => {
            move_candidate_page(app, 1);
            Ok(())
        }
        (Screen::BrowseList, KeyCode::PageUp) => {
            move_candidate_page(app, -1);
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Home) => {
            select_candidate(app, 0);
            Ok(())
        }
        (Screen::BrowseList, KeyCode::End) => {
            if let Some(last) = app.candidates.items.len().checked_sub(1) {
                select_candidate(app, last);
            }
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Char(' ')) => {
            let selected_id = app.candidates.selected_item().map(|candidate| candidate.id);
            if let Some(id) = selected_id {
                if !app.candidates.marked.remove(&id) {
                    app.candidates.marked.insert(id);
                }
            }
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Char('a')) => {
            if app.candidates.marked.len() == app.candidates.items.len()
                && !app.candidates.items.is_empty()
            {
                app.candidates.marked.clear();
            } else {
                app.candidates.marked = app.candidates.items.iter().map(|c| c.id).collect();
            }
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Enter) => {
            if app.candidates.marked.is_empty() {
                app.message =
                    "no candidates marked for recovery (press Space to mark, 'a' for all)".into();
                app.screen = Screen::Message;
            } else {
                app.screen = Screen::RecoverDest;
            }
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Esc) => {
            app.screen = Screen::Main;
            Ok(())
        }
        // Recover dest
        (Screen::RecoverDest, KeyCode::Enter) => {
            start_recovery_plan(app)?;
            Ok(())
        }
        (Screen::RecoverDest, KeyCode::Char(c)) => {
            app.recover_dest.push(c);
            Ok(())
        }
        (Screen::RecoverDest, KeyCode::Backspace) => {
            app.recover_dest.pop();
            Ok(())
        }
        (Screen::RecoverDest, KeyCode::Esc) => {
            app.screen = Screen::BrowseList;
            Ok(())
        }
        // Recover plan
        (Screen::RecoverPlan, KeyCode::Char(c)) => {
            app.recover_progress.push(c);
            app.plan_confirmed = app.recover_progress.to_uppercase() == "RECOVER";
            Ok(())
        }
        (Screen::RecoverPlan, KeyCode::Backspace) => {
            app.recover_progress.pop();
            app.plan_confirmed = app.recover_progress.to_uppercase() == "RECOVER";
            Ok(())
        }
        (Screen::RecoverPlan, KeyCode::Enter) => {
            if app.plan_confirmed {
                start_recovery(app)?;
            } else {
                app.message = "type RECOVER to confirm the write plan".into();
                app.screen = Screen::Message;
            }
            Ok(())
        }
        (Screen::RecoverPlan, KeyCode::Esc) => {
            app.recover_summary = None;
            app.recover_progress.clear();
            app.plan_confirmed = false;
            app.screen = Screen::BrowseList;
            Ok(())
        }
        // Recovering: allow cancel
        (Screen::Recovering, KeyCode::Esc) => {
            if app.worker_active {
                app.worker_cancel.store(true, Ordering::Relaxed);
            }
            Ok(())
        }
        // Recover result
        (Screen::RecoverResult, KeyCode::Enter) | (Screen::RecoverResult, KeyCode::Esc) => {
            app.screen = Screen::BrowseList;
            Ok(())
        }
        _ => Ok(()),
    }
}

fn handle_main_select(app: &mut App, index: usize) -> Result<()> {
    match index {
        0 => {
            app.devices.clear();
            app.dev_selected = 0;
            app.screen = Screen::Devices;
        }
        1 => {
            app.scan_mode = ScanMode::Quick;
            app.screen = Screen::ScanSource;
            app.scan_source = String::new();
            app.scan_session = PathBuf::from("./relift-session");
        }
        2 => {
            app.scan_mode = ScanMode::Deep;
            app.screen = Screen::ScanSource;
            app.scan_source = String::new();
            app.scan_session = PathBuf::from("./relift-session-deep");
        }
        3 => {
            app.scan_mode = ScanMode::Fragmented;
            app.screen = Screen::ScanSource;
            app.scan_source = String::new();
            app.scan_session = PathBuf::from("./relift-session-frag");
        }
        4 => {
            app.screen = Screen::BrowseSource;
            app.browse_session = PathBuf::from("./relift-session");
        }
        5 => {
            app.screen = Screen::BrowseSource;
            app.browse_session = PathBuf::from("./relift-session");
            app.message =
                "load a session, then mark candidates with Space and press Enter to recover".into();
        }
        6 => {
            if app.worker_active {
                app.worker_cancel.store(true, Ordering::Relaxed);
            }
            app.screen = Screen::Quit;
        }
        _ => {}
    }
    Ok(())
}

fn ensure_raw_consent(path: &Path, allow_raw_device: bool) -> Result<()> {
    if looks_like_device(path) && !allow_raw_device {
        anyhow::bail!("raw device access requires --allow-raw-device");
    }
    Ok(())
}

fn scan_request(app: &App) -> ScanRequest {
    let mut request = ScanRequest::new(app.scan_session.clone());
    let (carve, fragmented) = match app.scan_mode {
        ScanMode::Quick => (false, false),
        ScanMode::Deep => (true, false),
        ScanMode::Fragmented => (true, true),
    };
    request.carve = carve;
    request.fragmented = fragmented;
    request.cancelled = app.worker_cancel.clone();
    request
}

fn can_start_recovery(app: &App) -> bool {
    app.recover_summary.is_some() && app.recover_progress == "RECOVER" && !app.worker_active
}

fn start_scan(app: &mut App) -> Result<()> {
    if app.worker_active {
        anyhow::bail!("another TUI worker is already running");
    }
    if app.scan_source.trim().is_empty() || app.scan_session.to_string_lossy().trim().is_empty() {
        app.message = "please enter both source and session paths".into();
        app.screen = Screen::Message;
        return Ok(());
    }
    let source = PathBuf::from(app.scan_source.trim());
    let session = app.scan_session.clone();

    // Check raw device consent before spawning the scan worker.
    if let Err(error) = ensure_raw_consent(&source, app.allow_raw_device) {
        app.message = error.to_string();
        app.screen = Screen::Message;
        return Ok(());
    }

    let request = scan_request(app);

    let tx = app.worker_tx.take().context("worker channel missing")?;
    let tx_clone = tx.clone();
    let src_path = source.clone();
    app.worker_cancel.store(false, Ordering::Relaxed);
    app.worker_active = true;

    thread::spawn(move || {
        let result = (|| -> Result<relift_core::session::SessionHeader> {
            let src = open_source(&src_path)
                .with_context(|| format!("could not open source {}", src_path.display()))?;
            let header = run_scan(src.as_ref(), &request, &mut |progress| {
                let _ = tx_clone.send(WorkerMsg::ScanProgress {
                    phase: progress.phase.to_string(),
                    done: progress.done,
                    total: progress.total,
                });
            })?;
            Ok(header)
        })();
        let (ok, message) = match result {
            Ok(h) => (
                true,
                format!("scan complete — {} candidates", h.summary.candidates),
            ),
            Err(e) => (false, format!("scan failed: {e}")),
        };
        let _ = tx_clone.send(WorkerMsg::ScanDone { ok, message });
    });
    app.worker_tx = Some(tx);
    app.scanned_session = Some(session);
    app.scan_done = false;
    app.scan_ok = false;
    app.scan_progress = ScanProgress {
        phase: "starting",
        done: 0,
        total: 0,
    };
    app.screen = Screen::ScanProgress;
    Ok(())
}

fn load_candidates_for_browse(app: &mut App) -> Result<()> {
    match load_candidates(&app.browse_session) {
        Ok(items) => {
            app.candidates.items = items;
            app.candidates.selected = 0;
            app.candidates.offset = 0;
            app.candidates.marked.clear();
            app.browse_ok = true;
            app.browse_message = format!("loaded {} candidates", app.candidates.items.len());
            app.screen = Screen::BrowseList;
        }
        Err(e) => {
            app.message = format!("could not load session: {e}");
            app.screen = Screen::Message;
        }
    }
    Ok(())
}

fn start_recovery_plan(app: &mut App) -> Result<()> {
    if app.recover_dest.trim().is_empty() {
        app.show_message("please enter a destination path");
        return Ok(());
    }
    if app.candidates.marked.is_empty() {
        app.message = "no candidates marked for recovery".into();
        app.screen = Screen::Message;
        return Ok(());
    }

    let session = app.browse_session.clone();
    let dest = PathBuf::from(app.recover_dest.trim());
    let ids: HashSet<u64> = app.candidates.marked.clone();

    // Load session header to get source path
    let header = match load_header(&session) {
        Ok(h) => h,
        Err(e) => {
            app.message = format!("could not read session: {e}");
            app.screen = Screen::Message;
            return Ok(());
        }
    };
    let source_path = PathBuf::from(header.source.path.clone());

    // Validate source consent
    if looks_like_device(&source_path) && !app.allow_raw_device {
        app.message = "session source is a raw device; pass --allow-raw-device to confirm".into();
        app.screen = Screen::Message;
        return Ok(());
    }

    // Validate destination separation (dry-run)
    let src = match open_source(&source_path) {
        Ok(s) => s,
        Err(e) => {
            app.message = format!("could not open source: {e}");
            app.screen = Screen::Message;
            return Ok(());
        }
    };
    if let Err(e) = validate_destination(&src.identity(), &dest) {
        app.message = format!("destination safety check failed: {e}");
        app.screen = Screen::Message;
        return Ok(());
    }

    let tx = app.worker_tx.take().context("worker channel missing")?;
    let tx_clone = tx.clone();
    let cancel = app.worker_cancel.clone();
    app.worker_cancel.store(false, Ordering::Relaxed);
    app.worker_active = true;

    thread::spawn(move || {
        let result = (|| -> Result<relift_core::recover::RecoverySummary> {
            let src = open_source(&source_path)
                .with_context(|| format!("could not open source {}", source_path.display()))?;
            let mut options = RecoverOptions::new(&dest);
            options.dry_run = true;
            options.ids = Some(ids);
            options.verify = true;
            options.cancelled = cancel;
            let summary = run_recovery(&session, src.as_ref(), &options, &mut |_| {})?;
            Ok(summary)
        })();
        let (ok, message) = match result {
            Ok(s) => (
                true,
                format!(
                    "plan ready: {} files, {} bytes",
                    s.attempted,
                    human_size(s.bytes_planned)
                ),
            ),
            Err(e) => (false, format!("plan failed: {e}")),
        };
        let _ = tx_clone.send(WorkerMsg::PlanDone { ok, message });
    });
    app.worker_tx = Some(tx);
    app.recover_summary = None;
    app.recover_progress.clear();
    app.plan_confirmed = false;
    app.screen = Screen::RecoverPlan;
    Ok(())
}

fn start_recovery(app: &mut App) -> Result<()> {
    if app.worker_active {
        anyhow::bail!("another TUI worker is already running");
    }
    let plan = app
        .recover_summary
        .clone()
        .context("no recovery plan available")?;

    if !can_start_recovery(app) {
        app.message = "Type RECOVER exactly, then press Enter to start the write.".into();
        app.screen = Screen::Message;
        return Ok(());
    }

    let session = app.browse_session.clone();
    let header = match load_header(&session) {
        Ok(header) => header,
        Err(error) => {
            app.message = format!("could not read session: {error}");
            app.screen = Screen::Message;
            return Ok(());
        }
    };
    let source_path = PathBuf::from(header.source.path);
    let dest = if app.recover_dest.trim().is_empty() {
        PathBuf::from(plan.destination)
    } else {
        PathBuf::from(app.recover_dest.trim())
    };
    let ids: HashSet<u64> = app.candidates.marked.clone();

    if let Err(error) = ensure_raw_consent(&source_path, app.allow_raw_device) {
        app.message = error.to_string();
        app.screen = Screen::Message;
        return Ok(());
    }

    let tx = app.worker_tx.take().context("worker channel missing")?;
    let tx_clone = tx.clone();
    let cancel = app.worker_cancel.clone();
    app.worker_cancel.store(false, Ordering::Relaxed);
    app.worker_active = true;

    thread::spawn(move || {
        let result = (|| -> Result<relift_core::recover::RecoverySummary> {
            let src = open_source(&source_path)
                .with_context(|| format!("could not open source {}", source_path.display()))?;
            let mut options = RecoverOptions::new(&dest);
            options.dry_run = false;
            options.ids = Some(ids);
            options.verify = true;
            options.cancelled = cancel;
            let summary = run_recovery(&session, src.as_ref(), &options, &mut |progress| {
                let _ = tx_clone.send(WorkerMsg::RecoveryProgress {
                    index: progress.index,
                    total: progress.total,
                    current: progress.current,
                });
            })?;
            Ok(summary)
        })();
        let message = match result {
            Ok(s) => format!(
                "recovery complete: {} ok, {} partial, {} failed, {} skipped, {} bytes",
                s.succeeded,
                s.partial,
                s.failed,
                s.skipped,
                human_size(s.bytes_written)
            ),
            Err(e) => format!("recovery failed: {e}"),
        };
        let _ = tx_clone.send(WorkerMsg::RecoverDone { message });
    });
    app.worker_tx = Some(tx);
    app.recover_progress = "starting...".into();
    app.screen = Screen::Recovering;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use relift_core::candidate::{Candidate, Confidence, DataLocation, EntryState, RecoveryMethod};
    use relift_core::devices::DeviceInfo;
    use relift_core::recover::RecoverySummary;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    fn candidate(id: u64) -> Candidate {
        let mut candidate = Candidate::new(
            format!("f{id}.jpg"),
            10,
            "jpg",
            DataLocation::Raw {
                offset: 0,
                length: 10,
            },
            RecoveryMethod::Carved,
            Confidence::verified(95, "test fixture"),
            "fat32",
        );
        candidate.id = id;
        candidate.state = EntryState::Carved;
        candidate.complete = true;
        candidate
    }

    fn summary() -> RecoverySummary {
        RecoverySummary {
            dry_run: true,
            considered: 1,
            attempted: 1,
            succeeded: 0,
            partial: 0,
            failed: 0,
            skipped: 0,
            bytes_written: 0,
            bytes_planned: 10,
            destination: "./out".to_string(),
            results: Vec::new(),
            results_truncated: false,
            warnings: Vec::new(),
            started: "test-start".to_string(),
            finished: "test-finish".to_string(),
            mapfile: None,
            map_incomplete: 0,
            allow_map_partial: false,
            readback_manifest: None,
        }
    }

    #[test]
    fn menu_enter_executes_highlighted_item_not_the_first() {
        let mut app = App::new(false);
        handle_key(&mut app, KeyCode::Down).unwrap();
        handle_key(&mut app, KeyCode::Enter).unwrap();
        assert_eq!(app.screen, Screen::ScanSource);
        assert_eq!(app.scan_mode, ScanMode::Quick);
    }

    #[test]
    fn scan_mode_is_explicit_and_never_derived_from_the_session_path() {
        let mut app = App::new(false);
        app.scan_session = PathBuf::from("./session-deep-frag");
        app.scan_mode = ScanMode::Quick;
        let request = scan_request(&app);
        assert!(!request.carve && !request.fragmented);
        app.scan_mode = ScanMode::Fragmented;
        let request = scan_request(&app);
        assert!(request.carve && request.fragmented);
    }

    #[cfg(unix)]
    #[test]
    fn raw_device_scan_is_refused_without_the_cli_flag() {
        assert!(ensure_raw_consent(Path::new("/dev/sda"), false).is_err());
        assert!(ensure_raw_consent(Path::new("/dev/sda"), true).is_ok());
        let mut app = App::new(false);
        app.scan_source = "/dev/sda".into();
        app.screen = Screen::ScanConfirm;
        handle_key(&mut app, KeyCode::Enter).unwrap();
        assert_eq!(app.screen, Screen::Message);
        assert!(!app.worker_active);
    }

    #[test]
    fn recovery_requires_explicit_selection() {
        let mut app = App::new(false);
        app.screen = Screen::BrowseList;
        handle_key(&mut app, KeyCode::Enter).unwrap();
        assert_eq!(app.screen, Screen::Message);
        assert!(!app.worker_active);
    }

    #[test]
    fn space_and_a_toggle_marks() {
        let mut app = App::new(false);
        app.candidates.items = vec![candidate(1), candidate(2)];
        app.screen = Screen::BrowseList;
        handle_key(&mut app, KeyCode::Char(' ')).unwrap();
        assert_eq!(app.candidates.marked, [1u64].into_iter().collect());
        handle_key(&mut app, KeyCode::Char('a')).unwrap();
        assert_eq!(app.candidates.marked.len(), 2);
        handle_key(&mut app, KeyCode::Char('a')).unwrap();
        assert!(app.candidates.marked.is_empty());
    }

    #[test]
    fn typed_confirm_gates_recovery() {
        let mut app = App::new(false);
        app.recover_summary = Some(summary());
        app.recover_progress = "recover".into();
        assert!(!can_start_recovery(&app));
        app.recover_progress = "RECOVER".into();
        assert!(can_start_recovery(&app));
        app.worker_active = true;
        assert!(!can_start_recovery(&app));
    }

    #[test]
    fn single_worker_guard_blocks_a_second_job() {
        let mut app = App::new(false);
        app.scan_source = "./img.dd".into();
        app.worker_active = true;
        assert!(start_scan(&mut app).is_err());
    }

    #[test]
    fn escape_on_progress_sets_the_core_cancel_flag() {
        let mut app = App::new(false);
        app.worker_active = true;
        app.screen = Screen::ScanProgress;
        handle_key(&mut app, KeyCode::Esc).unwrap();
        assert!(app.worker_cancel.load(Ordering::Relaxed));
        assert_eq!(app.screen, Screen::ScanProgress);
    }

    #[test]
    fn message_screen_any_key_returns() {
        let mut app = App::new(false);
        app.show_message("hello");
        handle_key(&mut app, KeyCode::Char('x')).unwrap();
        assert_eq!(app.screen, Screen::Main);
        assert!(app.message.is_empty());
    }

    #[test]
    fn browse_pagination_is_page_aligned_and_wraps() {
        let mut app = App::new(false);
        app.candidates.items = (0..45).map(candidate).collect();
        app.screen = Screen::BrowseList;
        handle_key(&mut app, KeyCode::PageDown).unwrap();
        assert_eq!((app.candidates.selected, app.candidates.offset), (20, 20));
        handle_key(&mut app, KeyCode::End).unwrap();
        assert_eq!((app.candidates.selected, app.candidates.offset), (44, 40));
        handle_key(&mut app, KeyCode::Home).unwrap();
        assert_eq!((app.candidates.selected, app.candidates.offset), (0, 0));
        handle_key(&mut app, KeyCode::Up).unwrap();
        assert_eq!((app.candidates.selected, app.candidates.offset), (44, 40));
    }

    #[test]
    fn devices_enter_prefills_the_scan_source() {
        let mut app = App::new(false);
        app.devices = vec![DeviceInfo {
            path: "/dev/sdb".into(),
            kind: "disk".into(),
            label: None,
            filesystem: Some("ntfs".into()),
            size: Some(1024),
            sector_size: Some(512),
            read_only: Some(false),
            accessible: true,
            access_probed: false,
            note: None,
        }];
        app.screen = Screen::Devices;
        handle_key(&mut app, KeyCode::Enter).unwrap();
        assert_eq!(app.screen, Screen::ScanSource);
        assert_eq!(app.scan_source, "/dev/sdb");
        assert_eq!(app.scan_mode, ScanMode::Quick);
    }

    #[test]
    fn plan_esc_clears_the_plan_and_returns_to_candidates() {
        let mut app = App::new(false);
        app.recover_summary = Some(summary());
        app.recover_progress = "RECOVER".into();
        app.screen = Screen::RecoverPlan;
        handle_key(&mut app, KeyCode::Esc).unwrap();
        assert!(app.recover_summary.is_none());
        assert!(app.recover_progress.is_empty());
        assert_eq!(app.screen, Screen::BrowseList);
    }
}
