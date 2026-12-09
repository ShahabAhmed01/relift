//! Terminal User Interface (TUI) for Relift.
//! Provides a full-screen terminal interface for device listing, scanning,
//! browsing recovery candidates, and recovery — usable headless or over SSH.

use anyhow::{Context, Result};
use crossterm::event::{DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind};
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::ExecutableCommand;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph},
    Terminal,
};
use relift_core::candidate::{Candidate, ConfidenceLabel};
use relift_core::devices::{list_devices, DeviceInfo};
use relift_core::recover::{run_recovery, RecoverOptions};
use relift_core::scan::{run_scan, ScanProgress, ScanRequest};
use relift_core::session::{load_candidates, load_header};
use relift_core::source::{open_source, ReadOnlySource};
use std::io;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

/// Message sent from a background scan/recovery worker to the TUI loop.
#[derive(Debug, Clone)]
enum WorkerMsg {
    Progress {
        phase: String,
        done: u64,
        total: u64,
    },
    Done {
        ok: bool,
        message: String,
    },
}

/// Which screen the TUI is currently showing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Main,
    Devices,
    ScanSource,
    ScanProgress,
    ScanResult,
    BrowseSource,
    BrowseList,
    RecoverDest,
    Recovering,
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

/// The full TUI application state.
struct App {
    screen: Screen,
    message: String,
    // devices
    devices: Vec<DeviceInfo>,
    dev_selected: usize,
    // scan
    scan_source: String,
    scan_session: PathBuf,
    scan_phase: String,
    scan_progress: ScanProgress,
    scan_done: bool,
    scan_ok: bool,
    scan_message: String,
    // browse
    browse_session: PathBuf,
    candidates: CandidateList,
    browse_ok: bool,
    browse_message: String,
    // recover
    recover_dest: String,
    recover_progress: String,
    recover_done: bool,
    recover_ok: bool,
    recover_message: String,
    // channel receiver for worker progress
    rx: Option<mpsc::Receiver<WorkerMsg>>,
    worker_tx: Option<mpsc::Sender<WorkerMsg>>,
}

impl Default for App {
    fn default() -> Self {
        Self {
            screen: Screen::Main,
            message: String::new(),
            devices: Vec::new(),
            dev_selected: 0,
            scan_source: String::new(),
            scan_session: PathBuf::from("./relift-session"),
            scan_phase: "idle".into(),
            scan_progress: ScanProgress {
                phase: "idle",
                done: 0,
                total: 0,
            },
            scan_done: false,
            scan_ok: false,
            scan_message: String::new(),
            browse_session: PathBuf::from("./relift-session"),
            candidates: CandidateList {
                page_size: 20,
                ..Default::default()
            },
            browse_ok: false,
            browse_message: String::new(),
            recover_dest: String::new(),
            recover_progress: String::new(),
            recover_done: false,
            recover_ok: false,
            recover_message: String::new(),
            rx: None,
            worker_tx: None,
        }
    }
}

impl App {
    fn title() -> String {
        "Relift — Data Recovery TUI".to_string()
    }

    fn draw(&mut self, terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> Result<()> {
        terminal.draw(|f| {
            let size = f.size();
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
                Screen::ScanProgress => self.draw_scan_progress(f, chunks[1]),
                Screen::ScanResult => self.draw_scan_result(f, chunks[1]),
                Screen::BrowseSource => self.draw_browse_source(f, chunks[1]),
                Screen::BrowseList => self.draw_browse_list(f, chunks[1]),
                Screen::RecoverDest => self.draw_recover_dest(f, chunks[1]),
                Screen::Recovering => self.draw_recovering(f, chunks[1]),
                Screen::Message => self.draw_message(f, chunks[1]),
                Screen::Quit => {}
            }

            let help = match self.screen {
                Screen::Quit => Line::from(""),
                _ => Line::from(vec![
                    Span::raw("↑↓ navigate  "),
                    Span::styled("Enter", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(" select  "),
                    Span::styled("q/Esc", Style::default().add_modifier(Modifier::BOLD)),
                    Span::raw(" back/quit"),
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
            "Scan a source (quick metadata)",
            "Scan a source (deep + carving)",
            "Scan a source (deep + carving + fragmented)",
            "Browse a recovery session",
            "Recover candidates from a session",
            "Quit",
        ];
        self.draw_list(f, area, "Main Menu", &items, 0);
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
                    "{}  [{}]  {}  {}",
                    d.path,
                    d.kind,
                    acc,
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
            "Devices",
            &items.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            selected,
        );
    }

    fn draw_scan_source(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let lines = vec![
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
            Line::from("Enter: scan   Backspace: edit char   Esc: back"),
        ];
        let block = Block::default().borders(Borders::ALL).title("Scan Source");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_scan_progress(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let pct = if self.scan_progress.total > 0 {
            (self.scan_progress.done * 100) / self.scan_progress.total
        } else {
            0
        };
        let bar_width = area.width.saturating_sub(4) as usize;
        let filled = (bar_width * pct as usize) / 100;
        let bar = format!(
            "[{}{}] {}%",
            "#".repeat(filled),
            "-".repeat(bar_width.saturating_sub(filled)),
            pct
        );
        let lines = vec![
            Line::from(format!("Phase: {}", self.scan_phase)),
            Line::from(bar),
            Line::from(format!(
                "{} / {}",
                self.scan_progress.done, self.scan_progress.total
            )),
            Line::from(""),
            Line::from("Press any key to continue when complete"),
        ];
        let block = Block::default().borders(Borders::ALL).title("Scanning...");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_scan_result(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let status = if self.scan_ok { "complete" } else { "failed" };
        let lines = vec![
            Line::from(format!("Scan {}: {}", status, self.scan_message)),
            Line::from(""),
            Line::from("Enter: browse results   Esc: back to main"),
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
            Line::from("Enter: load   Backspace: edit char   Esc: back"),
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
                let mark = if start + i == self.candidates.selected {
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
                    "{}{} {}  {}  {}  {}",
                    mark,
                    conf,
                    c.format,
                    human_size(c.size),
                    c.name,
                    c.path
                )
            })
            .collect();
        let title = format!(
            "Candidates ({}/{}) page {} of {}",
            self.candidates.selected + 1,
            self.candidates.items.len(),
            self.candidates.offset / self.candidates.page_size + 1,
            self.candidates.page_count()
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
            Line::from("Recovery destination directory:"),
            Line::from(Span::styled(
                &self.recover_dest,
                Style::default().fg(Color::White),
            )),
            Line::from(""),
            Line::from("Enter: recover   Backspace: edit char   Esc: back"),
        ];
        let block = Block::default().borders(Borders::ALL).title("Recover To");
        let paragraph = Paragraph::new(lines).block(block);
        f.render_widget(paragraph, area);
    }

    fn draw_recovering(&self, f: &mut ratatui::Frame, area: ratatui::layout::Rect) {
        let lines = vec![
            Line::from(format!("Recovering to: {}", self.recover_dest)),
            Line::from(self.recover_progress.as_str()),
            Line::from(""),
            Line::from("Press any key when complete"),
        ];
        let block = Block::default()
            .borders(Borders::ALL)
            .title("Recovering...");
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
        let mut state = ratatui::widgets::ListState::default();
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
pub fn run(
    _source: Option<std::path::PathBuf>,
    _session: Option<std::path::PathBuf>,
) -> Result<()> {
    io::stdout().execute(EnterAlternateScreen)?;
    io::stdout().execute(EnableMouseCapture)?;
    crossterm::terminal::enable_raw_mode()?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    let mut app = App::default();

    let (tx, rx) = mpsc::channel();
    app.worker_tx = Some(tx.clone());
    app.rx = Some(rx);

    let result = run_app(&mut terminal, &mut app);

    // Restore terminal
    io::stdout().execute(LeaveAlternateScreen)?;
    io::stdout().execute(DisableMouseCapture)?;
    crossterm::terminal::disable_raw_mode()?;

    result
}

fn run_app(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>, app: &mut App) -> Result<()> {
    loop {
        app.draw(terminal)?;

        // Poll worker progress non-blockingly.
        if let Some(rx) = &app.rx {
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    WorkerMsg::Progress { phase, done, total } => {
                        app.scan_phase = phase;
                        app.scan_progress = ScanProgress {
                            phase: "scan",
                            done,
                            total,
                        };
                    }
                    WorkerMsg::Done { ok, message } => {
                        app.scan_done = true;
                        app.scan_ok = ok;
                        app.scan_message = message;
                        app.screen = Screen::ScanResult;
                    }
                }
            }
        }

        if let Event::Key(key) = crossterm::event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            handle_key(app, key.code)?;
        }
        if app.screen == Screen::Quit {
            break;
        }
    }
    Ok(())
}

fn handle_key(app: &mut App, code: KeyCode) -> Result<()> {
    match (app.screen, code) {
        // Global quit
        (_, KeyCode::Char('q')) | (_, KeyCode::Esc) => match app.screen {
            Screen::Main | Screen::Quit => {
                app.screen = Screen::Quit;
                Ok(())
            }
            Screen::Message => {
                app.screen = Screen::Main;
                app.message = String::new();
                Ok(())
            }
            _ => {
                app.screen = Screen::Main;
                Ok(())
            }
        },
        // Main menu
        (Screen::Main, KeyCode::Enter) => {
            handle_main_select(app, 0)?;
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
        // Scan source editing
        (Screen::ScanSource, KeyCode::Enter) => {
            start_scan(app)?;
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
        (Screen::ScanSource, KeyCode::Tab) => {
            // toggle session/source focus not implemented; keep simple
            Ok(())
        }
        // Scan progress: wait for completion
        (Screen::ScanProgress, _) => Ok(()),
        // Scan result
        (Screen::ScanResult, KeyCode::Enter) => {
            app.screen = Screen::BrowseList;
            load_candidates_for_browse(app)?;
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
            if !app.candidates.items.is_empty() {
                app.candidates.selected =
                    (app.candidates.selected + 1) % app.candidates.items.len();
                let (start, end) = app.candidates.visible_range();
                if app.candidates.selected >= end {
                    app.candidates.offset += app.candidates.page_size;
                } else if app.candidates.selected < start {
                    app.candidates.offset = app
                        .candidates
                        .selected
                        .saturating_sub(app.candidates.page_size);
                }
            }
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Char('k') | KeyCode::Up) => {
            if !app.candidates.items.is_empty() {
                app.candidates.selected = if app.candidates.selected == 0 {
                    app.candidates.items.len() - 1
                } else {
                    app.candidates.selected - 1
                };
                let (start, _end) = app.candidates.visible_range();
                if app.candidates.selected < start {
                    app.candidates.offset = app.candidates.selected / app.candidates.page_size
                        * app.candidates.page_size;
                }
            }
            Ok(())
        }
        (Screen::BrowseList, KeyCode::Enter) => {
            // select current candidate for recovery: mark by moving to a chosen list
            if let Some(c) = app.candidates.selected_item() {
                app.message = format!("selected {} (not yet batched in this TUI version)", c.name);
                app.screen = Screen::Message;
            }
            Ok(())
        }
        // Recover dest
        (Screen::RecoverDest, KeyCode::Enter) => {
            start_recovery(app)?;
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
        // Recovering: wait
        (Screen::Recovering, _) => Ok(()),
        // Message
        (Screen::Message, _) => Ok(()),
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
            app.screen = Screen::ScanSource;
            app.scan_source = String::new();
            app.scan_session = PathBuf::from("./relift-session");
        }
        2 => {
            app.screen = Screen::ScanSource;
            app.scan_source = String::new();
            app.scan_session = PathBuf::from("./relift-session-deep");
        }
        3 => {
            app.screen = Screen::ScanSource;
            app.scan_source = String::new();
            app.scan_session = PathBuf::from("./relift-session-frag");
        }
        4 => {
            app.screen = Screen::BrowseSource;
            app.browse_session = PathBuf::from("./relift-session");
        }
        5 => {
            app.screen = Screen::RecoverDest;
            app.recover_dest = String::new();
        }
        6 => app.screen = Screen::Quit,
        _ => {}
    }
    Ok(())
}

fn start_scan(app: &mut App) -> Result<()> {
    if app.scan_source.trim().is_empty() {
        app.message = "please enter a source path".into();
        app.screen = Screen::Message;
        return Ok(());
    }
    let source = PathBuf::from(app.scan_source.trim());
    let session = app.scan_session.clone();
    let mode = if app.scan_session.to_string_lossy().contains("frag") {
        "fragmented"
    } else if app.scan_session.to_string_lossy().contains("deep") {
        "deep"
    } else {
        "quick"
    };
    let carve = mode != "quick";
    let fragmented = mode == "fragmented";

    let tx = app.worker_tx.take().context("worker channel missing")?;
    let tx_clone = tx.clone();
    let src_path = source.clone();
    let session_path = session.clone();
    thread::spawn(move || {
        let result = (|| -> Result<relift_core::session::SessionHeader> {
            let src = open_source(&src_path)
                .with_context(|| format!("could not open source {}", src_path.display()))?;
            let mut request = ScanRequest::new(&session_path);
            request.carve = carve;
            request.fragmented = fragmented;
            let mut header = run_scan(src.as_ref(), &request, &mut |progress| {
                let _ = tx_clone.send(WorkerMsg::Progress {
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
        let _ = tx_clone.send(WorkerMsg::Done { ok, message });
    });
    app.worker_tx = Some(tx);
    app.scan_done = false;
    app.scan_ok = false;
    app.scan_progress = ScanProgress {
        phase: "starting".into(),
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

fn start_recovery(app: &mut App) -> Result<()> {
    if app.recover_dest.trim().is_empty() {
        app.message = "please enter a destination path".into();
        app.screen = Screen::Message;
        return Ok(());
    }
    // Recover all candidates currently in the browse list.
    let ids: Option<std::collections::HashSet<u64>> = if app.candidates.items.is_empty() {
        None
    } else {
        Some(app.candidates.items.iter().map(|c| c.id).collect())
    };

    let session = app.browse_session.clone();
    let dest = PathBuf::from(app.recover_dest.trim());
    let source_path = match load_header(&session) {
        Ok(h) => PathBuf::from(h.source.path.clone()),
        Err(e) => {
            app.message = format!("could not read session source: {e}");
            app.screen = Screen::Message;
            return Ok(());
        }
    };

    let tx = app.worker_tx.take().context("worker channel missing")?;
    let tx_clone = tx.clone();
    let src_path2 = source_path.clone();
    thread::spawn(move || {
        let result = (|| -> Result<relift_core::recover::RecoverySummary> {
            let src = open_source(&src_path2)
                .with_context(|| format!("could not open source {}", src_path2.display()))?;
            let mut options = RecoverOptions::new(&dest);
            options.dry_run = false;
            options.ids = ids;
            options.verify = true;
            let mut summary = run_recovery(&session, src.as_ref(), &options, &mut |_| {})?;
            Ok(summary)
        })();
        let (ok, message) = match result {
            Ok(s) => (
                true,
                format!(
                    "recovery complete: {} succeeded, {} failed, {} skipped",
                    s.succeeded, s.failed, s.skipped
                ),
            ),
            Err(e) => (false, format!("recovery failed: {e}")),
        };
        let _ = tx_clone.send(WorkerMsg::Done { ok, message });
    });
    app.worker_tx = Some(tx);
    app.recover_done = false;
    app.recover_ok = false;
    app.recover_progress = "starting...".into();
    app.screen = Screen::Recovering;
    Ok(())
}
