//! Terminal User Interface (TUI) for Relift.
//!
//! Provides a full-screen terminal interface for scan, browse, filter,
//! preview, and recover operations using ratatui and crossterm.

use anyhow::Result;
use crossterm::event::{
    DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph},
    Terminal,
};
use std::io;

/// Run the TUI application.
pub fn run(_source: Option<std::path::PathBuf>, _session: Option<std::path::PathBuf>) -> Result<()> {
    // Setup terminal
    io::stdout().execute(EnterAlternateScreen)?;
    io::stdout().execute(EnableMouseCapture)?;
    crossterm::terminal::enable_raw_mode()?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    let mut selected: usize = 0;
    let items = [
        "Scan a source (quick metadata)",
        "Scan a source (deep carving)",
        "List candidates in a session",
        "Recover selected candidates",
        "View device information",
        "View registered carve formats",
        "Quit",
    ];

    let mut running = true;
    let result = loop {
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

            // Title
            let title = ratatui::widgets::Paragraph::new("Relift - Data Recovery TUI")
                .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
                .block(
                    ratatui::widgets::Block::default()
                        .borders(Borders::ALL)
                        .title("Relift"),
                );
            f.render_widget(title, chunks[0]);

            // Menu list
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
                .block(
                    ratatui::widgets::Block::default()
                        .borders(Borders::ALL)
                        .title("Main Menu"),
                )
                .highlight_style(Style::default().bg(Color::Green));
            f.render_stateful_widget(list, chunks[1], &mut list_state(selected));

            // Help
            let help = Paragraph::new(Line::from(vec![
                Span::raw("↑↓ navigate, "),
                Span::styled("Enter", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(" select, "),
                Span::styled("q", Style::default().add_modifier(Modifier::BOLD)),
                Span::raw(" quit"),
            ]))
            .block(Block::default().borders(Borders::ALL));
            f.render_widget(help, chunks[2]);
        })?;

        if let Event::Key(key) = crossterm::event::read()? {
            if key.kind == KeyEventKind::Press {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        running = false;
                        break Ok(());
                    }
                    KeyCode::Up => {
                        if selected > 0 {
                            selected -= 1;
                        }
                    }
                    KeyCode::Down => {
                        if selected < items.len() - 1 {
                            selected += 1;
                        }
                    }
                    KeyCode::Enter => {
                        match selected {
                            0 => println!("Selected: scan quick"),
                            1 => println!("Selected: scan deep"),
                            2 => println!("Selected: list"),
                            3 => println!("Selected: recover"),
                            4 => println!("Selected: devices"),
                            5 => println!("Selected: formats"),
                            6 => {
                                running = false;
                                break Ok(());
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }

        if !running {
            break Ok(());
        }
    };

    // Restore terminal
    io::stdout().execute(LeaveAlternateScreen)?;
    io::stdout().execute(DisableMouseCapture)?;
    crossterm::terminal::disable_raw_mode()?;

    result
}

fn list_state(selected: usize) -> ratatui::widgets::ListState {
    let mut state = ratatui::widgets::ListState::default();
    state.select(Some(selected));
    state
}
