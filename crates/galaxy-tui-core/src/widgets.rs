//! Shared vim-style navigation, command/filter bars, key hints, and modal helpers for Ratatui TUIs.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph};

use crate::themes::ParsedTheme;

/// Keybinding hint pair displayed in bottom status/hint bars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHint {
    pub key: String,
    pub description: String,
}

impl KeyHint {
    pub fn new(key: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            description: description.into(),
        }
    }
}

/// Stateful vim-style table/list navigation (`j`, `k`, `g`, `G`, `Ctrl-d`, `Ctrl-u`, `PageDown`, `PageUp`).
#[derive(Debug, Clone, Default)]
pub struct TableNavState {
    pub selected: usize,
    pub offset: usize,
    pub len: usize,
    pub page_size: usize,
    pending_g: bool,
}

impl TableNavState {
    pub fn new(len: usize) -> Self {
        Self {
            selected: 0,
            offset: 0,
            len,
            page_size: 20,
            pending_g: false,
        }
    }

    pub fn set_len(&mut self, len: usize) {
        self.len = len;
        if self.len == 0 {
            self.selected = 0;
            self.offset = 0;
        } else if self.selected >= self.len {
            self.selected = self.len - 1;
        }
    }

    pub fn move_down(&mut self, delta: usize) {
        self.pending_g = false;
        if self.len == 0 {
            self.selected = 0;
            return;
        }
        self.selected = (self.selected + delta).min(self.len - 1);
    }

    pub fn move_up(&mut self, delta: usize) {
        self.pending_g = false;
        if self.len == 0 {
            self.selected = 0;
            return;
        }
        self.selected = self.selected.saturating_sub(delta);
    }

    pub fn move_top(&mut self) {
        self.pending_g = false;
        self.selected = 0;
        self.offset = 0;
    }

    pub fn move_bottom(&mut self) {
        self.pending_g = false;
        if self.len > 0 {
            self.selected = self.len - 1;
        }
    }

    /// Processes a vim navigation `KeyEvent`, returning `true` if handled.
    pub fn handle_key(&mut self, key: KeyEvent) -> bool {
        let half_page = (self.page_size / 2).max(1);
        match (key.code, key.modifiers) {
            (KeyCode::Char('j') | KeyCode::Down, KeyModifiers::NONE) => {
                self.move_down(1);
                true
            }
            (KeyCode::Char('k') | KeyCode::Up, KeyModifiers::NONE) => {
                self.move_up(1);
                true
            }
            (KeyCode::Char('G') | KeyCode::End, _) => {
                self.move_bottom();
                true
            }
            (KeyCode::Home, _) => {
                self.move_top();
                true
            }
            (KeyCode::Char('g'), KeyModifiers::NONE) => {
                if self.pending_g {
                    self.move_top();
                } else {
                    self.pending_g = true;
                }
                true
            }
            (KeyCode::Char('d'), m) if m.contains(KeyModifiers::CONTROL) => {
                self.move_down(half_page);
                true
            }
            (KeyCode::Char('u'), m) if m.contains(KeyModifiers::CONTROL) => {
                self.move_up(half_page);
                true
            }
            (KeyCode::PageDown, _) => {
                self.move_down(self.page_size.max(1));
                true
            }
            (KeyCode::PageUp, _) => {
                self.move_up(self.page_size.max(1));
                true
            }
            _ => {
                self.pending_g = false;
                false
            }
        }
    }
}

/// Mode for the interactive prompt bar (`:command` or `/filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PromptMode {
    #[default]
    Inactive,
    Command,
    Filter,
}

/// Interactive `:command` and `/filter` input bar with ghost completion support.
#[derive(Debug, Clone, Default)]
pub struct CommandBarState {
    pub mode: PromptMode,
    pub input: String,
    pub cursor: usize,
    pub history: Vec<String>,
}

impl CommandBarState {
    pub fn activate_command(&mut self) {
        self.mode = PromptMode::Command;
        self.input.clear();
        self.cursor = 0;
    }

    pub fn activate_filter(&mut self, current_filter: &str) {
        self.mode = PromptMode::Filter;
        self.input = current_filter.to_string();
        self.cursor = self.input.len();
    }

    pub fn deactivate(&mut self) {
        self.mode = PromptMode::Inactive;
    }

    pub fn is_active(&self) -> bool {
        self.mode != PromptMode::Inactive
    }

    /// Returns ghost completion suffix from `candidates`, if any prefix matches `self.input`.
    pub fn ghost_suggestion<'a>(&self, candidates: &'a [&'a str]) -> Option<&'a str> {
        if self.input.is_empty() {
            return None;
        }
        for &cand in candidates {
            if let Some(rest) = cand.strip_prefix(&self.input)
                && !rest.is_empty()
            {
                return Some(rest);
            }
        }
        None
    }
}

/// Computes a centered rectangle inside `area` with percentage or fixed dimensions.
pub fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100_u16.saturating_sub(percent_y)) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100_u16.saturating_sub(percent_y)) / 2),
        ])
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100_u16.saturating_sub(percent_x)) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100_u16.saturating_sub(percent_x)) / 2),
        ])
        .split(vertical[1])[1]
}

/// Computes a centered rectangle with fixed width and height clamped to `area`.
pub fn centered_fixed_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    let x = area.x + (area.width.saturating_sub(w)) / 2;
    let y = area.y + (area.height.saturating_sub(h)) / 2;
    Rect::new(x, y, w, h)
}

/// Renders a row of `[key] description` hints styled with `theme`.
pub fn render_key_hints(frame: &mut Frame, area: Rect, hints: &[KeyHint], theme: &ParsedTheme) {
    let mut spans = Vec::with_capacity(hints.len() * 3);
    for (idx, h) in hints.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled("  ", Style::default().fg(theme.colors.fg_dim)));
        }
        spans.push(Span::styled(
            format!("<{}>", h.key),
            Style::default()
                .fg(theme.colors.key)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {}", h.description),
            Style::default().fg(theme.colors.fg_dim),
        ));
    }
    let paragraph =
        Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.colors.bg_dark));
    frame.render_widget(paragraph, area);
}

/// Renders an active `:command` or `/filter` bar with optional ghost text.
pub fn render_command_bar(
    frame: &mut Frame,
    area: Rect,
    bar: &CommandBarState,
    candidates: &[&str],
    theme: &ParsedTheme,
) {
    let prefix = match bar.mode {
        PromptMode::Command => ":",
        PromptMode::Filter => "/",
        PromptMode::Inactive => "",
    };
    let mut spans = vec![
        Span::styled(
            prefix,
            Style::default()
                .fg(theme.colors.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(&bar.input, Style::default().fg(theme.colors.fg)),
    ];
    if let Some(ghost) = bar.ghost_suggestion(candidates) {
        spans.push(Span::styled(
            ghost,
            Style::default().fg(theme.colors.fg_dim),
        ));
    }
    let p = Paragraph::new(Line::from(spans)).style(Style::default().bg(theme.colors.bg_dark));
    frame.render_widget(p, area);
}

/// Renders a confirmation modal dialog over the current frame.
pub fn render_confirm_modal(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    message: &str,
    theme: &ParsedTheme,
) {
    let modal_area = centered_fixed_rect(60, 7, area);
    frame.render_widget(Clear, modal_area);
    let block = Block::default()
        .title(format!(" {title} "))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme.colors.accent))
        .style(
            Style::default()
                .bg(theme.colors.bg_light)
                .fg(theme.colors.fg),
        );
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(message, Style::default().fg(theme.colors.fg))),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "[y/Enter]",
                Style::default()
                    .fg(theme.colors.healthy)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Confirm   ", Style::default().fg(theme.colors.fg_dim)),
            Span::styled(
                "[n/Esc]",
                Style::default()
                    .fg(theme.colors.error)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Cancel", Style::default().fg(theme.colors.fg_dim)),
        ]),
    ];
    let p = Paragraph::new(lines).block(block);
    frame.render_widget(p, modal_area);
}
