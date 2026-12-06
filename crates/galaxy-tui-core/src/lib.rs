//! `galaxy-tui-core`: Shared TUI theme system, vim navigation primitives, and Ratatui widgets
//! for `gnat-rs`, `sparktop-rs`, and `tempo-rs`.

pub mod themes;
pub mod widgets;

pub use themes::{
    DEFAULT_THEME, ParsedColors, ParsedTheme, THEME_NAMES, Theme, ThemeColors, ThemeError,
    builtin_theme, lerp_color, next_theme, parse_hex_color, parse_hex_rgb, prev_theme,
    resolve_theme, theme_names,
};
pub use widgets::{
    CommandBarState, KeyHint, PromptMode, TableNavState, centered_fixed_rect, centered_rect,
    render_command_bar, render_confirm_modal, render_key_hints,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::style::Color;

    #[test]
    fn test_all_26_builtin_themes_parse_cleanly() {
        let names = theme_names();
        assert_eq!(names.len(), 26);
        assert_eq!(DEFAULT_THEME, "tokyonight-night");
        for &name in names {
            let theme = builtin_theme(name);
            assert!(theme.is_some(), "missing theme {name}");
            let parsed = theme.unwrap().parse();
            assert!(parsed.is_ok(), "failed to parse theme {name}: {parsed:?}");
            let parsed = parsed.unwrap();
            assert_eq!(parsed.key, name);
        }
    }

    #[test]
    fn test_theme_cycling_and_lerp() {
        let next = next_theme("tokyonight-night");
        assert_eq!(next, "tokyonight-storm");
        let prev = prev_theme("tokyonight-storm");
        assert_eq!(prev, "tokyonight-night");

        let c = lerp_color(Color::Rgb(0, 0, 0), Color::Rgb(100, 200, 50), 0.5);
        assert_eq!(c, Color::Rgb(50, 100, 25));
    }

    #[test]
    fn test_vim_table_nav_state() {
        let mut nav = TableNavState::new(10);
        assert_eq!(nav.selected, 0);

        nav.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert_eq!(nav.selected, 1);

        nav.handle_key(KeyEvent::new(KeyCode::Char('G'), KeyModifiers::SHIFT));
        assert_eq!(nav.selected, 9);

        nav.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        nav.handle_key(KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE));
        assert_eq!(nav.selected, 0);
    }

    #[test]
    fn test_command_bar_ghost_suggestion() {
        let mut bar = CommandBarState::default();
        bar.activate_command();
        bar.input = "th".to_string();
        let candidates = &["streams", "theme", "quit"];
        assert_eq!(bar.ghost_suggestion(candidates), Some("eme"));
    }
}
