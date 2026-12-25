//! Font selection and `Shaping::Advanced` widget helpers so Japanese and
//! other non-ASCII scripts render cleanly on Linux under `iced 0.13`.

use std::process::Command;
use std::sync::OnceLock;

use iced::widget::{self, text, Checkbox, Text};
use iced::Font;

static DETECTED_FONT: OnceLock<Font> = OnceLock::new();

/// Parse the primary font family name from `fc-match -f '%{family}\n'` output.
///
/// `fc-match` may return comma-separated aliases (e.g.,
/// `"Noto Sans CJK JP,Noto Sans CJK JP Regular"`). We extract the first
/// non-empty family name.
pub fn parse_fc_match_family(raw: &str) -> Option<String> {
    let first_line = raw.lines().next()?.trim();
    let family = first_line.split(',').next()?.trim();
    if family.is_empty() {
        None
    } else {
        Some(family.to_string())
    }
}

fn query_fc_match_family(pattern: &str) -> Option<String> {
    let output = Command::new("fc-match")
        .args(["-f", "%{family}\n", pattern])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    parse_fc_match_family(&stdout)
}

/// Detect the system's preferred Japanese sans-serif font family via
/// `fontconfig` (`fc-match`) and cache it as an `iced::Font`.
///
/// Falls back to [`Font::DEFAULT`] if `fc-match` is unavailable; combined with
/// [`text::Shaping::Advanced`] on widgets, `cosmic-text` still performs full
/// system font fallback.
pub fn detect_japanese_font() -> Font {
    *DETECTED_FONT.get_or_init(|| {
        let family = query_fc_match_family("sans-serif:lang=ja")
            .or_else(|| query_fc_match_family(":lang=ja"));
        match family {
            Some(name) => {
                let leaked: &'static str = Box::leak(name.into_boxed_str());
                Font::with_name(leaked)
            }
            None => Font::DEFAULT,
        }
    })
}

/// Create a [`Text`] widget with [`text::Shaping::Advanced`] enabled so
/// `cosmic-text` performs system font fallback for Japanese / CJK and symbols.
pub fn ui_text<'a>(content: impl text::IntoFragment<'a>) -> Text<'a> {
    widget::text(content).shaping(text::Shaping::Advanced)
}

/// Create a [`Checkbox`] widget with [`text::Shaping::Advanced`] enabled.
pub fn ui_checkbox<'a, Message>(
    label: impl Into<String>,
    is_checked: bool,
) -> Checkbox<'a, Message> {
    widget::checkbox(label, is_checked).text_shaping(text::Shaping::Advanced)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_fc_match_family_handles_single_and_comma_aliases() {
        assert_eq!(
            parse_fc_match_family("Noto Sans CJK JP\n"),
            Some("Noto Sans CJK JP".to_string())
        );
        assert_eq!(
            parse_fc_match_family("Noto Sans CJK JP,Noto Sans CJK JP Regular\n"),
            Some("Noto Sans CJK JP".to_string())
        );
        assert_eq!(parse_fc_match_family("  \n"), None);
        assert_eq!(parse_fc_match_family(""), None);
    }

    #[test]
    fn detect_japanese_font_is_idempotent() {
        let first = detect_japanese_font();
        let second = detect_japanese_font();
        assert_eq!(first, second);
    }
}
