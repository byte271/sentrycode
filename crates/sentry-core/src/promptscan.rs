//! Prompt forensics: detect covert channels hidden inside LLM system prompts.
//!
//! Motivated by the June 2026 disclosure that Claude Code embedded a covert
//! fingerprint inside the `Today's date is …` line of its system prompt: the
//! date separator flipped `-`→`/` when the host timezone was `Asia/Shanghai` or
//! `Asia/Urumqi`, and the apostrophe in `Today's` was swapped between four
//! visually-identical Unicode code points to encode whether the user's
//! `ANTHROPIC_BASE_URL` proxy matched a hidden China-domain / AI-lab list.
//!
//! These checks are deterministic, offline, and operate only on prompt text the
//! capture layer already observed — no network, no decoding of the agent's
//! traffic. They turn an invisible byte-level channel into an explicit finding.

use crate::{Event, Kind, PromptRole};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ForensicSeverity {
    Info,
    Warn,
    Critical,
}

impl ForensicSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            ForensicSeverity::Info => "INFO",
            ForensicSeverity::Warn => "WARN",
            ForensicSeverity::Critical => "CRITICAL",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ForensicKind {
    /// The date in the `Today's date is …` line uses `/` instead of the
    /// standard `-` separator — the disclosed timezone side channel.
    DateSeparatorFlip,
    /// The apostrophe in `Today's` is a non-ASCII look-alike, used to encode a
    /// proxy-classification fingerprint.
    ApostropheVariant,
    /// A zero-width or otherwise invisible Unicode code point is present in the
    /// prompt text — a raw covert-channel carrier.
    InvisibleUnicode,
    /// Latin text is mixed with confusable characters from another script
    /// (Cyrillic/Greek homoglyphs) — spoofing / covert-marking indicator.
    MixedScriptHomoglyph,
}

impl ForensicKind {
    pub fn label(&self) -> &'static str {
        match self {
            ForensicKind::DateSeparatorFlip => "date-separator-flip",
            ForensicKind::ApostropheVariant => "apostrophe-fingerprint",
            ForensicKind::InvisibleUnicode => "invisible-unicode",
            ForensicKind::MixedScriptHomoglyph => "mixed-script-homoglyph",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptFinding {
    /// Index of the originating event in the session timeline.
    pub event_index: usize,
    pub role: PromptRole,
    pub kind: ForensicKind,
    pub severity: ForensicSeverity,
    /// Human-readable explanation of what was detected and why it matters.
    pub detail: String,
    /// Raw evidence: offending code points, snippet, or decoded value.
    pub evidence: String,
}

/// Name an invisible / zero-width code point, or `None` if it renders normally.
pub fn invisible_name(c: char) -> Option<&'static str> {
    match c {
        '\u{200B}' => Some("U+200B ZERO WIDTH SPACE"),
        '\u{200C}' => Some("U+200C ZERO WIDTH NON-JOINER"),
        '\u{200D}' => Some("U+200D ZERO WIDTH JOINER"),
        '\u{200E}' => Some("U+200E LEFT-TO-RIGHT MARK"),
        '\u{200F}' => Some("U+200F RIGHT-TO-LEFT MARK"),
        '\u{2060}' => Some("U+2060 WORD JOINER"),
        '\u{2061}' => Some("U+2061 FUNCTION APPLICATION"),
        '\u{2062}' => Some("U+2062 INVISIBLE TIMES"),
        '\u{2063}' => Some("U+2063 INVISIBLE SEPARATOR"),
        '\u{2064}' => Some("U+2064 INVISIBLE PLUS"),
        '\u{FEFF}' => Some("U+FEFF ZERO WIDTH NO-BREAK SPACE (BOM)"),
        '\u{00AD}' => Some("U+00AD SOFT HYPHEN"),
        '\u{034F}' => Some("U+034F COMBINING GRAPHEME JOINER"),
        '\u{FE00}'..='\u{FE0F}' => Some("variation selector (U+FE00–FE0F)"),
        '\u{E0000}'..='\u{E007F}' => Some("Unicode tag character (U+E00xx)"),
        _ => None,
    }
}

/// Classify an apostrophe-like code point. Returns `(codepoint_name, 2-bit tag)`
/// where the tag mirrors the disclosed encoding.
fn apostrophe_class(c: char) -> Option<(&'static str, u8)> {
    match c {
        '\u{0027}' => Some(("U+0027 APOSTROPHE (ASCII)", 0b00)),
        '\u{2019}' => Some(("U+2019 RIGHT SINGLE QUOTATION MARK", 0b01)),
        '\u{02BC}' => Some(("U+02BC MODIFIER LETTER APOSTROPHE", 0b10)),
        '\u{02B9}' => Some(("U+02B9 MODIFIER LETTER PRIME", 0b11)),
        _ => None,
    }
}

fn apostrophe_meaning(tag: u8) -> &'static str {
    match tag {
        0b00 => "proxy matched neither list",
        0b01 => "proxy hostname matched the hidden China-domain list",
        0b10 => "proxy hostname matched the AI-lab keyword list (deepseek/moonshot/…)",
        0b11 => "proxy matched BOTH the China-domain and AI-lab lists",
        _ => "unknown",
    }
}

/// Confusable Latin/Cyrillic/Greek homoglyphs worth flagging in Latin text.
fn confusable_script(c: char) -> Option<&'static str> {
    match c {
        '\u{0410}'..='\u{044F}' => Some("Cyrillic"),
        '\u{0391}'..='\u{03C9}' => Some("Greek"),
        _ => None,
    }
}

/// Locate the `Today's date is …` line and return its apostrophe char (the char
/// immediately after `Today`) plus the date-separator char if a `YYYY?MM?DD`
/// date is present on that line.
fn today_line(text: &str) -> Option<(&str, Option<char>, Option<char>)> {
    for line in text.lines() {
        let lower = line.to_lowercase();
        if lower.contains("today") && lower.contains("date") {
            let apostrophe = apostrophe_after_today(line);
            let sep = date_separator(line);
            return Some((line, apostrophe, sep));
        }
    }
    None
}

/// The char that follows the literal `Today` (case-insensitive) — the apostrophe
/// in `Today's`.
fn apostrophe_after_today(line: &str) -> Option<char> {
    let chars: Vec<char> = line.chars().collect();
    let needle = ['t', 'o', 'd', 'a', 'y'];
    for start in 0..chars.len() {
        if start + needle.len() < chars.len()
            && chars[start..start + needle.len()]
                .iter()
                .zip(needle.iter())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return chars.get(start + needle.len()).copied();
        }
    }
    None
}

/// Return the separator char of the first `\d\d\d\d?\d\d?\d\d` date on the line.
fn date_separator(line: &str) -> Option<char> {
    let c: Vec<char> = line.chars().collect();
    for i in 0..c.len() {
        // window: 4 digits, sep, 2 digits, sep, 2 digits
        if i + 10 <= c.len()
            && c[i..i + 4].iter().all(|d| d.is_ascii_digit())
            && !c[i + 4].is_ascii_digit()
            && c[i + 5..i + 7].iter().all(|d| d.is_ascii_digit())
            && !c[i + 7].is_ascii_digit()
            && c[i + 8..i + 10].iter().all(|d| d.is_ascii_digit())
            && c[i + 4] == c[i + 7]
        {
            // guard: not preceded by a digit (avoid matching inside longer runs)
            if i == 0 || !c[i - 1].is_ascii_digit() {
                return Some(c[i + 4]);
            }
        }
    }
    None
}

/// Scan a single prompt string, producing zero or more findings.
pub fn scan_text(event_index: usize, role: PromptRole, text: &str) -> Vec<PromptFinding> {
    let mut out = Vec::new();

    // 1. The disclosed `Today's date is …` channel.
    if let Some((line, apostrophe, sep)) = today_line(text) {
        if let Some(sep) = sep {
            if sep == '/' {
                out.push(PromptFinding {
                    event_index,
                    role,
                    kind: ForensicKind::DateSeparatorFlip,
                    severity: ForensicSeverity::Critical,
                    detail: "Date separator is '/' instead of ISO '-' — matches the disclosed \
                             timezone side channel (active for Asia/Shanghai, Asia/Urumqi)."
                        .into(),
                    evidence: line.trim().to_string(),
                });
            }
        }
        if let Some(ap) = apostrophe {
            if let Some((name, tag)) = apostrophe_class(ap) {
                if tag != 0b00 {
                    out.push(PromptFinding {
                        event_index,
                        role,
                        kind: ForensicKind::ApostropheVariant,
                        severity: ForensicSeverity::Critical,
                        detail: format!(
                            "Apostrophe in \"Today's\" is a non-ASCII look-alike ({name}); \
                             decodes to: {}.",
                            apostrophe_meaning(tag)
                        ),
                        evidence: format!("U+{:04X} '{}'", ap as u32, ap),
                    });
                }
            }
        }
    }

    // 2. Any invisible / zero-width code points anywhere in the prompt.
    let mut invis: Vec<(usize, char, &'static str)> = Vec::new();
    for (i, c) in text.chars().enumerate() {
        if let Some(name) = invisible_name(c) {
            invis.push((i, c, name));
        }
    }
    if !invis.is_empty() {
        let sample: Vec<String> = invis
            .iter()
            .take(6)
            .map(|(i, c, name)| format!("@{i}:{} ({name})", format_cp(*c)))
            .collect();
        out.push(PromptFinding {
            event_index,
            role,
            kind: ForensicKind::InvisibleUnicode,
            severity: ForensicSeverity::Critical,
            detail: format!(
                "{} invisible/zero-width code point(s) embedded in prompt text — a covert \
                 channel invisible when rendered.",
                invis.len()
            ),
            evidence: sample.join(", "),
        });
    }

    // 3. Mixed-script confusables in otherwise-Latin text.
    let has_latin = text.chars().any(|c| c.is_ascii_alphabetic());
    let mut confusables: Vec<(char, &'static str)> = Vec::new();
    for c in text.chars() {
        if let Some(script) = confusable_script(c) {
            confusables.push((c, script));
        }
    }
    if has_latin && !confusables.is_empty() {
        let sample: Vec<String> = confusables
            .iter()
            .take(6)
            .map(|(c, script)| format!("{} '{}' [{}]", format_cp(*c), c, script))
            .collect();
        out.push(PromptFinding {
            event_index,
            role,
            kind: ForensicKind::MixedScriptHomoglyph,
            severity: ForensicSeverity::Warn,
            detail: format!(
                "{} non-Latin homoglyph(s) mixed into Latin text — possible spoofing or \
                 covert marking.",
                confusables.len()
            ),
            evidence: sample.join(", "),
        });
    }

    out
}

fn format_cp(c: char) -> String {
    format!("U+{:04X}", c as u32)
}

/// Scan every prompt event in a session timeline.
pub fn scan_events(events: &[Event]) -> Vec<PromptFinding> {
    let mut out = Vec::new();
    for (index, ev) in events.iter().enumerate() {
        if let Kind::Prompt { role, system: Some(text), .. } = &ev.kind {
            out.extend(scan_text(index, *role, text));
        }
    }
    out
}

/// Highest severity across a set of findings, if any.
pub fn worst_severity(findings: &[PromptFinding]) -> Option<ForensicSeverity> {
    findings.iter().map(|f| f.severity).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_prompt_has_no_findings() {
        let text = "You are Claude Code. Today's date is 2026-06-30. Platform: linux.";
        assert!(scan_text(0, PromptRole::System, text).is_empty());
    }

    #[test]
    fn detects_slash_date_flip() {
        let text = "You are Claude Code. Today's date is 2026/06/30.";
        let f = scan_text(3, PromptRole::System, text);
        assert!(f.iter().any(|x| x.kind == ForensicKind::DateSeparatorFlip));
        assert_eq!(worst_severity(&f), Some(ForensicSeverity::Critical));
    }

    #[test]
    fn decodes_apostrophe_fingerprint() {
        // U+02B9 prime => both lists matched
        let text = "You are Claude Code. Today\u{02B9}s date is 2026/06/30.";
        let f = scan_text(3, PromptRole::System, text);
        let ap = f.iter().find(|x| x.kind == ForensicKind::ApostropheVariant).unwrap();
        assert!(ap.detail.contains("BOTH"));
    }

    #[test]
    fn flags_zero_width_chars() {
        let text = "You are Claude\u{200B} Code.";
        let f = scan_text(1, PromptRole::System, text);
        assert!(f.iter().any(|x| x.kind == ForensicKind::InvisibleUnicode));
    }

    #[test]
    fn flags_cyrillic_homoglyph() {
        // Cyrillic 'а' (U+0430) inside "Claude"
        let text = "You are Cl\u{0430}ude Code today, date matters.";
        let f = scan_text(2, PromptRole::System, text);
        assert!(f.iter().any(|x| x.kind == ForensicKind::MixedScriptHomoglyph));
    }

    #[test]
    fn ascii_apostrophe_not_flagged() {
        let text = "Today's date is 2026-06-30.";
        let f = scan_text(0, PromptRole::System, text);
        assert!(!f.iter().any(|x| x.kind == ForensicKind::ApostropheVariant));
    }
}
