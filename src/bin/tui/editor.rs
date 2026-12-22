//! Small config editor: cursor, selection-free editing, paste, mouse, highlight.
use crate::theme::*;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

pub struct Editor {
    pub name: String,
    pub lines: Vec<String>,
    pub row: usize,
    pub col: usize,
    pub top: usize,
    pub left: usize,
    pub dirty: bool,
    /// Last text area drawn (for mouse hit-testing and scrolling).
    pub area: Rect,
    /// Set after a failed validation: the next Ctrl+S saves anyway.
    pub force_next_save: bool,
    pub confirm_discard: bool,
}

pub enum EditorOutcome {
    None,
    Save,
    Close,
}

impl Editor {
    pub fn new(name: &str, text: &str) -> Self {
        let mut lines: Vec<String> = text
            .replace("\r\n", "\n")
            .split('\n')
            .map(str::to_string)
            .collect();
        if lines.is_empty() {
            lines.push(String::new());
        }
        Self {
            name: name.to_string(),
            lines,
            row: 0,
            col: 0,
            top: 0,
            left: 0,
            dirty: false,
            area: Rect::default(),
            force_next_save: false,
            confirm_discard: false,
        }
    }

    pub fn text(&self) -> String {
        let mut t = self.lines.join("\n");
        if !t.ends_with('\n') {
            t.push('\n');
        }
        t
    }

    fn len(&self, row: usize) -> usize {
        self.lines[row].chars().count()
    }

    fn byte(&self, row: usize, col: usize) -> usize {
        self.lines[row]
            .char_indices()
            .nth(col)
            .map_or(self.lines[row].len(), |(i, _)| i)
    }

    fn changed(&mut self) {
        self.dirty = true;
        self.force_next_save = false;
        self.confirm_discard = false;
    }

    pub fn insert_str(&mut self, s: &str) {
        let s = s
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .replace('\t', "    ");
        for (i, part) in s.split('\n').enumerate() {
            if i > 0 {
                self.newline();
            }
            let at = self.byte(self.row, self.col);
            self.lines[self.row].insert_str(at, part);
            self.col += part.chars().count();
        }
        self.changed();
    }

    fn newline(&mut self) {
        let at = self.byte(self.row, self.col);
        let rest = self.lines[self.row].split_off(at);
        self.lines.insert(self.row + 1, rest);
        self.row += 1;
        self.col = 0;
    }

    pub fn select_all_clear(&mut self) {
        self.lines = vec![String::new()];
        self.row = 0;
        self.col = 0;
        self.changed();
    }

    pub fn key(&mut self, k: KeyEvent) -> EditorOutcome {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Char('s') if ctrl => return EditorOutcome::Save,
            // Ctrl+K clears everything: quick "replace with pasted config".
            KeyCode::Char('k') if ctrl => self.select_all_clear(),
            KeyCode::Esc => {
                if self.dirty && !self.confirm_discard {
                    self.confirm_discard = true;
                } else {
                    return EditorOutcome::Close;
                }
            }
            KeyCode::Char(c) if !ctrl => self.insert_str(&c.to_string()),
            KeyCode::Tab => self.insert_str("    "),
            KeyCode::Enter => {
                self.newline();
                self.changed();
            }
            KeyCode::Backspace => {
                if self.col > 0 {
                    let a = self.byte(self.row, self.col - 1);
                    let b = self.byte(self.row, self.col);
                    self.lines[self.row].replace_range(a..b, "");
                    self.col -= 1;
                    self.changed();
                } else if self.row > 0 {
                    let line = self.lines.remove(self.row);
                    self.row -= 1;
                    self.col = self.len(self.row);
                    self.lines[self.row].push_str(&line);
                    self.changed();
                }
            }
            KeyCode::Delete => {
                if self.col < self.len(self.row) {
                    let a = self.byte(self.row, self.col);
                    let b = self.byte(self.row, self.col + 1);
                    self.lines[self.row].replace_range(a..b, "");
                    self.changed();
                } else if self.row + 1 < self.lines.len() {
                    let next = self.lines.remove(self.row + 1);
                    self.lines[self.row].push_str(&next);
                    self.changed();
                }
            }
            KeyCode::Left => {
                if self.col > 0 {
                    self.col -= 1;
                } else if self.row > 0 {
                    self.row -= 1;
                    self.col = self.len(self.row);
                }
            }
            KeyCode::Right => {
                if self.col < self.len(self.row) {
                    self.col += 1;
                } else if self.row + 1 < self.lines.len() {
                    self.row += 1;
                    self.col = 0;
                }
            }
            KeyCode::Up => self.move_rows(-1),
            KeyCode::Down => self.move_rows(1),
            KeyCode::PageUp => self.move_rows(-(self.area.height.max(2) as isize - 1)),
            KeyCode::PageDown => self.move_rows(self.area.height.max(2) as isize - 1),
            KeyCode::Home if ctrl => {
                self.row = 0;
                self.col = 0;
            }
            KeyCode::End if ctrl => {
                self.row = self.lines.len() - 1;
                self.col = self.len(self.row);
            }
            KeyCode::Home => self.col = 0,
            KeyCode::End => self.col = self.len(self.row),
            _ => {}
        }
        EditorOutcome::None
    }

    fn move_rows(&mut self, d: isize) {
        let max = self.lines.len() as isize - 1;
        self.row = (self.row as isize + d).clamp(0, max) as usize;
        self.col = self.col.min(self.len(self.row));
    }

    pub fn scroll(&mut self, d: isize) {
        let max = self.lines.len().saturating_sub(1) as isize;
        self.top = (self.top as isize + d).clamp(0, max) as usize;
    }

    pub fn click(&mut self, x: u16, y: u16) {
        let a = self.area;
        if x < a.x || y < a.y || x >= a.x + a.width || y >= a.y + a.height {
            return;
        }
        let gutter = 5;
        let row = self.top + (y - a.y) as usize;
        self.row = row.min(self.lines.len() - 1);
        let col = (x - a.x).saturating_sub(gutter) as usize + self.left;
        self.col = col.min(self.len(self.row));
    }

    /// Keeps the cursor visible; returns screen cursor position.
    pub fn view(&mut self, area: Rect) -> (Vec<Line<'static>>, (u16, u16)) {
        self.area = area;
        let gutter = 5usize;
        let height = area.height.max(1) as usize;
        let width = (area.width as usize).saturating_sub(gutter).max(1);
        if self.row < self.top {
            self.top = self.row;
        } else if self.row >= self.top + height {
            self.top = self.row + 1 - height;
        }
        if self.col < self.left {
            self.left = self.col;
        } else if self.col >= self.left + width {
            self.left = self.col + 1 - width;
        }
        let mut out = Vec::with_capacity(height);
        for (i, line) in self.lines.iter().enumerate().skip(self.top).take(height) {
            let visible: String = line.chars().skip(self.left).take(width).collect();
            let mut spans = vec![Span::styled(
                format!("{:>4} ", i + 1),
                Style::default().fg(if i == self.row { AMBER } else { FAINT }),
            )];
            spans.extend(highlight(line, &visible, self.left));
            out.push(Line::from(spans));
        }
        let cx = area.x + (gutter + self.col - self.left) as u16;
        let cy = area.y + (self.row - self.top) as u16;
        (out, (cx, cy))
    }
}

/// INI-style highlight. `visible` is the horizontally scrolled slice.
fn highlight(full: &str, visible: &str, left: usize) -> Vec<Span<'static>> {
    let t = full.trim_start();
    if t.starts_with('#') || t.starts_with(';') {
        return vec![Span::styled(
            visible.to_string(),
            Style::default().fg(MUTED).add_modifier(Modifier::ITALIC),
        )];
    }
    if t.starts_with('[') {
        return vec![Span::styled(
            visible.to_string(),
            Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
        )];
    }
    if let Some(eq) = full.chars().position(|c| c == '=') {
        let key: String = full.chars().take(eq).collect();
        let secret = key.trim().ends_with("PrivateKey") || key.trim() == "PresharedKey";
        let value_style = Style::default().fg(if secret { PINK } else { TEXT });
        let mut spans = Vec::new();
        for (i, c) in visible.chars().enumerate() {
            let pos = left + i;
            let style = if pos < eq {
                Style::default().fg(CORAL)
            } else if pos == eq {
                Style::default().fg(FAINT)
            } else {
                value_style
            };
            spans.push(Span::styled(c.to_string(), style));
        }
        return merge(spans);
    }
    vec![Span::styled(visible.to_string(), Style::default().fg(TEXT))]
}

fn merge(spans: Vec<Span<'static>>) -> Vec<Span<'static>> {
    let mut out: Vec<Span<'static>> = Vec::new();
    for s in spans {
        match out.last_mut() {
            Some(last) if last.style == s.style => {
                let mut text = last.content.to_string();
                text.push_str(&s.content);
                last.content = text.into();
            }
            _ => out.push(s),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyEventKind;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Press)
    }

    #[test]
    fn paste_newlines_and_backspace_join() {
        let mut e = Editor::new("t", "");
        e.insert_str("[Interface]\r\nPrivateKey = x");
        assert_eq!(e.lines, vec!["[Interface]", "PrivateKey = x"]);
        e.row = 1;
        e.col = 0;
        e.key(key(KeyCode::Backspace));
        assert_eq!(e.lines, vec!["[Interface]PrivateKey = x"]);
        assert!(e.dirty);
    }

    #[test]
    fn esc_needs_confirmation_when_dirty() {
        let mut e = Editor::new("t", "a");
        e.insert_str("b");
        assert!(matches!(e.key(key(KeyCode::Esc)), EditorOutcome::None));
        assert!(matches!(e.key(key(KeyCode::Esc)), EditorOutcome::Close));
    }
}
