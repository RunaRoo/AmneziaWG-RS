//! TUI state, rendering and input. Everything clickable registers a hit box
//! while drawing, so mouse and keyboard always act on what is on screen.
use crate::editor::{Editor, EditorOutcome};
use crate::logbuf::LogBuffer;
use crate::store::{self, Settings, State, Store};
use crate::theme::*;
use crate::tunnel::{Phase, Tunnel, ago, human_bytes};
use base64::Engine as _;
use log::Level;
use nblib_awg::core::config::{InterfaceConfig, PeerConfig, parse_text};
use nblib_awg::core::cryptography::{Key, generate_keypair, private_to_public_key};
use nblib_awg::core::device::platform;
use ratatui::Frame;
use ratatui::crossterm::event::{
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::{Alignment, Constraint, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Sparkline};
use std::io::Write;
use std::time::{Duration, Instant};

#[derive(Clone, PartialEq)]
pub enum Action {
    Select(usize),
    Toggle,
    New,
    Import,
    Edit,
    Rename,
    Delete,
    Settings,
    Cleanup,
    Quit,
    CloseModal,
    Confirm,
    Pqc(u16),
    Copy(String),
    OpenEditor(String),
    SettingLogFile,
    SettingAutoconnect,
    SettingDebug,
    ToggleLog,
}

#[derive(Default)]
pub struct Input {
    pub text: String,
}

impl Input {
    fn key(&mut self, k: &KeyEvent) {
        match k.code {
            KeyCode::Char(c) if !k.modifiers.contains(KeyModifiers::CONTROL) => self.text.push(c),
            KeyCode::Backspace => {
                self.text.pop();
            }
            _ => {}
        }
    }
}

pub enum Modal {
    None,
    New {
        name: Input,
        pqc: u16,
        error: Option<String>,
    },
    Keys {
        name: String,
        private: String,
        public: String,
        mlkem: Option<(u16, String, String)>,
    },
    Import {
        path: Input,
        error: Option<String>,
    },
    Rename {
        from: String,
        to: Input,
        error: Option<String>,
    },
    ConfirmDelete(String),
    Settings,
    Message {
        title: String,
        text: String,
        error: bool,
    },
}

struct View {
    phase: Phase,
    since: Instant,
    snapshot: crate::tunnel::Snapshot,
    rx_rate: std::collections::VecDeque<u64>,
    tx_rate: std::collections::VecDeque<u64>,
}

struct Cached {
    name: String,
    parsed: Result<(InterfaceConfig, Vec<PeerConfig>), String>,
}

pub struct App {
    store: Store,
    settings: Settings,
    state: State,
    logs: LogBuffer,
    names: Vec<String>,
    selected: usize,
    tunnel: Option<Tunnel>,
    pending_connect: Option<String>,
    last_error: Option<(String, String)>,
    modal: Modal,
    editor: Option<Editor>,
    editor_msg: Option<(String, bool)>,
    hits: Vec<(Rect, Action)>,
    mouse: (u16, u16),
    log_scroll: usize,
    log_area: Rect,
    list_area: Rect,
    elevated: bool,
    pub quitting: Option<Instant>,
    pub done: bool,
    toast: Option<(String, Instant, bool)>,
    cache: Option<Cached>,
}

impl App {
    pub fn new(store: Store, logs: LogBuffer) -> Self {
        let settings = store.load_settings();
        let state = store.load_state();
        let names = store.list();
        let selected = state
            .last_tunnel
            .as_ref()
            .and_then(|n| names.iter().position(|x| x == n))
            .unwrap_or(0);
        let mut app = Self {
            store,
            settings,
            state,
            logs,
            names,
            selected,
            tunnel: None,
            pending_connect: None,
            last_error: None,
            modal: Modal::None,
            editor: None,
            editor_msg: None,
            hits: Vec::new(),
            mouse: (0, 0),
            log_scroll: 0,
            log_area: Rect::default(),
            list_area: Rect::default(),
            elevated: platform::is_elevated(),
            quitting: None,
            done: false,
            toast: None,
            cache: None,
        };
        if !app.elevated {
            log::warn!(
                "Not elevated: {} to connect tunnels",
                platform::ELEVATION_HINT
            );
        }
        if app.settings.autoconnect {
            if let Some(name) = app
                .state
                .last_tunnel
                .clone()
                .filter(|n| app.names.contains(n))
            {
                app.connect(name);
            }
        }
        app
    }

    fn selected_name(&self) -> Option<String> {
        self.names.get(self.selected).cloned()
    }

    fn refresh(&mut self, select: Option<&str>) {
        self.names = self.store.list();
        if let Some(n) = select {
            if let Some(i) = self.names.iter().position(|x| x == n) {
                self.selected = i;
            }
        }
        self.selected = self.selected.min(self.names.len().saturating_sub(1));
        self.cache = None;
    }

    fn toast(&mut self, text: impl Into<String>, error: bool) {
        self.toast = Some((text.into(), Instant::now(), error));
    }

    fn active_name(&self) -> Option<&str> {
        self.tunnel.as_ref().map(|t| t.name.as_str())
    }

    // ------------------------------------------------------------------ tunnel

    fn connect(&mut self, name: String) {
        if !self.elevated {
            self.modal = Modal::Message {
                title: "Administrator rights needed".into(),
                text: format!(
                    "Creating the tunnel adapter needs elevation.\n{}.",
                    platform::ELEVATION_HINT
                ),
                error: true,
            };
            return;
        }
        let text = match self.store.read(&name) {
            Ok(t) => t,
            Err(e) => return self.toast(format!("Cannot read {name}: {e}"), true),
        };
        if let Err(e) = parse_text(&text) {
            self.modal = Modal::Message {
                title: format!("{name}: invalid config"),
                text: format!("{e}\n\nOpen the editor (e) to fix it."),
                error: true,
            };
            return;
        }
        self.last_error = None;
        log::info!("Connecting {name}...");
        self.tunnel = Some(Tunnel::start(name.clone(), text));
        self.state.last_tunnel = Some(name);
        self.store.save_state(&self.state);
    }

    fn toggle(&mut self) {
        let Some(name) = self.selected_name() else {
            return;
        };
        match &self.tunnel {
            Some(t) if t.name == name => {
                if matches!(t.phase(), Phase::Starting | Phase::Up) {
                    t.request_stop();
                }
            }
            Some(t) => {
                // One tunnel at a time: stop the current one, then start this.
                t.request_stop();
                self.pending_connect = Some(name);
            }
            None => self.connect(name),
        }
    }

    /// Called every loop iteration.
    pub fn tick(&mut self) {
        let mut failed = None;
        if let Some(t) = self.tunnel.as_mut() {
            t.sample();
            if t.is_finished() {
                t.join(Duration::from_millis(0));
                if let Phase::Failed(e) = t.phase() {
                    failed = Some((t.name.clone(), e));
                }
                self.tunnel = None;
            }
        }
        if let Some((name, e)) = failed {
            self.toast(format!("{name} failed: {e}"), true);
            self.last_error = Some((name, e));
        }
        if self.tunnel.is_none() {
            if let Some(name) = self.pending_connect.take() {
                self.connect(name);
            }
            if self.quitting.is_some() {
                self.done = true;
            }
        }
        if let Some(started) = self.quitting {
            if started.elapsed() > Duration::from_secs(15) {
                log::warn!("Tunnel did not stop within 15 s; exiting (WFP is removed by Windows)");
                self.done = true;
            }
        }
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.1.elapsed() > Duration::from_secs(5))
        {
            self.toast = None;
        }
    }

    pub fn quit(&mut self) {
        if self.quitting.is_some() {
            self.done = true; // second request: leave now
            return;
        }
        self.pending_connect = None;
        self.quitting = Some(Instant::now());
        if let Some(t) = &self.tunnel {
            t.request_stop();
        }
    }

    // ------------------------------------------------------------------ actions

    fn act(&mut self, a: Action) {
        match a {
            Action::Select(i) => {
                if i < self.names.len() {
                    self.selected = i;
                }
            }
            Action::Toggle => self.toggle(),
            Action::New => {
                self.modal = Modal::New {
                    name: Input::default(),
                    pqc: 0,
                    error: None,
                }
            }
            Action::Import => {
                self.modal = Modal::Import {
                    path: Input::default(),
                    error: None,
                }
            }
            Action::Edit => {
                if let Some(name) = self.selected_name() {
                    self.open_editor(&name);
                }
            }
            Action::Rename => {
                if let Some(name) = self.selected_name() {
                    if self.active_name() == Some(name.as_str()) {
                        return self.toast("Disconnect before renaming", true);
                    }
                    self.modal = Modal::Rename {
                        to: Input { text: name.clone() },
                        from: name,
                        error: None,
                    };
                }
            }
            Action::Delete => {
                if let Some(name) = self.selected_name() {
                    if self.active_name() == Some(name.as_str()) {
                        return self.toast("Disconnect before deleting", true);
                    }
                    self.modal = Modal::ConfirmDelete(name);
                }
            }
            Action::Settings => self.modal = Modal::Settings,
            Action::Cleanup => {
                if self.tunnel.is_some() {
                    return self.toast(
                        "Disconnect first: cleanup would remove the active policy",
                        true,
                    );
                }
                match platform::cleanup_all() {
                    Ok(r) => {
                        log::info!("{r}");
                        self.toast(r, false);
                    }
                    Err(e) => self.toast(format!("Cleanup failed: {e}"), true),
                }
            }
            Action::Quit => self.quit(),
            Action::CloseModal => self.modal = Modal::None,
            Action::Confirm => self.confirm(),
            Action::Pqc(bits) => {
                if let Modal::New { pqc, .. } = &mut self.modal {
                    *pqc = bits;
                }
            }
            Action::Copy(text) => {
                // OSC 52: the terminal puts it on the system clipboard.
                let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
                let mut out = std::io::stdout();
                let _ = write!(out, "\x1b]52;c;{b64}\x07");
                let _ = out.flush();
                self.toast("Copied to clipboard", false);
            }
            Action::OpenEditor(name) => {
                self.modal = Modal::None;
                self.open_editor(&name);
            }
            Action::SettingLogFile => {
                self.settings.log_to_file = !self.settings.log_to_file;
                self.logs
                    .set_file(&self.store.log_path(), self.settings.log_to_file);
                self.store.save_settings(&self.settings);
            }
            Action::SettingAutoconnect => {
                self.settings.autoconnect = !self.settings.autoconnect;
                self.store.save_settings(&self.settings);
            }
            Action::ToggleLog => {
                self.settings.show_log = !self.settings.show_log;
                self.store.save_settings(&self.settings);
            }
            Action::SettingDebug => {
                self.settings.debug_log = !self.settings.debug_log;
                self.logs.set_debug(self.settings.debug_log);
                self.store.save_settings(&self.settings);
            }
        }
    }

    /// Imports .conf and .zip files; returns an error only if nothing worked.
    fn import_paths(&mut self, paths: &[String]) -> Result<(), String> {
        let (mut ok, mut skipped, mut errors) = (Vec::new(), 0usize, Vec::new());
        for p in paths {
            let path = std::path::Path::new(p);
            if p.to_lowercase().ends_with(".zip") {
                match self.store.import_zip(path) {
                    Ok((names, bad)) => {
                        for (file, why) in &bad {
                            log::warn!("Skipped {file} from {}: {why}", path.display());
                        }
                        skipped += bad.len();
                        ok.extend(names);
                    }
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                }
            } else {
                match self.store.import(path) {
                    Ok(n) => {
                        if let Ok(Err(e)) = self.store.read(&n).map(|t| parse_text(&t).map(|_| ()))
                        {
                            log::warn!("Imported {n}, but it is not valid yet: {e}");
                        }
                        ok.push(n);
                    }
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                }
            }
        }
        for e in &errors {
            log::error!("Import failed: {e}");
        }
        if ok.is_empty() && skipped == 0 {
            return Err(errors
                .first()
                .cloned()
                .unwrap_or_else(|| "Nothing to import".into()));
        }
        for n in &ok {
            log::info!("Imported {n}");
        }
        let first = ok.first().cloned();
        self.refresh(first.as_deref());
        let mut msg = match ok.len() {
            1 => format!("Imported {}", ok[0]),
            n => format!("Imported {n} tunnels"),
        };
        if skipped > 0 {
            msg.push_str(&format!(" · skipped {skipped} malformed (see log)"));
        }
        self.toast(msg, ok.is_empty());
        Ok(())
    }

    fn open_editor(&mut self, name: &str) {
        match self.store.read(name) {
            Ok(text) => {
                self.editor = Some(Editor::new(name, &text));
                self.editor_msg = None;
            }
            Err(e) => self.toast(format!("Cannot open {name}: {e}"), true),
        }
    }

    fn save_editor(&mut self) {
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        let text = ed.text();
        let check = parse_text(&text);
        if let Err(e) = &check {
            if !ed.force_next_save {
                ed.force_next_save = true;
                self.editor_msg = Some((
                    format!("Not valid: {e} · Ctrl+S again to save anyway"),
                    true,
                ));
                return;
            }
        }
        let name = ed.name.clone();
        match self.store.write(&name, &text) {
            Ok(()) => {
                ed.dirty = false;
                ed.force_next_save = false;
                let mut msg = if check.is_ok() {
                    "Saved".to_string()
                } else {
                    "Saved (still invalid)".to_string()
                };
                if self.active_name() == Some(name.as_str()) {
                    msg.push_str(" · reconnect to apply");
                }
                self.editor_msg = Some((msg, check.is_err()));
                self.cache = None;
            }
            Err(e) => self.editor_msg = Some((format!("Save failed: {e}"), true)),
        }
    }

    fn confirm(&mut self) {
        match std::mem::replace(&mut self.modal, Modal::None) {
            Modal::New { name, pqc, .. } => {
                let n = name.text.trim().to_string();
                let problem = store::valid_name(&n).err().or_else(|| {
                    self.store
                        .exists(&n)
                        .then(|| format!("'{n}' already exists"))
                });
                if let Some(e) = problem {
                    self.modal = Modal::New {
                        name,
                        pqc,
                        error: Some(e),
                    };
                    return;
                }
                let (private, _) = generate_keypair();
                let public = private_to_public_key(&private).to_base64();
                let private = private.to_base64();
                let mlkem = generate_mlkem(pqc);
                let text = store::empty_config(
                    &private,
                    &public,
                    mlkem.as_ref().map(|(b, s, p)| (s.as_str(), p.as_str(), *b)),
                );
                if let Err(e) = self.store.write(&n, &text) {
                    self.modal = Modal::New {
                        name,
                        pqc,
                        error: Some(e.to_string()),
                    };
                    return;
                }
                log::info!("Created empty tunnel {n}");
                self.refresh(Some(&n));
                self.modal = Modal::Keys {
                    name: n,
                    private,
                    public,
                    mlkem,
                };
            }
            Modal::Import { path, .. } => {
                let paths = parse_paths(&path.text);
                if paths.is_empty() {
                    self.modal = Modal::Import {
                        path,
                        error: Some("Enter a path".into()),
                    };
                    return;
                }
                if let Err(e) = self.import_paths(&paths) {
                    self.modal = Modal::Import {
                        path,
                        error: Some(e),
                    };
                }
            }
            Modal::Rename { from, to, .. } => {
                let n = to.text.trim().to_string();
                if n == from {
                    return;
                }
                if let Err(e) = store::valid_name(&n)
                    .and_then(|_| self.store.rename(&from, &n).map_err(|e| e.to_string()))
                {
                    self.modal = Modal::Rename {
                        from,
                        to,
                        error: Some(e),
                    };
                    return;
                }
                if self.state.last_tunnel.as_deref() == Some(from.as_str()) {
                    self.state.last_tunnel = Some(n.clone());
                    self.store.save_state(&self.state);
                }
                self.refresh(Some(&n));
                self.toast(format!("Renamed to {n}"), false);
            }
            Modal::ConfirmDelete(name) => {
                match self.store.delete(&name) {
                    Ok(()) => self.toast(format!("Deleted {name}"), false),
                    Err(e) => self.toast(format!("Delete failed: {e}"), true),
                }
                self.refresh(None);
            }
            // Keys / Settings / Message: confirming just closes them.
            _ => {}
        }
    }

    // ------------------------------------------------------------------ input

    /// Handles one drained batch of input. A burst of 3+ typed characters in a
    /// single batch is a paste: Windows consoles deliver pasted text and
    /// drag & dropped paths as key presses (no bracketed paste there).
    pub fn events(&mut self, batch: Vec<Event>) {
        let mut run: Vec<KeyEvent> = Vec::new();
        for ev in batch {
            match ev {
                Event::Key(k) if k.kind != KeyEventKind::Release && is_text_key(&k) => run.push(k),
                Event::Key(k) if k.kind == KeyEventKind::Release => {}
                other => {
                    self.flush_run(std::mem::take(&mut run));
                    self.event(other);
                }
            }
        }
        self.flush_run(run);
    }

    fn flush_run(&mut self, run: Vec<KeyEvent>) {
        if run.len() >= 3 {
            let text: String = run
                .iter()
                .map(|k| match k.code {
                    KeyCode::Char(c) => c,
                    _ => '\n',
                })
                .collect();
            // On the main screen only paths count as a drop; otherwise keep the keys.
            let drop = self.editor.is_none()
                && matches!(self.modal, Modal::None)
                && parse_paths(&text).iter().any(|p| is_importable(p));
            if self.editor.is_some() || !matches!(self.modal, Modal::None) || drop {
                return self.paste(text);
            }
        }
        for k in run {
            self.key(k);
        }
    }

    pub fn event(&mut self, ev: Event) {
        match ev {
            Event::Key(k) if k.kind != KeyEventKind::Release => self.key(k),
            Event::Mouse(m) => self.mouse(m),
            Event::Paste(text) => self.paste(text),
            _ => {}
        }
    }

    fn paste(&mut self, text: String) {
        if let Some(ed) = self.editor.as_mut() {
            ed.insert_str(&text);
            return;
        }
        let single = text.lines().next().unwrap_or("").to_string();
        match &mut self.modal {
            Modal::New { name, .. } => name.text.push_str(single.trim()),
            Modal::Import { path, .. } => path.text.push_str(single.trim()),
            Modal::Rename { to, .. } => to.text.push_str(single.trim()),
            Modal::None => {
                // Drag & drop of .conf / .zip files arrives as pasted path(s).
                let paths: Vec<String> = parse_paths(&text)
                    .into_iter()
                    .filter(|p| is_importable(p) && std::path::Path::new(p).is_file())
                    .collect();
                if !paths.is_empty() {
                    if let Err(e) = self.import_paths(&paths) {
                        self.toast(e, true);
                    }
                }
            }
            _ => {}
        }
    }

    fn key(&mut self, k: KeyEvent) {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return self.quit();
        }
        if let Some(ed) = self.editor.as_mut() {
            match ed.key(k) {
                EditorOutcome::Save => self.save_editor(),
                EditorOutcome::Close => {
                    self.editor = None;
                    self.cache = None;
                }
                EditorOutcome::None => {
                    if let Some(ed) = &self.editor {
                        if ed.confirm_discard {
                            self.editor_msg = Some((
                                "Unsaved changes · Esc again to discard · Ctrl+S to save".into(),
                                true,
                            ));
                        }
                    }
                }
            }
            return;
        }
        match &mut self.modal {
            Modal::None => {}
            Modal::New { name, pqc, .. } => {
                match k.code {
                    KeyCode::Enter => self.confirm(),
                    KeyCode::Esc => self.modal = Modal::None,
                    KeyCode::Tab | KeyCode::Right => *pqc = next_pqc(*pqc, true),
                    KeyCode::Left => *pqc = next_pqc(*pqc, false),
                    _ => name.key(&k),
                }
                return;
            }
            Modal::Import { path: input, .. } | Modal::Rename { to: input, .. } => {
                match k.code {
                    KeyCode::Enter => self.confirm(),
                    KeyCode::Esc => self.modal = Modal::None,
                    _ => input.key(&k),
                }
                return;
            }
            Modal::ConfirmDelete(_) => {
                match k.code {
                    KeyCode::Enter | KeyCode::Char('y') => self.confirm(),
                    _ => self.modal = Modal::None,
                }
                return;
            }
            Modal::Keys { name, .. } => {
                let name = name.clone();
                match k.code {
                    KeyCode::Char('e') | KeyCode::Enter => self.act(Action::OpenEditor(name)),
                    KeyCode::Esc => self.modal = Modal::None,
                    _ => {}
                }
                return;
            }
            Modal::Settings => {
                match k.code {
                    KeyCode::Char('1') => self.act(Action::SettingLogFile),
                    KeyCode::Char('2') => self.act(Action::SettingAutoconnect),
                    KeyCode::Char('3') => self.act(Action::SettingDebug),
                    KeyCode::Char('c') => self.act(Action::Cleanup),
                    KeyCode::Esc | KeyCode::Enter | KeyCode::Char('s') => self.modal = Modal::None,
                    _ => {}
                }
                return;
            }
            Modal::Message { .. } => {
                if matches!(k.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char(' ')) {
                    self.modal = Modal::None;
                }
                return;
            }
        }
        match k.code {
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                if self.selected + 1 < self.names.len() {
                    self.selected += 1
                }
            }
            KeyCode::Enter | KeyCode::Char(' ') => self.toggle(),
            KeyCode::Char('n') => self.act(Action::New),
            KeyCode::Char('i') => self.act(Action::Import),
            KeyCode::Char('e') => self.act(Action::Edit),
            KeyCode::Char('r') => self.act(Action::Rename),
            KeyCode::Delete | KeyCode::Char('d') => self.act(Action::Delete),
            KeyCode::Char('l') | KeyCode::Char('L') => self.act(Action::ToggleLog),
            KeyCode::Char('s') => self.act(Action::Settings),
            KeyCode::Char('c') => self.act(Action::Cleanup),
            KeyCode::PageUp => self.log_scroll += 5,
            KeyCode::PageDown => self.log_scroll = self.log_scroll.saturating_sub(5),
            KeyCode::End => self.log_scroll = 0,
            KeyCode::Char('q') | KeyCode::Esc => self.quit(),
            _ => {}
        }
    }

    fn mouse(&mut self, m: MouseEvent) {
        self.mouse = (m.column, m.row);
        let inside = |r: Rect| {
            m.column >= r.x && m.row >= r.y && m.column < r.x + r.width && m.row < r.y + r.height
        };
        match m.kind {
            MouseEventKind::Down(MouseButton::Left) => {
                // Last drawn = topmost.
                if let Some(a) = self
                    .hits
                    .iter()
                    .rev()
                    .find(|(r, _)| inside(*r))
                    .map(|(_, a)| a.clone())
                {
                    self.act(a);
                } else if let Some(ed) = self.editor.as_mut() {
                    ed.click(m.column, m.row);
                }
            }
            MouseEventKind::ScrollUp | MouseEventKind::ScrollDown => {
                let up = m.kind == MouseEventKind::ScrollUp;
                if let Some(ed) = self.editor.as_mut() {
                    ed.scroll(if up { -3 } else { 3 });
                    ed.row = ed
                        .row
                        .clamp(ed.top, ed.top + ed.area.height.saturating_sub(1) as usize)
                        .min(ed.lines.len() - 1);
                    ed.col = ed.col.min(ed.lines[ed.row].chars().count());
                } else if inside(self.log_area) {
                    self.log_scroll = if up {
                        self.log_scroll + 3
                    } else {
                        self.log_scroll.saturating_sub(3)
                    };
                } else if inside(self.list_area) && matches!(self.modal, Modal::None) {
                    if up {
                        self.selected = self.selected.saturating_sub(1);
                    } else if self.selected + 1 < self.names.len() {
                        self.selected += 1;
                    }
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------ drawing

    pub fn draw(&mut self, f: &mut Frame) {
        self.hits.clear();
        let area = f.area();
        f.render_widget(Block::default().style(Style::default().bg(BG)), area);
        if area.width < 72 || area.height < 20 {
            f.render_widget(
                Paragraph::new("Terminal too small · need at least 72×20")
                    .style(Style::default().fg(AMBER))
                    .alignment(Alignment::Center),
                area,
            );
            return;
        }
        let log_height = if self.settings.show_log { 8 } else { 0 };
        let [header, body, logs, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(10),
            Constraint::Length(log_height),
            Constraint::Length(1),
        ])
        .areas(area);
        self.draw_header(f, header);
        if self.editor.is_some() {
            self.draw_editor(f, body.union(logs));
        } else {
            let [left, right] =
                Layout::horizontal([Constraint::Length(30), Constraint::Min(40)]).areas(body);
            self.draw_list(f, left);
            self.draw_card(f, right);
            if self.settings.show_log {
                self.draw_logs(f, logs);
            } else {
                self.log_area = Rect::default();
            }
        }
        self.draw_footer(f, footer);
        self.draw_modal(f, area);
    }

    fn hovered(&self, r: Rect) -> bool {
        let (x, y) = self.mouse;
        x >= r.x && y >= r.y && x < r.x + r.width && y < r.y + r.height
    }

    fn button(
        &mut self,
        f: &mut Frame,
        r: Rect,
        label: &str,
        action: Action,
        accent: ratatui::style::Color,
    ) {
        let hover = self.hovered(r);
        let style = if hover {
            Style::default()
                .fg(BG)
                .bg(accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(accent).bg(PANEL)
        };
        f.render_widget(
            Paragraph::new(label.to_string())
                .alignment(Alignment::Center)
                .style(style),
            r,
        );
        self.hits.push((r, action));
    }

    fn panel(title: &str, focus: bool) -> Block<'static> {
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(if focus { BORDER_HI } else { BORDER }))
            .title(Span::styled(
                format!(" {title} "),
                Style::default().fg(AMBER).add_modifier(Modifier::BOLD),
            ))
            .style(Style::default().bg(PANEL))
    }

    fn draw_header(&mut self, f: &mut Frame, r: Rect) {
        let mut spans = vec![
            Span::styled(
                " ♥ AmneziaWG-RS ",
                Style::default()
                    .fg(BG)
                    .bg(AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(" {} ", env!("CARGO_PKG_VERSION")),
                Style::default().fg(MUTED),
            ),
        ];
        if let Some(t) = &self.tunnel {
            let (dot, color, word) = phase_look(&t.phase());
            spans.push(Span::styled(
                format!("  {dot} {} {word}", t.name),
                Style::default().fg(color),
            ));
            if t.phase() == Phase::Up {
                let rx = t.rx_rate.back().copied().unwrap_or(0);
                let tx = t.tx_rate.back().copied().unwrap_or(0);
                spans.push(Span::styled(
                    format!("  ↓ {}/s", human_bytes(rx)),
                    Style::default().fg(RX),
                ));
                spans.push(Span::styled(
                    format!("  ↑ {}/s", human_bytes(tx)),
                    Style::default().fg(TX),
                ));
            }
        } else {
            spans.push(Span::styled("  ○ Disconnected", Style::default().fg(MUTED)));
        }
        if !self.elevated {
            spans.push(Span::styled(
                format!("   ⚠ Not elevated · {}", platform::ELEVATION_HINT),
                Style::default().fg(ERR).add_modifier(Modifier::BOLD),
            ));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), r);
        let w = 10;
        // Leftover cleanup (WFP on Windows, routes on Linux); disabled while connected.
        let accent = if self.tunnel.is_some() { FAINT } else { PINK };
        let c = Rect::new(r.x + r.width.saturating_sub(w + 32), r.y, 9, 1);
        self.button(f, c, "Cleanup", Action::Cleanup, accent);
        let label = if self.settings.show_log {
            "● Log"
        } else {
            "○ Log"
        };
        let l = Rect::new(r.x + r.width.saturating_sub(w + 22), r.y, 8, 1);
        self.button(f, l, label, Action::ToggleLog, MUTED);
        let q = Rect::new(r.x + r.width.saturating_sub(w + 12), r.y, 11, 1);
        self.button(f, q, "⚙ Settings", Action::Settings, AMBER);
        let q = Rect::new(r.x + r.width.saturating_sub(w), r.y, w, 1);
        self.button(f, q, "✕ Quit", Action::Quit, CORAL);
    }

    fn draw_list(&mut self, f: &mut Frame, r: Rect) {
        let block = Self::panel("Tunnels", false);
        let inner = block.inner(r);
        f.render_widget(block, r);
        let [list, buttons] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(3)]).areas(inner);
        self.list_area = list;
        if self.names.is_empty() {
            f.render_widget(
                Paragraph::new(vec![
                    Line::from(""),
                    Line::styled("  No tunnels yet", Style::default().fg(MUTED)),
                    Line::styled("  n · new   i · import", Style::default().fg(FAINT)),
                    Line::styled("  or drop a .conf here", Style::default().fg(FAINT)),
                ]),
                list,
            );
        }
        let height = list.height as usize;
        let top = self.selected.saturating_sub(height.saturating_sub(1));
        for (row, i) in (top..self.names.len()).take(height).enumerate() {
            let name = self.names[i].clone();
            let rr = Rect::new(list.x, list.y + row as u16, list.width, 1);
            let (dot, color) = match &self.tunnel {
                Some(t) if t.name == name => {
                    let (d, c, _) = phase_look(&t.phase());
                    (d, c)
                }
                _ if self.last_error.as_ref().is_some_and(|(n, _)| *n == name) => ("✖", ERR),
                _ => ("○", FAINT),
            };
            let bg = if i == self.selected {
                SELECT
            } else if self.hovered(rr) {
                HOVER
            } else {
                PANEL
            };
            let fg = if i == self.selected { TEXT } else { MUTED };
            f.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(format!(" {dot} "), Style::default().fg(color)),
                    Span::styled(
                        name,
                        Style::default().fg(fg).add_modifier(if i == self.selected {
                            Modifier::BOLD
                        } else {
                            Modifier::empty()
                        }),
                    ),
                ]))
                .style(Style::default().bg(bg)),
                rr,
            );
            self.hits.push((rr, Action::Select(i)));
        }
        let rows = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(buttons);
        let a = Layout::horizontal([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)])
            .spacing(1)
            .split(rows[1]);
        self.button(f, a[0], "+ New", Action::New, OK);
        self.button(f, a[1], "↓ Import", Action::Import, AMBER);
        let b = Layout::horizontal([
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
            Constraint::Ratio(1, 3),
        ])
        .spacing(1)
        .split(rows[2]);
        self.button(f, b[0], "✎ Edit", Action::Edit, AMBER);
        self.button(f, b[1], "Rename", Action::Rename, PINK);
        self.button(f, b[2], "Delete", Action::Delete, CORAL);
    }

    fn parsed(&mut self, name: &str) -> &Result<(InterfaceConfig, Vec<PeerConfig>), String> {
        if self.cache.as_ref().is_none_or(|c| c.name != name) {
            let parsed = self
                .store
                .read(name)
                .map_err(|e| e.to_string())
                .and_then(|t| parse_text(&t).map_err(|e| e.to_string()));
            self.cache = Some(Cached {
                name: name.to_string(),
                parsed,
            });
        }
        &self.cache.as_ref().unwrap().parsed
    }

    fn draw_card(&mut self, f: &mut Frame, r: Rect) {
        let Some(name) = self.selected_name() else {
            let block = Self::panel("Welcome", false);
            let inner = block.inner(r);
            f.render_widget(block, r);
            f.render_widget(
                Paragraph::new(vec![
                    Line::from(""),
                    Line::styled(
                        "  Create an empty tunnel with fresh keys, or import a .conf.",
                        Style::default().fg(TEXT),
                    ),
                    Line::styled(
                        "  Configs live in data/configs beside the program.",
                        Style::default().fg(MUTED),
                    ),
                ]),
                inner,
            );
            return;
        };
        // Owned copy: drawing below needs `&mut self` for hit boxes.
        let active = self
            .tunnel
            .as_ref()
            .filter(|t| t.name == name)
            .map(|t| View {
                phase: t.phase(),
                since: t.since,
                snapshot: t.snapshot.clone(),
                rx_rate: t.rx_rate.clone(),
                tx_rate: t.tx_rate.clone(),
            });
        let active = active.as_ref();
        let block = Self::panel(&name, active.is_some());
        let inner = block.inner(r).inner(Margin::new(1, 0));
        f.render_widget(block, r);

        let (dot, color, word) = match active {
            Some(t) => phase_look(&t.phase),
            None => match &self.last_error {
                Some((n, _)) if *n == name => ("✖", ERR, "Failed"),
                _ => ("○", MUTED, "Disconnected"),
            },
        };
        let [top, rest] =
            Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(inner);
        let [status, btn] =
            Layout::horizontal([Constraint::Min(10), Constraint::Length(16)]).areas(top);
        let mut line = vec![Span::styled(
            format!("{dot} {word}"),
            Style::default().fg(color).add_modifier(Modifier::BOLD),
        )];
        if let Some(t) = active {
            if t.phase == Phase::Up {
                let s = t.since.elapsed().as_secs();
                line.push(Span::styled(
                    format!("  · up {}h {:02}m {:02}s", s / 3600, (s / 60) % 60, s % 60),
                    Style::default().fg(MUTED),
                ));
            }
        } else if let Some((n, e)) = &self.last_error {
            if *n == name {
                line.push(Span::styled(format!("  · {e}"), Style::default().fg(ERR)));
            }
        }
        f.render_widget(
            Paragraph::new(Line::from(line)),
            Rect::new(status.x, status.y, status.width, 1),
        );
        let (label, accent) = match active.map(|t| t.phase.clone()) {
            Some(Phase::Up) | Some(Phase::Starting) => ("■ Disconnect", CORAL),
            Some(Phase::Stopping) => ("… Stopping", MUTED),
            _ => ("▶ Connect", OK),
        };
        self.button(
            f,
            Rect::new(btn.x, btn.y, btn.width, 1),
            label,
            Action::Toggle,
            accent,
        );

        let mut y = rest.y;
        if let Some(t) = active.filter(|t| t.phase == Phase::Up) {
            let s = &t.snapshot;
            let rows = [
                ("Handshake", ago(s.last_handshake_ms)),
                (
                    "Endpoint",
                    s.endpoint
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "—".into()),
                ),
                ("Received", human_bytes(s.rx)),
                ("Sent", human_bytes(s.tx)),
            ];
            for (k, v) in rows {
                kv(f, Rect::new(rest.x, y, rest.width, 1), k, &v, TEXT);
                y += 1;
            }
            let h = 3u16
                .min(rest.height.saturating_sub(y - rest.y + 8) / 2)
                .max(1);
            let width = rest.width.saturating_sub(16) as usize;
            for (label, data, c) in [("↓ in ", &t.rx_rate, RX), ("↑ out", &t.tx_rate, TX)] {
                let cur = data.back().copied().unwrap_or(0);
                let tail: Vec<u64> = data.iter().rev().take(width).rev().copied().collect();
                f.render_widget(
                    Paragraph::new(vec![
                        Line::styled(label.to_string(), Style::default().fg(c)),
                        Line::styled(
                            format!("{}/s", human_bytes(cur)),
                            Style::default().fg(MUTED),
                        ),
                    ]),
                    Rect::new(rest.x, y + 1, 14, 2),
                );
                f.render_widget(
                    // ▄/█ only: present in every console font (eighth blocks are not).
                    Sparkline::default()
                        .data(&tail)
                        .bar_set(ratatui::symbols::bar::THREE_LEVELS)
                        .style(Style::default().fg(c).bg(PANEL)),
                    Rect::new(rest.x + 15, y + 1, rest.width.saturating_sub(15), h),
                );
                y += h + 1;
            }
            y += 1;
        }
        let parsed = self.parsed(&name).clone_summary();
        let area = Rect::new(
            rest.x,
            y,
            rest.width,
            rest.height.saturating_sub(y - rest.y),
        );
        match parsed {
            Ok(rows) => {
                for (i, (k, v, c)) in rows.into_iter().enumerate() {
                    if i as u16 >= area.height {
                        break;
                    }
                    kv(
                        f,
                        Rect::new(area.x, area.y + i as u16, area.width, 1),
                        &k,
                        &v,
                        c,
                    );
                }
            }
            Err(e) => {
                f.render_widget(
                    Paragraph::new(vec![
                        Line::styled("Config is not complete yet:", Style::default().fg(CORAL)),
                        Line::styled(e, Style::default().fg(MUTED)),
                        Line::styled(
                            "Press e to edit, or paste your own config there.",
                            Style::default().fg(FAINT),
                        ),
                    ]),
                    area,
                );
            }
        }
    }

    fn draw_logs(&mut self, f: &mut Frame, r: Rect) {
        let title = if self.log_scroll > 0 {
            "Log · scrolled (End to follow)"
        } else {
            "Log"
        };
        let block = Self::panel(title, false);
        let inner = block.inner(r);
        f.render_widget(block, r);
        self.log_area = r;
        let lines = self.logs.lines.lock();
        let h = inner.height as usize;
        self.log_scroll = self.log_scroll.min(lines.len().saturating_sub(h));
        let end = lines.len().saturating_sub(self.log_scroll);
        let start = end.saturating_sub(h);
        let out: Vec<Line> = lines
            .range(start..end)
            .map(|l| {
                let c = match l.level {
                    Level::Error => ERR,
                    Level::Warn => AMBER,
                    Level::Info => TEXT,
                    _ => MUTED,
                };
                Line::from(vec![
                    Span::styled(format!("{} ", l.time), Style::default().fg(FAINT)),
                    Span::styled(l.text.clone(), Style::default().fg(c)),
                ])
            })
            .collect();
        f.render_widget(Paragraph::new(out), inner);
    }

    fn draw_footer(&mut self, f: &mut Frame, r: Rect) {
        let hints = if self.editor.is_some() {
            "Ctrl+S save · Esc close · Ctrl+K clear all, then paste · click to place cursor · wheel to scroll"
        } else if self.quitting.is_some() {
            "Disconnecting… removing firewall policy and routes (q again to force)"
        } else {
            "↑↓ select · Enter connect · n new · i import/drop .conf .zip · e edit · r rename · d delete · c cleanup · l log · s settings · q quit"
        };
        let mut spans = vec![Span::styled(
            format!(" {hints}"),
            Style::default().fg(FAINT),
        )];
        if let Some((t, _, err)) = &self.toast {
            spans = vec![Span::styled(
                format!(" {t}"),
                Style::default()
                    .fg(if *err { ERR } else { OK })
                    .add_modifier(Modifier::BOLD),
            )];
        }
        f.render_widget(Paragraph::new(Line::from(spans)), r);
    }

    fn draw_editor(&mut self, f: &mut Frame, r: Rect) {
        let Some(ed) = self.editor.as_mut() else {
            return;
        };
        let title = format!("✎ {}.conf{}", ed.name, if ed.dirty { " ●" } else { "" });
        let block = Self::panel(&title, true);
        let inner = block.inner(r);
        f.render_widget(block, r);
        let [text_area, msg] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(inner);
        let (lines, cursor) = ed.view(text_area);
        f.render_widget(Paragraph::new(lines), text_area);
        f.set_cursor_position(cursor);
        let (m, err) = self.editor_msg.clone().unwrap_or_else(|| {
            (
                "Tip: Ctrl+K clears the template so you can paste a complete config".into(),
                false,
            )
        });
        f.render_widget(
            Paragraph::new(Span::styled(
                m,
                Style::default().fg(if err { CORAL } else { MUTED }),
            )),
            msg,
        );
    }

    fn draw_modal(&mut self, f: &mut Frame, area: Rect) {
        let (title, w, h) = match &self.modal {
            Modal::None => return,
            Modal::New { .. } => ("New empty tunnel", 60, 11),
            Modal::Keys { .. } => ("Keys for the new tunnel", area.width.min(100), 14),
            Modal::Import { .. } => ("Import .conf / .zip", 70, 8),
            Modal::Rename { .. } => ("Rename tunnel", 50, 8),
            Modal::ConfirmDelete(_) => ("Delete tunnel", 50, 7),
            Modal::Settings => ("Settings", 60, 12),
            Modal::Message { .. } => ("", 64, 9),
        };
        let r = centered(area, w, h);
        f.render_widget(Clear, r);
        let msg_title = if let Modal::Message { title, .. } = &self.modal {
            title.clone()
        } else {
            title.to_string()
        };
        let block = Self::panel(&msg_title, true);
        let inner = block.inner(r).inner(Margin::new(1, 0));
        f.render_widget(block, r);
        // Modal: a full-screen no-op hit box swallows clicks behind the dialog.
        self.hits.push((area, Action::Select(usize::MAX)));
        let bottom = Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1);
        match &self.modal {
            Modal::New { name, pqc, error } => {
                let (name, pqc, error) = (name.text.clone(), *pqc, error.clone());
                text(f, inner, 0, "Name (letters, digits, - _, up to 15):", MUTED);
                input_box(f, Rect::new(inner.x, inner.y + 1, inner.width, 1), &name);
                if cfg!(feature = "pqc") {
                    text(f, inner, 3, "Post-quantum (ML-KEM, prototype):", MUTED);
                    let seg = Layout::horizontal([
                        Constraint::Length(10),
                        Constraint::Length(12),
                        Constraint::Length(12),
                    ])
                    .spacing(1)
                    .split(Rect::new(inner.x, inner.y + 4, inner.width, 1));
                    for (i, (bits, label)) in
                        [(0u16, "Off"), (512, "ML-KEM-512"), (768, "ML-KEM-768")]
                            .into_iter()
                            .enumerate()
                    {
                        let accent = if pqc == bits { OK } else { FAINT };
                        let lbl = if pqc == bits {
                            format!("● {label}")
                        } else {
                            label.to_string()
                        };
                        self.button(f, seg[i], &lbl, Action::Pqc(bits), accent);
                    }
                    text(
                        f,
                        inner,
                        5,
                        "512 for tight MTUs; the server needs a matching key.",
                        FAINT,
                    );
                }
                if let Some(e) = error {
                    text(f, inner, 7, &e, ERR);
                }
                self.two_buttons(
                    f,
                    bottom,
                    ("Create", Action::Confirm, OK),
                    ("Cancel", Action::CloseModal, CORAL),
                );
            }
            Modal::Keys {
                name,
                private,
                public,
                mlkem,
            } => {
                let (name, private, public, mlkem) =
                    (name.clone(), private.clone(), public.clone(), mlkem.clone());
                text(
                    f,
                    inner,
                    0,
                    &format!(
                        "Saved as data/configs/{name}.conf. Give the PUBLIC key to the server."
                    ),
                    MUTED,
                );
                kv(
                    f,
                    Rect::new(inner.x, inner.y + 2, inner.width, 1),
                    "Private key",
                    &private,
                    PINK,
                );
                kv(
                    f,
                    Rect::new(inner.x, inner.y + 3, inner.width, 1),
                    "Public key",
                    &public,
                    OK,
                );
                if let Some((bits, mpriv, mpub)) = &mlkem {
                    kv(
                        f,
                        Rect::new(inner.x, inner.y + 5, inner.width, 1),
                        &format!("KEM-{bits} priv"),
                        &shorten(mpriv, inner.width as usize - 20),
                        PINK,
                    );
                    kv(
                        f,
                        Rect::new(inner.x, inner.y + 6, inner.width, 1),
                        &format!("KEM-{bits} pub"),
                        &shorten(mpub, inner.width as usize - 20),
                        OK,
                    );
                    text(
                        f,
                        inner,
                        7,
                        "Full ML-KEM keys are in the config file.",
                        FAINT,
                    );
                }
                let row = Rect::new(inner.x, inner.y + 9, inner.width, 1);
                let cols = Layout::horizontal([
                    Constraint::Ratio(1, 3),
                    Constraint::Ratio(1, 3),
                    Constraint::Ratio(1, 3),
                ])
                .spacing(1)
                .split(row);
                self.button(f, cols[0], "Copy private", Action::Copy(private), PINK);
                self.button(f, cols[1], "Copy public", Action::Copy(public), OK);
                if let Some((_, _, mpub)) = mlkem {
                    self.button(f, cols[2], "Copy ML-KEM pub", Action::Copy(mpub), AMBER);
                }
                self.two_buttons(
                    f,
                    bottom,
                    ("Open editor", Action::OpenEditor(name), AMBER),
                    ("Close", Action::CloseModal, CORAL),
                );
            }
            Modal::Import { path, error } => {
                let (p, e) = (path.text.clone(), error.clone());
                text(
                    f,
                    inner,
                    0,
                    "Path to a .conf or .zip (paste or drag & drop it here):",
                    MUTED,
                );
                input_box(f, Rect::new(inner.x, inner.y + 1, inner.width, 1), &p);
                if let Some(e) = e {
                    text(f, inner, 3, &e, ERR);
                }
                self.two_buttons(
                    f,
                    bottom,
                    ("Import", Action::Confirm, OK),
                    ("Cancel", Action::CloseModal, CORAL),
                );
            }
            Modal::Rename { from, to, error } => {
                let (from, to, e) = (from.clone(), to.text.clone(), error.clone());
                text(f, inner, 0, &format!("New name for {from}:"), MUTED);
                input_box(f, Rect::new(inner.x, inner.y + 1, inner.width, 1), &to);
                if let Some(e) = e {
                    text(f, inner, 3, &e, ERR);
                }
                self.two_buttons(
                    f,
                    bottom,
                    ("Rename", Action::Confirm, OK),
                    ("Cancel", Action::CloseModal, CORAL),
                );
            }
            Modal::ConfirmDelete(name) => {
                let name = name.clone();
                text(
                    f,
                    inner,
                    1,
                    &format!("Delete {name}.conf? This cannot be undone."),
                    TEXT,
                );
                self.two_buttons(
                    f,
                    bottom,
                    ("Delete", Action::Confirm, CORAL),
                    ("Keep", Action::CloseModal, OK),
                );
            }
            Modal::Settings => {
                let s = self.settings.clone();
                let rows = [
                    (
                        s.log_to_file,
                        "1  Write log to data/logs",
                        Action::SettingLogFile,
                    ),
                    (
                        s.autoconnect,
                        "2  Connect the last tunnel at start",
                        Action::SettingAutoconnect,
                    ),
                    (s.debug_log, "3  Debug log", Action::SettingDebug),
                ];
                for (i, (on, label, a)) in rows.into_iter().enumerate() {
                    let rr = Rect::new(inner.x, inner.y + i as u16, inner.width, 1);
                    let bg = if self.hovered(rr) { HOVER } else { PANEL };
                    f.render_widget(
                        Paragraph::new(Line::from(vec![
                            Span::styled(
                                if on { "[●] " } else { "[ ] " },
                                Style::default().fg(if on { OK } else { FAINT }),
                            ),
                            Span::styled(label, Style::default().fg(TEXT)),
                        ]))
                        .style(Style::default().bg(bg)),
                        rr,
                    );
                    self.hits.push((rr, a));
                }
                let cleanup_label = if cfg!(windows) {
                    "c  Remove leftover firewall (WFP) filters"
                } else {
                    "c  Remove leftover routes of crashed runs"
                };
                let rr = Rect::new(inner.x, inner.y + 4, inner.width.min(48), 1);
                let accent = if self.tunnel.is_some() { FAINT } else { AMBER };
                self.button(f, rr, cleanup_label, Action::Cleanup, accent);
                text(f, inner, 5, "Disabled while a tunnel is connected.", FAINT);
                text(
                    f,
                    inner,
                    7,
                    &format!("Data: {}", self.store.root.display()),
                    FAINT,
                );
                self.two_buttons(
                    f,
                    bottom,
                    ("Close", Action::CloseModal, AMBER),
                    ("", Action::CloseModal, PANEL),
                );
            }
            Modal::Message {
                text: body, error, ..
            } => {
                let (body, error) = (body.clone(), *error);
                for (i, l) in body.lines().enumerate() {
                    text(f, inner, i as u16 + 1, l, if error { CORAL } else { TEXT });
                }
                self.two_buttons(
                    f,
                    bottom,
                    ("OK", Action::CloseModal, AMBER),
                    ("", Action::CloseModal, PANEL),
                );
            }
            Modal::None => {}
        }
    }

    fn two_buttons(
        &mut self,
        f: &mut Frame,
        r: Rect,
        a: (&str, Action, ratatui::style::Color),
        b: (&str, Action, ratatui::style::Color),
    ) {
        let cols = Layout::horizontal([
            Constraint::Min(0),
            Constraint::Length(16),
            Constraint::Length(16),
        ])
        .spacing(1)
        .split(r);
        self.button(f, cols[1], a.0, a.1, a.2);
        if !b.0.is_empty() {
            self.button(f, cols[2], b.0, b.1, b.2);
        }
    }
}

trait Summary {
    fn clone_summary(&self) -> Result<Vec<(String, String, ratatui::style::Color)>, String>;
}

impl Summary for Result<(InterfaceConfig, Vec<PeerConfig>), String> {
    fn clone_summary(&self) -> Result<Vec<(String, String, ratatui::style::Color)>, String> {
        let (i, peers) = self.as_ref().map_err(|e| e.clone())?;
        let join = |v: Vec<String>| {
            if v.is_empty() {
                "—".to_string()
            } else {
                v.join(", ")
            }
        };
        let mut rows = vec![
            (
                "Address".to_string(),
                join(
                    i.addresses
                        .iter()
                        .map(|c| format!("{}/{}", c.address, c.prefix))
                        .collect(),
                ),
                TEXT,
            ),
            (
                "DNS".to_string(),
                join(i.dns_servers.iter().map(|d| d.to_string()).collect()),
                TEXT,
            ),
            ("MTU".to_string(), i.mtu.to_string(), TEXT),
        ];
        let pub_key = Key::try_from_base64(&i.private_key)
            .map(|k| private_to_public_key(&k).to_base64())
            .unwrap_or_default();
        rows.push(("Public key".into(), pub_key, OK));
        let pqc = if i.mlkem768_private_key.is_some() {
            "ML-KEM-768"
        } else if i.mlkem512_private_key.is_some() {
            "ML-KEM-512"
        } else {
            "off"
        };
        rows.push((
            "PQC".into(),
            pqc.into(),
            if pqc == "off" { MUTED } else { OK },
        ));
        if i.awg_jc > 0 || i.awg_s1 > 0 || !i.awg_h1.is_empty() {
            rows.push((
                "AWG".into(),
                format!(
                    "Jc {} · Jmin {} · Jmax {} · S1 {} · S2 {}",
                    i.awg_jc, i.awg_jmin, i.awg_jmax, i.awg_s1, i.awg_s2
                ),
                PINK,
            ));
        }
        for (n, p) in peers.iter().enumerate() {
            rows.push((
                format!("Peer {}", n + 1),
                p.endpoint
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "no endpoint".into()),
                AMBER,
            ));
            rows.push((
                "  Allowed".into(),
                join(
                    p.allowed_ips
                        .iter()
                        .map(|c| format!("{}/{}", c.address, c.prefix))
                        .collect(),
                ),
                TEXT,
            ));
        }
        Ok(rows)
    }
}

fn generate_mlkem(bits: u16) -> Option<(u16, String, String)> {
    #[cfg(feature = "pqc")]
    {
        use nblib_awg::core::pqc;
        let pair = match bits {
            512 => pqc::generate_ml512_keypair(),
            768 => pqc::generate_ml768_keypair(),
            _ => return None,
        };
        Some((bits, pair.private_key.clone(), pair.public_key.clone()))
    }
    #[cfg(not(feature = "pqc"))]
    {
        let _ = bits;
        None
    }
}

fn is_text_key(k: &KeyEvent) -> bool {
    let plain = !k
        .modifiers
        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
    plain && matches!(k.code, KeyCode::Char(_) | KeyCode::Enter)
}

fn is_importable(p: &str) -> bool {
    let l = p.to_lowercase();
    l.ends_with(".conf") || l.ends_with(".zip")
}

/// Splits dropped/pasted text into paths: "quoted paths", 'quoted', file://
/// URIs, backslash-escaped spaces (Linux terminals) and one path per line.
pub fn parse_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut cur = String::new();
        let mut quote: Option<char> = None;
        let mut chars = line.trim().chars().peekable();
        while let Some(c) = chars.next() {
            match (quote, c) {
                (None, '"' | '\'') => quote = Some(c),
                (Some(q), c) if c == q => quote = None,
                (None, '\\') if !cfg!(windows) && chars.peek().is_some() => {
                    cur.push(chars.next().unwrap_or(' '));
                }
                (None, ' ') => {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            }
        }
        if !cur.is_empty() {
            out.push(cur);
        }
    }
    // An unquoted path with spaces arrives split: rejoin pieces while the
    // joined text names an existing file and the piece alone does not.
    let mut merged: Vec<String> = Vec::new();
    for p in out {
        if let Some(last) = merged.last_mut() {
            let joined = format!("{last} {p}");
            if !std::path::Path::new(last.as_str()).exists()
                && std::path::Path::new(&joined).exists()
            {
                *last = joined;
                continue;
            }
        }
        merged.push(p);
    }
    merged
        .into_iter()
        .map(|p| p.strip_prefix("file://").map(str::to_string).unwrap_or(p))
        .collect()
}

fn next_pqc(cur: u16, forward: bool) -> u16 {
    let all = [0u16, 512, 768];
    let i = all.iter().position(|x| *x == cur).unwrap_or(0);
    if forward {
        all[(i + 1) % 3]
    } else {
        all[(i + 2) % 3]
    }
}

fn phase_look(p: &Phase) -> (&'static str, ratatui::style::Color, &'static str) {
    match p {
        Phase::Starting => ("◐", AMBER, "Connecting…"),
        Phase::Up => ("●", OK, "Connected"),
        Phase::Stopping => ("◑", AMBER, "Disconnecting…"),
        Phase::Failed(_) => ("✖", ERR, "Failed"),
    }
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width.saturating_sub(2));
    let h = h.min(area.height.saturating_sub(2));
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

fn text(f: &mut Frame, inner: Rect, row: u16, s: &str, c: ratatui::style::Color) {
    if row < inner.height {
        f.render_widget(
            Paragraph::new(Span::styled(s.to_string(), Style::default().fg(c))),
            Rect::new(inner.x, inner.y + row, inner.width, 1),
        );
    }
}

fn kv(f: &mut Frame, r: Rect, k: &str, v: &str, c: ratatui::style::Color) {
    let width = r.width.saturating_sub(14) as usize;
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!("{k:<13} "), Style::default().fg(MUTED)),
            Span::styled(shorten(v, width), Style::default().fg(c)),
        ])),
        r,
    );
}

fn input_box(f: &mut Frame, r: Rect, value: &str) {
    let width = r.width.saturating_sub(1) as usize;
    let shown: String = value
        .chars()
        .rev()
        .take(width)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    f.render_widget(
        Paragraph::new(shown.clone()).style(Style::default().fg(TEXT).bg(HOVER)),
        r,
    );
    f.set_cursor_position((r.x + shown.chars().count() as u16, r.y));
}

fn shorten(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max || max < 8 {
        return s.to_string();
    }
    let head = (max - 1) * 2 / 3;
    let tail = max - 1 - head;
    let h: String = s.chars().take(head).collect();
    let t: String = s.chars().skip(n - tail).collect();
    format!("{h}…{t}")
}

#[cfg(test)]
mod render_tests {
    use super::*;
    use ratatui::backend::TestBackend;

    fn dump(app: &mut App, w: u16, h: u16) -> String {
        let mut t = ratatui::Terminal::new(TestBackend::new(w, h)).unwrap();
        t.draw(|f| app.draw(f)).unwrap();
        let buf = t.backend().buffer().clone();
        (0..h)
            .map(|y| {
                (0..w)
                    .map(|x| buf[(x, y)].symbol().to_string())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn screens_render() {
        let store = Store::open().unwrap();
        let logs = LogBuffer::install(&store.log_path(), false, false);
        let mut app = App::new(store, logs);
        let _ = app.store.delete("Demo");
        app.modal = Modal::New {
            name: Input {
                text: "Demo".into(),
            },
            pqc: 768,
            error: None,
        };
        println!("{}\n", dump(&mut app, 100, 30));
        app.confirm();
        println!("{}\n", dump(&mut app, 100, 30));
        app.modal = Modal::None;
        println!("{}\n", dump(&mut app, 100, 30));
        app.act(Action::Edit);
        println!("{}\n", dump(&mut app, 100, 30));
        let _ = app.store.delete("Demo");
    }
}

#[cfg(test)]
mod path_tests {
    use super::parse_paths;

    #[test]
    fn dropped_paths() {
        assert_eq!(
            parse_paths(r#""C:\My Configs\a.conf" "D:\b.zip""#),
            vec![r"C:\My Configs\a.conf", r"D:\b.zip"]
        );
        assert_eq!(
            parse_paths("'/home/u/x y.conf'\n/tmp/z.zip"),
            vec!["/home/u/x y.conf", "/tmp/z.zip"]
        );
        assert_eq!(parse_paths("file:///tmp/a.conf"), vec!["/tmp/a.conf"]);
    }
}
