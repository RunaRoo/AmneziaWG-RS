//! In-memory log ring for the TUI log pane, optionally mirrored to a file.
use log::{Level, LevelFilter, Log, Metadata, Record};
use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct LogLine {
    pub time: String,
    pub level: Level,
    pub text: String,
}

const MAX_LINES: usize = 3000;

#[derive(Clone)]
pub struct LogBuffer {
    pub lines: Arc<Mutex<VecDeque<LogLine>>>,
    file: Arc<Mutex<Option<File>>>,
    debug: Arc<AtomicBool>,
}

impl LogBuffer {
    pub fn install(log_path: &Path, to_file: bool, debug: bool) -> Self {
        let this = Self {
            lines: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LINES))),
            file: Arc::new(Mutex::new(None)),
            debug: Arc::new(AtomicBool::new(debug)),
        };
        this.set_file(log_path, to_file);
        let _ = log::set_boxed_logger(Box::new(this.clone()));
        log::set_max_level(LevelFilter::Debug);
        this
    }

    pub fn set_file(&self, path: &Path, enabled: bool) {
        *self.file.lock() = if enabled {
            OpenOptions::new().create(true).append(true).open(path).ok()
        } else {
            None
        };
    }

    pub fn set_debug(&self, on: bool) {
        self.debug.store(on, Ordering::Relaxed);
    }

    pub fn push(&self, level: Level, text: impl Into<String>) {
        let line = LogLine {
            time: chrono::Local::now().format("%H:%M:%S").to_string(),
            level,
            text: text.into(),
        };
        if let Some(f) = self.file.lock().as_mut() {
            let _ = writeln!(
                f,
                "[{}] {:5} {}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                line.level,
                line.text
            );
        }
        let mut lines = self.lines.lock();
        if lines.len() >= MAX_LINES {
            lines.pop_front();
        }
        lines.push_back(line);
    }
}

impl Log for LogBuffer {
    fn enabled(&self, m: &Metadata) -> bool {
        m.level() <= Level::Info
            || (m.level() == Level::Debug && self.debug.load(Ordering::Relaxed))
    }
    fn log(&self, r: &Record) {
        if self.enabled(r.metadata()) {
            self.push(r.level(), r.args().to_string());
        }
    }
    fn flush(&self) {
        if let Some(f) = self.file.lock().as_mut() {
            let _ = f.flush();
        }
    }
}
