//! amneziawg-rs-tui: terminal application for one AmneziaWG-RS tunnel at a time.
//! Windows and Linux. Everything lives in `data/` beside the executable.
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
compile_error!("amneziawg-rs-tui supports Windows and Linux only; macOS is unsupported.");

mod app;
mod editor;
mod logbuf;
mod store;
mod theme;
mod tunnel;

use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use std::io;
use std::time::{Duration, Instant};

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(
        io::stdout(),
        DisableBracketedPaste,
        DisableMouseCapture,
        LeaveAlternateScreen
    );
}

fn main() {
    let store = match store::Store::open() {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "Cannot use the data directory beside the executable: {e}\n\
                 Move amneziawg-rs-tui to a writable folder (data/ is created next to it)."
            );
            std::process::exit(1);
        }
    };
    let settings = store.load_settings();
    let logs =
        logbuf::LogBuffer::install(&store.log_path(), settings.log_to_file, settings.debug_log);
    log::info!(
        "AmneziaWG-RS TUI {} started · data: {}",
        env!("CARGO_PKG_VERSION"),
        store.root.display()
    );
    let _ = nblib_awg::core::utils::configure_crypto_workers(num_cpus::get().max(2));

    // Never leave the terminal in raw mode, even on panic.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        default_hook(info);
    }));

    // Console close / SIGTERM: ask the app to quit gracefully. A tunnel that
    // cannot finish in time is still safe: Windows removes the dynamic WFP policy.
    let (quit_tx, quit_rx) = std::sync::mpsc::channel::<()>();
    let _ = ctrlc::set_handler(move || {
        let _ = quit_tx.send(());
    });

    if let Err(e) = enable_raw_mode().and_then(|_| {
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableMouseCapture,
            EnableBracketedPaste
        )
    }) {
        restore_terminal();
        eprintln!("Cannot initialise the terminal: {e}");
        std::process::exit(1);
    }
    let mut terminal =
        match ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(io::stdout())) {
            Ok(t) => t,
            Err(e) => {
                restore_terminal();
                eprintln!("Cannot initialise the terminal: {e}");
                std::process::exit(1);
            }
        };

    let mut app = app::App::new(store, logs);
    let mut last_tick = Instant::now() - Duration::from_secs(1);
    while !app.done {
        if quit_rx.try_recv().is_ok() {
            app.quit();
        }
        if last_tick.elapsed() >= Duration::from_millis(250) {
            app.tick();
            last_tick = Instant::now();
        }
        if terminal.draw(|f| app.draw(f)).is_err() {
            break;
        }
        // Drain all pending input before the next frame: mouse moves stay snappy.
        if event::poll(Duration::from_millis(50)).unwrap_or(false) {
            let mut batch = Vec::new();
            while let Ok(true) = event::poll(Duration::from_millis(0)) {
                match event::read() {
                    Ok(ev) => batch.push(ev),
                    Err(_) => break,
                }
                if batch.len() >= 65536 {
                    break;
                }
            }
            app.events(batch);
        }
    }
    restore_terminal();
    log::logger().flush();
}
