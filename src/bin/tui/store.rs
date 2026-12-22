//! `data/` directory beside the executable: configs, settings, state, logs.
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub log_to_file: bool,
    pub autoconnect: bool,
    pub debug_log: bool,
    pub show_log: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            log_to_file: true,
            autoconnect: false,
            debug_log: false,
            show_log: true,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub last_tunnel: Option<String>,
}

pub struct Store {
    pub root: PathBuf,
}

/// Longest name valid as a Wintun adapter and a Linux interface (IFNAMSIZ-1).
pub const MAX_NAME: usize = 15;

pub fn valid_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("Name is empty".into());
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("Name is longer than {MAX_NAME} characters"));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Use only letters, digits, '-' and '_'".into());
    }
    Ok(())
}

impl Store {
    /// Creates `data/`, `data/configs`, `data/logs` beside the executable.
    pub fn open() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let dir = exe
            .parent()
            .ok_or_else(|| io::Error::other("executable has no parent directory"))?;
        let root = dir.join("data");
        for sub in ["configs", "logs"] {
            fs::create_dir_all(root.join(sub))?;
        }
        // Prove it is writable now, not at the first save.
        let probe = root.join(".write-test");
        fs::write(&probe, b"ok")?;
        let _ = fs::remove_file(probe);
        Ok(Self { root })
    }

    pub fn configs_dir(&self) -> PathBuf {
        self.root.join("configs")
    }
    pub fn log_path(&self) -> PathBuf {
        self.root.join("logs").join("amneziawg-rs-tui.log")
    }
    pub fn config_path(&self, name: &str) -> PathBuf {
        self.configs_dir().join(format!("{name}.conf"))
    }

    pub fn list(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.configs_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                (p.extension().and_then(|x| x.to_str()) == Some("conf"))
                    .then(|| p.file_stem()?.to_str().map(str::to_string))
                    .flatten()
            })
            .collect();
        names.sort_by_key(|n| n.to_lowercase());
        names
    }

    pub fn read(&self, name: &str) -> io::Result<String> {
        fs::read_to_string(self.config_path(name))
    }

    /// Atomic write (temp file + rename) so a crash never truncates a config.
    pub fn write(&self, name: &str, text: &str) -> io::Result<()> {
        write_atomic(&self.config_path(name), text)
    }

    pub fn exists(&self, name: &str) -> bool {
        self.config_path(name).exists()
    }

    pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if self.exists(to) {
            return Err(io::Error::other(format!("'{to}' already exists")));
        }
        fs::rename(self.config_path(from), self.config_path(to))
    }

    pub fn delete(&self, name: &str) -> io::Result<()> {
        fs::remove_file(self.config_path(name))
    }

    /// Imports a .conf from anywhere; returns the tunnel name used.
    pub fn import(&self, source: &Path) -> io::Result<String> {
        let text = fs::read_to_string(source)?;
        let stem = source
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("tunnel");
        self.import_text(stem, &text)
    }

    /// Imports every valid `*.conf` inside a zip (any folder). Malformed or
    /// unreadable configs are skipped and reported; the rest are imported.
    pub fn import_zip(&self, source: &Path) -> io::Result<(Vec<String>, Vec<(String, String)>)> {
        const MAX_ENTRY: u64 = 1 << 20; // 1 MiB per config
        const MAX_CONFIGS: usize = 1000;
        let mut archive = zip::ZipArchive::new(fs::File::open(source)?)
            .map_err(|e| io::Error::other(format!("not a valid zip: {e}")))?;
        let (mut imported, mut skipped) = (Vec::new(), Vec::new());
        for i in 0..archive.len() {
            let mut entry = match archive.by_index(i) {
                Ok(e) => e,
                Err(e) => {
                    skipped.push((format!("entry #{i}"), e.to_string()));
                    continue;
                }
            };
            let path = entry
                .name()
                .map(|n| n.to_string())
                .unwrap_or_default()
                .replace('\\', "/");
            let file = path.rsplit('/').next().unwrap_or("").to_string();
            if entry.is_dir()
                || path.starts_with("__MACOSX/")
                || file.starts_with("._")
                || !file.to_lowercase().ends_with(".conf")
            {
                continue;
            }
            if imported.len() + skipped.len() >= MAX_CONFIGS {
                skipped.push((file, "too many configs in archive".into()));
                continue;
            }
            if entry.size() > MAX_ENTRY {
                skipped.push((file, "larger than 1 MiB".into()));
                continue;
            }
            let mut text = String::new();
            if let Err(e) = io::Read::take(&mut entry, MAX_ENTRY).read_to_string(&mut text) {
                skipped.push((file, format!("unreadable: {e}")));
                continue;
            }
            if let Err(e) = nblib_awg::core::config::parse_text(&text) {
                skipped.push((file, e.to_string()));
                continue;
            }
            let stem = file[..file.len() - 5].to_string();
            match self.import_text(&stem, &text) {
                Ok(name) => imported.push(name),
                Err(e) => skipped.push((file, e.to_string())),
            }
        }
        Ok((imported, skipped))
    }

    fn import_text(&self, stem: &str, text: &str) -> io::Result<String> {
        let stem: String = stem
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(MAX_NAME)
            .collect();
        let base = if stem.is_empty() {
            "tunnel".to_string()
        } else {
            stem
        };
        let mut name = base.clone();
        let mut n = 2;
        while self.exists(&name) {
            let suffix = format!("-{n}");
            let keep = MAX_NAME.saturating_sub(suffix.len());
            name = format!("{}{suffix}", base.chars().take(keep).collect::<String>());
            n += 1;
        }
        self.write(&name, text)?;
        Ok(name)
    }

    pub fn load_settings(&self) -> Settings {
        load_json(&self.root.join("settings.json"))
    }
    pub fn save_settings(&self, s: &Settings) {
        save_json(&self.root.join("settings.json"), s);
    }
    pub fn load_state(&self) -> State {
        load_json(&self.root.join("state.json"))
    }
    pub fn save_state(&self, s: &State) {
        save_json(&self.root.join("state.json"), s);
    }
}

fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

fn load_json<T: Default + for<'de> Deserialize<'de>>(path: &Path) -> T {
    fs::read_to_string(path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_json<T: Serialize>(path: &Path, value: &T) {
    if let Ok(text) = serde_json::to_string_pretty(value) {
        let _ = write_atomic(path, &text);
    }
}

/// Template for "New empty tunnel": generated keys, everything else to fill in
/// (or replace the whole text by pasting a ready config).
pub fn empty_config(private: &str, public: &str, mlkem: Option<(&str, &str, u16)>) -> String {
    let mut s = String::new();
    s.push_str("# New tunnel. Fill in the blanks, or press Ctrl+K and paste your own config.\n");
    s.push_str(&format!(
        "# Public key (give it to the server): {public}\n\n"
    ));
    s.push_str("[Interface]\n");
    s.push_str(&format!("PrivateKey = {private}\n"));
    s.push_str("Address = \n");
    s.push_str("# DNS = 1.1.1.1\n");
    if let Some((mpriv, mpub, bits)) = mlkem {
        s.push_str(&format!("MLKEM{bits}PrivateKey = {mpriv}\n"));
        s.push_str(&format!(
            "# MLKEM{bits}PublicKey (give it to the server) = {mpub}\n"
        ));
    }
    s.push_str("\n[Peer]\n");
    s.push_str("PublicKey = \n");
    s.push_str("# PresharedKey = \n");
    s.push_str("AllowedIPs = 0.0.0.0/0, ::/0\n");
    s.push_str("Endpoint = \n");
    s.push_str("PersistentKeepalive = 25\n");
    if mlkem.is_some() {
        s.push_str("# MLKEM...PublicKey = <server ML-KEM public key>\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names() {
        assert!(valid_name("NeoTokyo").is_ok());
        assert!(valid_name("a b").is_err());
        assert!(valid_name("").is_err());
        assert!(valid_name("abcdefghijklmnop").is_err());
    }
}

#[cfg(test)]
mod zip_tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn zip_imports_valid_and_skips_broken() {
        let store = Store::open().unwrap();
        let (k, _) = nblib_awg::core::cryptography::generate_keypair();
        let good = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n",
            k.to_base64(),
            k.to_base64()
        );
        let path = std::env::temp_dir().join("awg-zip-test.zip");
        let mut z = zip::ZipWriter::new(fs::File::create(&path).unwrap());
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, body) in [
            ("ziptestA.conf", good.as_str()),
            ("sub/ziptestB.conf", good.as_str()),
            ("ziptestBad.conf", "[Interface]\nPrivateKey = nope\n"),
            ("readme.txt", "ignored"),
        ] {
            z.start_file(name, opt).unwrap();
            z.write_all(body.as_bytes()).unwrap();
        }
        z.finish().unwrap();
        let (ok, bad) = store.import_zip(&path).unwrap();
        for n in &ok {
            store.delete(n).unwrap();
        }
        assert_eq!(ok.len(), 2, "{ok:?} {bad:?}");
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].0, "ziptestBad.conf");
    }
}
