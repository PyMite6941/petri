// The handful of preferences that should survive a restart. Stored as TOML
// next to the sandboxes, in the per-user data folder.

use crate::inspect::Feature;
use serde::{Deserialize,Serialize};
use std::path::PathBuf;

#[derive(Debug,Clone,Serialize,Deserialize)]
#[serde(default)]
pub struct Settings {
    // inspect every new file that lands in the downloads folder
    pub watch_downloads:bool,
    // a different folder to watch; None means the system Downloads folder
    pub watch_folder:Option<PathBuf>,
    // flash the taskbar when the watcher finds something
    pub alert_on_findings:bool,
    // what opened files may do. everything else is switched off.
    pub allowed_features:Vec<Feature>,
    // where Tor Browser is, when it is not in one of the usual places
    pub tor_browser:Option<PathBuf>,
    // ask GitHub for a newer Petri at start
    pub check_for_updates:bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            watch_downloads: true,
            watch_folder: None,
            alert_on_findings: true,
            // nearly every PDF uses this one to pick a page or zoom level
            allowed_features: vec![Feature::PdfAutoActions],
            tor_browser: None,
            check_for_updates: true,
        }
    }
}

impl Settings {
    // a missing or unreadable file just means defaults - preferences are not
    // worth refusing to start over
    pub fn load() -> Self {
        std::fs::read_to_string(crate::paths::settings_file())
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = crate::paths::settings_file();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        std::fs::write(path,text)
    }

    pub fn effective_watch_folder(&self) -> Option<PathBuf> {
        self.watch_folder.clone().or_else(crate::paths::downloads_dir)
    }
}
