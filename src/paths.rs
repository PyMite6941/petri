// Where Petri keeps its data.
//
// Petri used to write sandboxes/ into whatever directory it was started from.
// That is fine under `cargo run`, but an installed app is started from a
// Start-menu or taskbar shortcut, its working directory is somewhere like
// C:\Program Files, and writing there either fails or scatters files around the
// system. So data now lives in the per-user data folder for the platform:
//
//   Windows  %LOCALAPPDATA%\Petri
//   macOS    ~/Library/Application Support/Petri
//   Linux    $XDG_DATA_HOME/petri, or ~/.local/share/petri
//
// Two overrides, in order:
//   1. PETRI_HOME, if set, wins outright.
//   2. a sandboxes/ directory in the current directory, but only for a build
//      run from its own source folder - a checkout that
//      already has sandboxes from before this change keeps using them, so
//      nothing goes missing on upgrade.

use std::path::PathBuf;
use std::sync::OnceLock;

static HOME:OnceLock<PathBuf> = OnceLock::new();

fn env_path(name:&str) -> Option<PathBuf> {
    std::env::var_os(name).filter(|value| !value.is_empty()).map(PathBuf::from)
}

fn platform_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = env_path("LOCALAPPDATA") {
            return local.join("Petri");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env_path("HOME") {
            return home.join("Library").join("Application Support").join("Petri");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(data) = env_path("XDG_DATA_HOME") {
            return data.join("petri");
        }
        if let Some(home) = env_path("HOME") {
            return home.join(".local").join("share").join("petri");
        }
    }
    // nowhere better to go - fall back to the old behaviour
    PathBuf::from(".")
}

// Is this a build being run from its own source folder? Only then is the
// current directory trusted. Explorer starts Petri in the folder of the file
// being opened, so a download that came with its own sandboxes/ and
// settings.toml could otherwise switch every protection off.
fn in_checkout() -> bool {
    let (Ok(exe),Ok(here)) = (std::env::current_exe(),std::env::current_dir()) else { return false };
    exe.starts_with(here.join("dist"))
}

fn resolve() -> PathBuf {
    if let Some(home) = env_path("PETRI_HOME") {
        return home;
    }
    if in_checkout() && PathBuf::from("sandboxes").is_dir() {
        return PathBuf::from(".");
    }
    platform_data_dir()
}

// the root everything else hangs off. resolved once, so it cannot change while
// sandboxes are open.
pub fn data_dir() -> &'static PathBuf {
    HOME.get_or_init(resolve)
}

pub fn sandboxes_dir() -> PathBuf {
    data_dir().join("sandboxes")
}

pub fn settings_file() -> PathBuf {
    data_dir().join("settings.toml")
}

// the user's Downloads folder, for the download watcher. this is the default
// location; a relocated Downloads folder can be picked in the UI instead.
pub fn downloads_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let home = env_path("USERPROFILE");
    #[cfg(not(windows))]
    let home = env_path("HOME");
    home.map(|home| home.join("Downloads")).filter(|path| path.is_dir())
}
