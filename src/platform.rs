// The few places where Petri has to behave differently per operating system.

use std::path::Path;
use std::process::Command;

// The identity Windows uses to group windows on the taskbar and match them to
// a pinned shortcut. The installer stamps the same value on the Start-menu
// shortcut, so a pinned Petri and a running Petri are one taskbar button.
pub const APP_ID:&str = "PyMite6941.Petri";

// Build a Command that never flashes a console window.
//
// The release build is a GUI-subsystem program on Windows, and a GUI program
// that spawns a console program gets a fresh console window for it. Petri
// asks docker for container state every second, so without this flag the
// screen would strobe.
pub fn command(program:&str) -> Command {
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW:u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

// open a folder (or reveal a file) in the system file manager
pub fn reveal(path:&Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        if path.is_file() {
            // explorer takes /select,<path> as a single argument
            let mut select = std::ffi::OsString::from("/select,");
            select.push(path.as_os_str());
            command("explorer").arg(select).spawn()?;
        } else {
            command("explorer").arg(path).spawn()?;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if path.is_file() {
            command("open").arg("-R").arg(path).spawn()?;
        } else {
            command("open").arg(path).spawn()?;
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // xdg-open has no "select this file", so open the folder holding it
        let target = if path.is_file() { path.parent().unwrap_or(path) } else { path };
        command("xdg-open").arg(target).spawn()?;
    }
    Ok(())
}

// Tell Windows which taskbar button this process belongs to. Without it,
// a window launched from a pinned shortcut can show up as a second button.
pub fn set_app_user_model_id() {
    #[cfg(windows)]
    {
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn SetCurrentProcessExplicitAppUserModelID(app_id:*const u16) -> i32;
        }
        let wide:Vec<u16> = APP_ID.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: wide is a NUL-terminated UTF-16 string that outlives the call
        unsafe {
            SetCurrentProcessExplicitAppUserModelID(wide.as_ptr());
        }
    }
}

// The release build on Windows has no console of its own. When it is started
// from a terminal to run a command-line subcommand, borrow the terminal's
// console so the output is visible. Does nothing elsewhere.
pub fn attach_parent_console() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn AttachConsole(process_id:u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS:u32 = u32::MAX;
        // SAFETY: plain Win32 call with no pointers; failure just means there
        // was no parent console, and output goes nowhere as before
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}
