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
    #[cfg(not(windows))]
    let command = Command::new(program);
    #[cfg(windows)]
    let mut command = Command::new(find_program(program));
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW:u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

// Windows looks for a program beside petri.exe before anywhere else. With the
// portable petri.exe in Downloads, a downloaded "docker.exe" would be run
// instead of Docker. So look only in PATH, and never in Petri's own folder.
#[cfg(windows)]
fn find_program(program:&str) -> std::path::PathBuf {
    use std::path::PathBuf;
    if Path::new(program).is_absolute() {
        return PathBuf::from(program);
    }
    let own = std::env::current_exe().ok().and_then(|exe| exe.parent().map(Path::to_path_buf));
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let paths = std::env::var_os("PATH").unwrap_or_default();
    [system.join("System32"),system]
        .into_iter()
        .chain(std::env::split_paths(&paths))
        .filter(|folder| folder.is_absolute() && Some(folder) != own.as_ref())
        .map(|folder| folder.join(format!("{}.exe",program)))
        .find(|path| path.is_file())
        // an absolute path that does not exist: fails, rather than searching
        .unwrap_or_else(|| PathBuf::from(format!(r"C:\petri-could-not-find\{}.exe",program)))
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

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum DefaultApp {
    Petri,
    None,
    Other,
}

// what the system would open this file with
pub fn default_app(path:&Path) -> DefaultApp {
    #[cfg(windows)]
    {
        match associated_program(path) {
            Some(program) if program.to_lowercase().ends_with("petri.exe") => DefaultApp::Petri,
            Some(_) => DefaultApp::Other,
            None => DefaultApp::None,
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let ask = |kind:&str,value:&std::ffi::OsStr| -> Option<String> {
            let output = command("xdg-mime").args(["query",kind]).arg(value).output().ok()?;
            Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
        };
        let Ok(path) = std::path::absolute(path) else { return DefaultApp::Other };
        let default = ask("filetype",path.as_os_str()).and_then(|kind| ask("default",kind.as_ref()));
        match default.as_deref() {
            Some("") => DefaultApp::None,
            Some(app) if app.starts_with("petri") => DefaultApp::Petri,
            // no answer: let xdg-open try
            _ => DefaultApp::Other,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = path;
        DefaultApp::Other
    }
}

// Show the system's "How do you want to open this?" window. false where there
// is no such window to show.
pub fn choose_app(path:&Path) -> std::io::Result<bool> {
    #[cfg(windows)]
    shell_execute(&std::path::absolute(path)?,Some("openas"))?;
    #[cfg(not(windows))]
    let _ = path;
    Ok(cfg!(windows))
}

#[cfg(windows)]
fn associated_program(path:&Path) -> Option<String> {
    #[link(name = "shlwapi")]
    unsafe extern "system" {
        fn AssocQueryStringW(flags:u32,what:u32,association:*const u16,extra:*const u16,out:*mut u16,length:*mut u32) -> i32;
    }
    const EXECUTABLE:u32 = 2;
    // without this, Windows answers "OpenWith.exe" for unknown kinds of file
    const NO_FALLBACK:u32 = 0x200;
    let extension = format!(".{}",path.extension()?.to_string_lossy());
    let extension:Vec<u16> = extension.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = [0u16;1024];
    let mut length = out.len() as u32;
    // SAFETY: extension is NUL-terminated, and length says how big out is
    let result = unsafe {
        AssocQueryStringW(NO_FALLBACK,EXECUTABLE,extension.as_ptr(),std::ptr::null(),out.as_mut_ptr(),&mut length)
    };
    (result == 0).then(|| String::from_utf16_lossy(&out[..out.iter().position(|&c| c == 0).unwrap_or(0)]))
}

// open a file with whatever program the system uses for it, as a double-click
// would
pub fn open(path:&Path) -> std::io::Result<()> {
    // an absolute path can never be mistaken for a command-line option
    let path = std::path::absolute(path)?;
    #[cfg(windows)]
    shell_execute(&path,None)?;
    #[cfg(target_os = "macos")]
    command("open").arg(&path).spawn()?;
    #[cfg(all(unix, not(target_os = "macos")))]
    command("xdg-open").arg(&path).spawn()?;
    Ok(())
}

// Open a web address in the user's browser. The caller has already made sure
// that it is http or https, because this would start any program registered for
// any kind of link.
pub fn open_url(url:&str) -> std::io::Result<()> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(std::io::Error::other("not a web address"));
    }
    #[cfg(windows)]
    shell_execute_text(url.as_ref(),None,None)?;
    #[cfg(target_os = "macos")]
    command("open").arg(url).spawn()?;
    #[cfg(all(unix, not(target_os = "macos")))]
    command("xdg-open").arg(url).spawn()?;
    Ok(())
}

// Downloads arrive without permission to run on Linux and macOS. Only used on
// the copy inside a sandbox. Windows has no such permission.
pub fn make_executable(path:&Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path,std::fs::Permissions::from_mode(0o755))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

// start a program itself, outside any sandbox
pub fn run_program(path:&Path) -> std::io::Result<()> {
    #[cfg(any(windows,target_os = "macos"))]
    open(path)?;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let path = std::path::absolute(path)?;
        let mut command = Command::new(&path);
        if let Some(folder) = path.parent() {
            command.current_dir(folder);
        }
        command.spawn()?;
    }
    Ok(())
}

// ShellExecute is what Explorer uses, so SmartScreen and the "downloaded from
// the internet" warning still appear.
#[cfg(windows)]
fn shell_execute(path:&Path,verb:Option<&str>) -> std::io::Result<()> {
    shell_execute_text(path.as_os_str(),verb,Some(path.parent().unwrap_or(path)))
}

#[cfg(windows)]
fn shell_execute_text(target:&std::ffi::OsStr,verb:Option<&str>,folder:Option<&Path>) -> std::io::Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null,null_mut};

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            window:*mut c_void,
            verb:*const u16,
            file:*const u16,
            parameters:*const u16,
            folder:*const u16,
            show:i32,
        ) -> isize;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved:*mut c_void,mode:u32) -> i32;
    }
    const APARTMENT_THREADED_NO_DDE:u32 = 0x2 | 0x4;
    const SHOW_NORMAL:i32 = 1;

    let wide = |text:&std::ffi::OsStr| -> Vec<u16> { text.encode_wide().chain(std::iter::once(0)).collect() };
    let file = wide(target);
    let verb = verb.map(|v| wide(v.as_ref()));
    let folder = folder.map(|f| wide(f.as_os_str()));
    // SAFETY: file, verb and folder are NUL-terminated and outlive the call; the
    // other pointers may be null. CoInitializeEx is allowed to fail, which
    // means the thread was already set up.
    let result = unsafe {
        CoInitializeEx(null_mut(),APARTMENT_THREADED_NO_DDE);
        ShellExecuteW(null_mut(),verb.as_ref().map_or(null(),|v| v.as_ptr()),file.as_ptr(),null(),folder.as_ref().map_or(null(),|f| f.as_ptr()),SHOW_NORMAL)
    };
    // anything over 32 is success, for reasons that go back to 16-bit Windows
    if result > 32 {
        Ok(())
    } else {
        Err(std::io::Error::other(format!("Windows could not open it (code {})",result)))
    }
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
