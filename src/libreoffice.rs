// Finds LibreOffice, and uses it for two jobs:
//
//   - opening documents when no other program is set up for them
//   - converting old formats (.doc, .xls, .ppt) and flat .fodt files into ones
//     Petri can take macros out of

use crate::platform::{self,DefaultApp};
use std::io;
use std::path::{Path,PathBuf};
use std::process::{Command,Stdio};
use std::time::{Duration,Instant};

const CONVERT_TIMEOUT:Duration = Duration::from_secs(120);

const DOCUMENTS:&[&str] = &[
    "doc","docx","docm","dot","dotx","dotm","rtf","odt","ott","fodt",
    "xls","xlsx","xlsm","xlsb","xlt","xltx","xltm","csv","ods","ots","fods",
    "ppt","pptx","pptm","pps","ppsx","ppsm","pot","potx","potm","odp","otp","fodp",
];

#[derive(Debug,Clone)]
pub struct LibreOffice {
    program:String,
    // for Flatpak, which starts apps through its own command
    first_args:Vec<String>,
}

impl LibreOffice {
    fn command(&self) -> Command {
        let mut command = platform::command(&self.program);
        command.args(&self.first_args);
        command
    }

    pub fn location(&self) -> String {
        [std::slice::from_ref(&self.program),&self.first_args].concat().join(" ")
    }
}

pub fn find() -> Option<LibreOffice> {
    let at = |path:PathBuf| path.is_file().then(|| LibreOffice { program: path.to_string_lossy().into_owned(), first_args: Vec::new() });

    if cfg!(windows) {
        return ["ProgramFiles","ProgramFiles(x86)"]
            .iter()
            .filter_map(std::env::var_os)
            .find_map(|folder| at(PathBuf::from(folder).join("LibreOffice").join("program").join("soffice.exe")));
    }
    if cfg!(target_os = "macos") {
        return at(PathBuf::from("/Applications/LibreOffice.app/Contents/MacOS/soffice"));
    }

    let on_path = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).flat_map(|folder| [folder.join("soffice"),folder.join("libreoffice")]).find_map(at)
    });
    // the downloads from libreoffice.org install to /opt/libreoffice24.8 and so on
    let in_opt = || {
        let folders = std::fs::read_dir("/opt").ok()?;
        folders.flatten().map(|f| f.path()).filter(|p| p.to_string_lossy().contains("libreoffice")).find_map(|p| at(p.join("program/soffice")))
    };
    let flatpak = || {
        const ID:&str = "org.libreoffice.LibreOffice";
        let installed = platform::command("flatpak").args(["info",ID]).output().is_ok_and(|o| o.status.success());
        installed.then(|| LibreOffice { program: "flatpak".into(), first_args: vec!["run".into(),ID.into()] })
    };
    on_path.or_else(in_opt).or_else(flatpak)
}

fn extension(path:&Path) -> String {
    path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

// Open a file with the program the system uses for it. If there is none, or it
// is Petri itself (which would open Petri again, forever), use LibreOffice.
pub fn open(path:&Path) -> io::Result<()> {
    let default = platform::default_app(path);
    let mut failure = None;
    if default == DefaultApp::Other {
        match platform::open(path) {
            Ok(()) => return Ok(()),
            Err(error) => failure = Some(error),
        }
    }
    if DOCUMENTS.contains(&extension(path).as_str()) {
        if let Some(office) = find() {
            office.command().arg(std::path::absolute(path)?).spawn()?;
            return Ok(());
        }
        return Err(io::Error::other("no program is set up to open it. Install LibreOffice (free, from libreoffice.org) and try again"));
    }
    if let Some(error) = failure {
        return Err(error);
    }
    if platform::choose_app(path)? {
        return Ok(());
    }
    Err(io::Error::other(match default {
        DefaultApp::Petri => "Petri is set as the default app for this kind of file. Choose another program as the default, then try again",
        _ => "no program is set up to open this kind of file",
    }))
}

// what an old format turns into
pub fn modern(extension:&str) -> Option<&'static str> {
    Some(match extension {
        "doc" | "dot" => "docx",
        "xls" | "xlt" => "xlsx",
        "ppt" | "pps" | "pot" => "pptx",
        "fodt" => "odt",
        "fods" => "ods",
        "fodp" => "odp",
        _ => return None,
    })
}

// Convert to `to` and return the new file's bytes.
//
// LibreOffice runs without a window and with a brand-new profile, so its
// settings are the defaults: macros in files like these do not run, whatever
// the user has chosen for themselves. It also keeps clear of a LibreOffice
// that is already open.
pub fn convert(file:&Path,to:&str) -> Result<Vec<u8>,String> {
    let office = find().ok_or("Petri needs LibreOffice to take macros out of this kind of file. Install it (free, from libreoffice.org) and try again")?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let folder = std::path::absolute(crate::paths::data_dir().join("converting").join(format!("{}-{}",std::process::id(),stamp)))
        .map_err(|e| e.to_string())?;
    let result = convert_in(&office,file,to,&folder);
    let _ = std::fs::remove_dir_all(&folder);
    result
}

fn convert_in(office:&LibreOffice,file:&Path,to:&str,folder:&Path) -> Result<Vec<u8>,String> {
    let failed = |e:io::Error| format!("LibreOffice could not convert it: {}",e);
    std::fs::create_dir_all(folder).map_err(failed)?;
    // a plain name, so nothing about the original name matters
    let input = folder.join(format!("input.{}",extension(file)));
    std::fs::copy(file,&input).map_err(failed)?;

    let mut profile = folder.join("profile").to_string_lossy().replace('\\',"/").replace('%',"%25").replace(' ',"%20");
    if !profile.starts_with('/') {
        profile.insert(0,'/');
    }
    let mut child = office
        .command()
        .arg(format!("-env:UserInstallation=file://{}",profile))
        .args(["--headless","--norestore","--convert-to",to,"--outdir"])
        .arg(folder)
        .arg(&input)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(failed)?;
    let started = Instant::now();
    while child.try_wait().map_err(failed)?.is_none() {
        if started.elapsed() > CONVERT_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            return Err("LibreOffice took too long to convert it".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::fs::read(folder.join(format!("input.{}",to))).map_err(|_| "LibreOffice could not convert it. The file may be damaged or have a password".into())
}
