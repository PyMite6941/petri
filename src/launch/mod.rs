// Opening a file with parts of it switched off.
//
// Petri cannot reach into Word and flip its macro setting, and a setting could
// be flipped back anyway. What it can do is make sure there is nothing left to
// run: it writes a copy of the document with the blocked parts taken out, and
// opens the copy. The original is never changed.
//
//   1. inspect the file again, in case it changed since the report
//   2. `plan` compares what was found with what the user allows
//   3. if something has to go, write the safe copy
//   4. inspect the *copy*, and only open it if the blocked parts are gone
//
// Step 4 is what makes this trustworthy. The code that removes things does not
// get to say it worked; the inspector does. If anything is left, the copy is
// deleted and nothing opens.
//
// Programs are different. There is no way to take "uses the network" out of an
// .exe, so those go to a sandbox, where the container does the blocking.

pub mod office;
pub mod windows_sandbox;

use crate::inspect::magic::FileKind;
use crate::inspect::{Feature,Limits,Report,Source,extract,inspect_path,names,pdf};
use crate::libreoffice;
use crate::processes::monitor::Severity;
use std::fs::{self,OpenOptions};
use std::io::{self,Read,Write};
use std::path::{Path,PathBuf};

// what the user lets files do. everything not listed is blocked, so a feature
// added to Petri later starts out blocked.
#[derive(Debug,Clone,Default)]
pub struct Policy {
    pub allowed:Vec<Feature>,
}

impl Policy {
    pub fn new(allowed:&[Feature]) -> Self {
        Self { allowed: allowed.to_vec() }
    }

    pub fn blocks(&self,feature:Feature) -> bool {
        !self.allowed.contains(&feature)
    }

    pub fn set(&mut self,feature:Feature,allow:bool) {
        self.allowed.retain(|f| *f != feature);
        if allow {
            self.allowed.push(feature);
        }
    }
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Plan {
    // nothing to block: open the file itself
    Open,
    // open a copy with these taken out
    SafeCopy(Vec<Feature>),
    // a program - run it in a sandbox, or directly if the user insists
    Program,
    Refuse(String),
}

pub fn is_program(report:&Report) -> bool {
    report.kind.is_executable() || names::is_executable_name(&report.file_name)
}

// Scripts always run in a sandbox. Unlike an installed program, a script has no
// signature or known publisher to go by.
pub fn is_script(report:&Report) -> bool {
    report.kind == FileKind::Script || names::is_script_name(&report.file_name)
}

pub fn plan(report:&Report,policy:&Policy) -> Plan {
    // a dangerous finding with no off switch cannot be made safe. one that has
    // a switch is either about to be removed, or was allowed on purpose.
    let unfixable = report.findings.iter().find(|f| f.severity == Severity::Critical && f.feature.is_none());
    if let Some(finding) = unfixable {
        return Plan::Refuse(format!("{} - Petri has no way to make that safe",finding.title));
    }
    if is_program(report) {
        return Plan::Program;
    }
    // The program that opens a document goes by its name and is forgiving about
    // its contents. If Petri does not recognise the contents, it has not
    // checked what that program is about to read.
    let extension = names::extension(&report.file_name).unwrap_or_default();
    let recognised = match extension.as_str() {
        "pdf" => report.kind == FileKind::Pdf,
        "docx" | "docm" | "dotx" | "dotm" | "xlsx" | "xlsm" | "xlsb" | "xltx" | "xltm" | "pptx" | "pptm" | "ppsx"
        | "ppsm" | "potx" | "potm" | "odt" | "ott" | "ods" | "ots" | "odp" | "otp" => matches!(report.kind,FileKind::Zip | FileKind::Ole),
        "doc" | "dot" | "rtf" => matches!(report.kind,FileKind::Ole | FileKind::Rtf | FileKind::Zip),
        "xls" | "xlt" | "ppt" | "pps" | "pot" => matches!(report.kind,FileKind::Ole | FileKind::Zip),
        _ => true,
    };
    if !recognised {
        return Plan::Refuse(format!("This is named .{} but its contents are {}, so Petri cannot check it",extension,report.kind.label()));
    }
    let blocked:Vec<Feature> = report.features().into_iter().filter(|f| policy.blocks(*f)).collect();
    if blocked.is_empty() { Plan::Open } else { Plan::SafeCopy(blocked) }
}

// a file that is ready to be opened
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Ready {
    pub path:PathBuf,
    // what was taken out. empty means `path` is the original.
    pub removed:Vec<Feature>,
}

// Everything short of opening it. `report` is what the user was shown.
pub fn prepare(report:&Report,policy:&Policy,limits:&Limits) -> Result<Ready,String> {
    let current = inspect_path(&report.path,limits,Source::Launch).map_err(|e| format!("could not read the file: {}",e))?;
    if current.sha256 != report.sha256 {
        return Err("the file changed after Petri checked it. Check it again first.".into());
    }
    // the file is the one in the report, which also has the antivirus result
    match plan(report,policy) {
        Plan::Open => Ok(Ready { path: current.path, removed: Vec::new() }),
        Plan::SafeCopy(blocked) => {
            let path = safe_copy(&current,&blocked,policy,limits)?;
            Ok(Ready { path, removed: blocked })
        }
        Plan::Program => Err("this is a program, so there is nothing to switch off inside it. Run it in a sandbox.".into()),
        Plan::Refuse(why) => Err(why),
    }
}

// For a program the user chose to run without a sandbox.
pub fn prepare_program(report:&Report,limits:&Limits) -> Result<PathBuf,String> {
    let current = inspect_path(&report.path,limits,Source::Launch).map_err(|e| format!("could not read the file: {}",e))?;
    if current.sha256 != report.sha256 {
        return Err("the file changed after Petri checked it. Check it again first.".into());
    }
    match plan(report,&Policy::default()) {
        Plan::Program if is_script(report) => Err("scripts only run in a sandbox".into()),
        Plan::Program => Ok(current.path),
        Plan::Refuse(why) => Err(why),
        _ => Err("this is not a program".into()),
    }
}

// Set up a throwaway Windows for a program or script. The result is a .wsb
// file; starting it starts the sandbox.
pub fn prepare_windows_sandbox(report:&Report,network:bool,limits:&Limits) -> Result<PathBuf,String> {
    let current = inspect_path(&report.path,limits,Source::Launch).map_err(|e| format!("could not read the file: {}",e))?;
    if current.sha256 != report.sha256 {
        return Err("the file changed after Petri checked it. Check it again first.".into());
    }
    match plan(report,&Policy::default()) {
        Plan::Program => windows_sandbox::prepare(&report.path,network,&crate::paths::data_dir().join("windows-sandbox")),
        Plan::Refuse(why) => Err(why),
        _ => Err("this is not a program".into()),
    }
}

fn safe_copy(report:&Report,blocked:&[Feature],policy:&Policy,limits:&Limits) -> Result<PathBuf,String> {
    let (bytes,extension) = match report.kind {
        FileKind::Zip => office::without(&report.path,blocked,limits)?,
        FileKind::Pdf => {
            let mut bytes = Vec::new();
            fs::File::open(&report.path)
                .and_then(|file| file.take(pdf::SCAN_LIMIT + 1).read_to_end(&mut bytes))
                .map_err(|e| e.to_string())?;
            if bytes.len() as u64 > pdf::SCAN_LIMIT {
                return Err("this PDF is too large for Petri to make a safe copy of".into());
            }
            pdf::disarm(&mut bytes,blocked);
            (bytes,None)
        }
        FileKind::Rtf => (libreoffice::convert(&report.path,"docx")?,Some("docx")),
        FileKind::Ole | FileKind::Text | FileKind::Unknown => {
            let old = names::extension(&report.file_name).unwrap_or_default();
            let new = libreoffice::modern(&old).ok_or_else(|| format!("Petri does not know how to take macros out of .{} files",old))?;
            (libreoffice::convert(&report.path,new)?,Some(new))
        }
        _ => return Err(format!("Petri cannot make a safe copy of {} files",report.kind.label())),
    };

    let copy = write_beside(&report.path,extension,&bytes).map_err(|e| format!("could not save the safe copy: {}",e))?;
    // converting can carry some of it across, so take that out of the result
    let copy = if matches!(report.kind,FileKind::Rtf | FileKind::Text | FileKind::Unknown) {
        let cleaned = office::without(&copy,blocked,limits);
        let _ = fs::remove_file(&copy);
        write_beside(&report.path,extension,&cleaned?.0).map_err(|e| format!("could not save the safe copy: {}",e))?
    } else {
        copy
    };
    if let Err(why) = verify(&copy,policy,limits) {
        let _ = fs::remove_file(&copy);
        return Err(why);
    }
    // Office shows its own warnings for files marked as downloaded, so the
    // copy keeps the mark
    if let Some(zone) = extract::read_zone_identifier(&report.path) {
        extract::mark_downloaded(&copy,&zone);
    }
    Ok(copy)
}

fn verify(copy:&Path,policy:&Policy,limits:&Limits) -> Result<(),String> {
    let report = inspect_path(copy,limits,Source::Launch).map_err(|e| format!("could not check the safe copy: {}",e))?;
    match plan(&report,policy) {
        Plan::Open => Ok(()),
        Plan::SafeCopy(left) => {
            let left:Vec<&str> = left.iter().map(|f| f.label()).collect();
            Err(format!("Petri could not remove everything you blocked ({}), so nothing was opened",left.join(", ")))
        }
        _ => Err("the safe copy did not pass inspection, so nothing was opened".into()),
    }
}

// "report.docm" -> "report (safe copy).docx" in the same folder, never
// overwriting anything
fn write_beside(original:&Path,extension:Option<&str>,bytes:&[u8]) -> io::Result<PathBuf> {
    let stem = original.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "file".into());
    let extension = match extension {
        Some(extension) => format!(".{}",extension),
        None => original.extension().map(|e| format!(".{}",e.to_string_lossy())).unwrap_or_default(),
    };
    for attempt in 1..1000 {
        let label = if attempt == 1 { "safe copy".to_string() } else { format!("safe copy {}",attempt) };
        let target = original.with_file_name(format!("{} ({}){}",stem,label,extension));
        match OpenOptions::new().write(true).create_new(true).open(&target) {
            Ok(mut file) => {
                if let Err(error) = file.write_all(bytes) {
                    let _ = fs::remove_file(&target);
                    return Err(error);
                }
                return Ok(target);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists,"no free file name"))
}

// ----------------------------------------------------------------- programs

// how to run a program inside a container
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Recipe {
    pub image:&'static str,
    pub program:String,
    // the program is started by itself, so its copy needs the executable bit
    pub needs_executable_bit:bool,
}

// None for anything a Linux container cannot run, like a Windows .exe
pub fn recipe(report:&Report) -> Option<Recipe> {
    let mut first_line = [0u8;128];
    let read = fs::File::open(&report.path).and_then(|mut file| file.read(&mut first_line)).unwrap_or(0);
    let first_line = String::from_utf8_lossy(&first_line[..read]).lines().next().unwrap_or("").to_string();
    recipe_for(&report.file_name,report.kind,&first_line)
}

fn recipe_for(name:&str,kind:FileKind,first_line:&str) -> Option<Recipe> {
    // the sandbox splits its command like a shell does, so the name is quoted
    let quote = ['"','\''].into_iter().find(|q| !name.contains(*q))?;
    let path = format!("{0}/work/{1}{0}",quote,name);
    if kind == FileKind::LinuxProgram {
        return Some(Recipe { image: "debian:stable-slim", program: path, needs_executable_bit: true });
    }
    if matches!(kind,FileKind::WindowsProgram | FileKind::MacProgram | FileKind::Shortcut | FileKind::Ole) {
        return None;
    }
    let extension = names::extension(name).unwrap_or_default();
    let script = if kind == FileKind::Script { first_line } else { "" };
    let says = |word:&str| script.contains(word);
    let (image,runner) = match extension.as_str() {
        // PowerShell must write to its home folder. /work is the one place the
        // sandbox lets it, so that is where home goes.
        "ps1" => ("mcr.microsoft.com/powershell","env HOME=/work pwsh -File"),
        "py" => ("python:3-slim","python"),
        "js" => ("node:slim","node"),
        "rb" => ("ruby:slim","ruby"),
        "pl" => ("perl:slim","perl"),
        "jar" => ("eclipse-temurin:21-jre","java -jar"),
        "sh" | "bash" => ("debian:stable-slim","bash"),
        _ if says("python") => ("python:3-slim","python"),
        _ if says("node") => ("node:slim","node"),
        _ if says("ruby") => ("ruby:slim","ruby"),
        _ if says("perl") => ("perl:slim","perl"),
        _ if says("bash") || says("/sh") || says("env sh") => ("debian:stable-slim","bash"),
        _ => return None,
    };
    Some(Recipe { image, program: format!("{} {}",runner,path), needs_executable_bit: false })
}

#[cfg(test)]
mod tests;
