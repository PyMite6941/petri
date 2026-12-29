// Windows Sandbox: a clean, throwaway Windows that Microsoft ships with the
// Pro, Enterprise and Education editions. Docker containers are Linux, so this
// is how Petri contains batch files, VBScript, and .exe programs.
//
// It is started by opening a .wsb file, a short list of what the sandbox may
// use. Closing its window erases everything that happened inside.

use crate::inspect::{Report,names};
use std::fs;
use std::path::{Path,PathBuf};

const INSIDE:&str = r"C:\Petri";

pub fn program() -> Option<PathBuf> {
    if !cfg!(windows) {
        return None;
    }
    let path = PathBuf::from(std::env::var_os("SystemRoot")?).join("System32").join("WindowsSandbox.exe");
    path.is_file().then_some(path)
}

// How Windows runs each kind of file. None for a kind that is not Windows's.
fn command_for(extension:&str) -> Option<String> {
    let file = format!(r"{}\program.{}",INSIDE,extension);
    let run = match extension {
        // /k and -NoExit keep the window open, so the output can be read
        "bat" | "cmd" => format!("cmd.exe /k {}",file),
        "ps1" => format!("powershell.exe -NoExit -ExecutionPolicy Bypass -File {}",file),
        "vbs" | "vbe" | "js" | "jse" | "wsf" | "wsh" => format!("wscript.exe {}",file),
        "hta" => format!("mshta.exe {}",file),
        "msi" => format!("msiexec.exe /i {}",file),
        "exe" | "scr" | "com" => file,
        _ => return None,
    };
    // the sandbox starts its command without a window; "start" gives it one
    Some(format!("cmd.exe /c start \"Petri\" {}",run))
}

pub fn can_run(report:&Report) -> bool {
    names::extension(&report.file_name).is_some_and(|e| command_for(&e).is_some())
}

fn configuration(folder:&Path,command:&str,network:bool) -> String {
    let escape = |text:&str| quick_xml::escape::escape(text).into_owned();
    let folder = escape(&folder.display().to_string());
    let command = escape(command);
    let network = if network { "Enable" } else { "Disable" };
    format!(
        "<Configuration>
  <Networking>{network}</Networking>
  <VGpu>Disable</VGpu>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>{folder}</HostFolder>
      <SandboxFolder>{INSIDE}</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>{command}</Command>
  </LogonCommand>
</Configuration>
"
    )
}

// Copy the file into a folder of its own and describe a sandbox that can see
// that folder and nothing else. The copy has a fixed name, so a hostile file
// name never reaches a command line.
pub fn prepare(file:&Path,network:bool,parent:&Path) -> Result<PathBuf,String> {
    let extension = names::extension(&file.to_string_lossy()).unwrap_or_default();
    let command = command_for(&extension).ok_or("Windows Sandbox cannot run this kind of file")?;
    let failed = |e:std::io::Error| format!("could not set up the sandbox folder: {}",e);
    fs::create_dir_all(parent).map_err(failed)?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let folder = parent.join(format!("run-{}",stamp));
    let shared = folder.join("files");
    fs::create_dir(&folder).map_err(failed)?;
    fs::create_dir(&shared).map_err(failed)?;
    let shared = std::path::absolute(&shared).map_err(failed)?;
    fs::copy(file,shared.join(format!("program.{}",extension))).map_err(failed)?;
    let settings = folder.join("petri.wsb");
    fs::write(&settings,configuration(&shared,&command,network)).map_err(failed)?;
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sandbox_sees_one_read_only_folder_and_no_network() {
        let parent = std::env::temp_dir().join(format!("petri-wsb-{}",std::process::id()));
        fs::create_dir_all(&parent).unwrap();
        let hostile = parent.join("a & calc & b.bat");
        fs::write(&hostile,b"echo hi").unwrap();
        let settings = prepare(&hostile,false,&parent).unwrap();
        let text = fs::read_to_string(&settings).unwrap();
        assert!(text.contains("<Networking>Disable</Networking>") && text.contains("<ReadOnly>true</ReadOnly>"));
        assert!(!text.contains("calc"),"{}",text);
        assert!(text.contains(r"cmd.exe /k C:\Petri\program.bat"));
        assert!(settings.with_file_name("files").join("program.bat").is_file());
        assert!(prepare(&hostile,true,&parent).map(|p| fs::read_to_string(p).unwrap()).unwrap().contains("<Networking>Enable"));
        assert!(prepare(Path::new("x.sh"),false,&parent).is_err());
    }
}
