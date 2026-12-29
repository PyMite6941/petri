// Puts Petri in Windows Explorer's "Open with" list and right-click menu.
//
// The installer (packaging/windows/Petri.wxs) writes the same entries. This is
// for people running the portable petri.exe, through `petri --register`.
// Everything goes under HKEY_CURRENT_USER, so no administrator is needed.
//
// Petri only offers itself. It never takes over as the default app.

// kinds of file the "Open with" list should suggest Petri for. Programs and
// batch files have no "Open with" in Windows, so they use the right-click
// entry, which is on every file.
pub const EXTENSIONS:&[&str] = &[
    "doc","docx","docm","dot","dotx","dotm",
    "xls","xlsx","xlsm","xlsb","xltx","xltm",
    "ppt","pptx","pptm","pps","ppsx","ppsm","potx","potm",
    "odt","ods","odp","rtf","pdf",
    "ps1","vbs","js","wsf","hta","py","sh","jar",
    "zip","7z","rar","gz","tar","tgz",
];

const CLASSES:&str = r"HKCU\Software\Classes";
const PROG_ID:&str = "PyMite6941.Petri.File";

pub struct Entry {
    pub key:String,
    // empty for the key's default value
    pub name:String,
    pub value:String,
}

pub fn entries(exe:&str) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut add = |key:String,name:&str,value:String| entries.push(Entry { key, name: name.into(), value });
    let launch = format!("\"{}\" --launch \"%1\"",exe);
    let icon = format!("{},0",exe);

    // the app itself, as shown in the list
    let app = format!(r"{}\Applications\petri.exe",CLASSES);
    add(app.clone(),"FriendlyAppName","Petri".into());
    add(format!(r"{}\DefaultIcon",app),"",icon.clone());
    add(format!(r"{}\shell\open\command",app),"",launch.clone());

    // what a file is opened with once Petri is picked
    let file = format!(r"{}\{}",CLASSES,PROG_ID);
    add(file.clone(),"","File opened with Petri".into());
    add(format!(r"{}\DefaultIcon",file),"",icon.clone());
    add(format!(r"{}\shell\open\command",file),"",launch.clone());

    for extension in EXTENSIONS {
        add(format!(r"{}\SupportedTypes",app),&format!(".{}",extension),String::new());
        add(format!(r"{}\.{}\OpenWithProgids",CLASSES,extension),PROG_ID,String::new());
    }

    // right-click, on every file
    for (id,label,command) in [
        ("PetriLaunch","Launch with Petri",launch),
        ("PetriInspect","Inspect with Petri",format!("\"{}\" --open \"%1\"",exe)),
    ] {
        let verb = format!(r"{}\*\shell\{}",CLASSES,id);
        add(verb.clone(),"",label.into());
        add(verb.clone(),"Icon",icon.clone());
        add(format!(r"{}\command",verb),"",command);
    }
    entries
}

#[cfg(windows)]
fn reg(args:&[&str]) -> Result<(),String> {
    let output = crate::platform::command("reg").args(args).output().map_err(|e| e.to_string())?;
    if output.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&output.stderr).trim().to_string()) }
}

#[cfg(windows)]
pub fn register() -> Result<(),String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    for entry in entries(&exe.to_string_lossy()) {
        let mut args = vec!["add",entry.key.as_str()];
        if entry.name.is_empty() { args.push("/ve") } else { args.extend(["/v",entry.name.as_str()]) }
        args.extend(["/t","REG_SZ","/d",entry.value.as_str(),"/f"]);
        reg(&args)?;
    }
    Ok(())
}

// Takes out Petri's own keys, and only Petri's value from the lists it shares
// with other programs. An entry that is already gone is fine.
#[cfg(windows)]
pub fn unregister() -> Result<(),String> {
    for key in [
        format!(r"{}\Applications\petri.exe",CLASSES),
        format!(r"{}\{}",CLASSES,PROG_ID),
        format!(r"{}\*\shell\PetriLaunch",CLASSES),
        format!(r"{}\*\shell\PetriInspect",CLASSES),
    ] {
        let _ = reg(&["delete",&key,"/f"]);
    }
    for extension in EXTENSIONS {
        let _ = reg(&["delete",&format!(r"{}\.{}\OpenWithProgids",CLASSES,extension),"/v",PROG_ID,"/f"]);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn register() -> Result<(),String> {
    Err("this is for Windows. On Linux, run packaging/linux/install.sh instead.".into())
}

#[cfg(not(windows))]
pub fn unregister() -> Result<(),String> {
    Err("this is for Windows. On Linux, run packaging/linux/uninstall.sh instead.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    // two places write these entries, so make sure they agree
    #[test]
    fn the_installer_registers_the_same_things() {
        let installer = include_str!("../packaging/windows/Petri.wxs");
        for extension in EXTENSIONS {
            assert!(installer.contains(&format!("\".{}\"",extension)),".{} missing: SupportedTypes",extension);
            assert!(installer.contains(&format!(r"Software\Classes\.{}\OpenWithProgids",extension)),".{} missing: OpenWithProgids",extension);
        }
        for text in [PROG_ID,r"Applications\petri.exe","PetriLaunch","PetriInspect"] {
            assert!(installer.contains(text),"{} missing",text);
        }
    }
}
