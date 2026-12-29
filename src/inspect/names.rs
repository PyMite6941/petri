// File-name tricks: names that write outside the folder they are extracted to,
// and names built to make a program look like a document.

use super::Finding;
use super::magic::{self,FileKind};
use crate::processes::monitor::Severity;
use std::collections::BTreeMap;
use std::path::{Component,Path,PathBuf};

// runs code when opened on at least one common OS
const EXECUTABLE_EXTENSIONS:&[&str] = &[
    "exe","scr","com","pif","bat","cmd","ps1","psm1","vbs","vbe","js","jse","wsf","wsh","hta",
    "msi","msp","msix","appx","appxbundle","dll","cpl","ocx","sys","jar","lnk","url","scf","reg",
    "inf","application","gadget","chm","sh","bash","zsh","command","run","appimage","deb","rpm",
    "pkg","dmg","desktop","msc","vb","ws","wsc","sct","ps1xml","jnlp","diagcab","appref-ms","search-ms",
    "xla","xlam","ppa","ppam","mdb","accdb","accde","app","py","pyw","pl","rb","xll","iqy","slk","library-ms","settingcontent-ms",
];

// programs written as text, which something else reads and carries out. they
// only ever run in a sandbox.
const SCRIPT_EXTENSIONS:&[&str] = &[
    "bat","cmd","ps1","psm1","vb","vbs","vbe","js","jse","ws","wsc","sct","wsf","wsh","hta","sh","bash","zsh",
    "command","py","pyw","pl","rb","reg","inf","desktop",
];

// a program dressed up as one of these is the classic disguise
const DOCUMENT_EXTENSIONS:&[&str] = &[
    "pdf","doc","docx","xls","xlsx","ppt","pptx","txt","rtf","csv","odt","jpg","jpeg","png","gif",
    "bmp","webp","mp3","mp4","mov","avi","mkv","wav","zip","rar","7z","html","htm","invoice",
];

// disk images mount as a drive, and files inside them historically lost the
// "downloaded from the internet" mark that makes Windows warn before running
const MOUNTABLE_EXTENSIONS:&[&str] = &["iso","img","vhd","vhdx"];

// characters that reorder or hide text. U+202E (right-to-left override) turns
// "photo_gpj.exe" into something that displays as "photo_exe.jpg".
fn is_bidi_control(c:char) -> bool {
    matches!(c,'\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

pub fn extension(name:&str) -> Option<String> {
    let base = name.rsplit(['/','\\']).next().unwrap_or(name);
    // Windows ignores dots and spaces at the end: "a.bat. " is a.bat
    let base = base.trim_end_matches(['.',' ']);
    let (stem,extension) = base.rsplit_once('.')?;
    if stem.is_empty() || extension.is_empty() {
        return None;
    }
    Some(extension.trim().to_ascii_lowercase())
}

pub fn is_executable_name(name:&str) -> bool {
    extension(name).is_some_and(|e| EXECUTABLE_EXTENSIONS.contains(&e.as_str()))
}

pub fn is_script_name(name:&str) -> bool {
    extension(name).is_some_and(|e| SCRIPT_EXTENSIONS.contains(&e.as_str()))
}

// "report.pdf.exe" -> Some(("pdf", "exe"))
fn double_extension(name:&str) -> Option<(String,String)> {
    let base = name.rsplit(['/','\\']).next().unwrap_or(name).to_ascii_lowercase();
    let mut parts = base.rsplit('.');
    let last = parts.next()?.trim().to_string();
    let previous = parts.next()?.trim().to_string();
    // there must still be a real stem in front of both extensions
    parts.next()?;
    if EXECUTABLE_EXTENSIONS.contains(&last.as_str()) && DOCUMENT_EXTENSIONS.contains(&previous.as_str()) {
        Some((previous,last))
    } else {
        None
    }
}

// a long run of spaces pushes the real extension off the edge of a file list
fn has_padding_before_extension(name:&str) -> bool {
    match name.rsplit_once('.') {
        Some((stem,_)) => stem.ends_with("     ") || stem.contains("\u{3000}\u{3000}"),
        None => false,
    }
}

// --------------------------------------------------------------- the download

pub fn check_download_name(name:&str,kind:FileKind) -> Vec<Finding> {
    let mut findings = Vec::new();
    let extension = extension(name);

    if name.chars().any(is_bidi_control) {
        findings.push(Finding::new(
            Severity::Critical,
            "Hidden characters reverse the file name",
            "The name contains invisible text-direction characters. They make the end of the name display backwards, so a program can look like a .pdf or .jpg.",
        ));
    }

    if let Some((looks_like,really)) = double_extension(name) {
        findings.push(Finding::new(
            Severity::Critical,
            format!("A .{} program disguised as a .{}",really,looks_like),
            "Windows hides known extensions by default, so this shows up looking like a document. It is a program and will run when opened.",
        ));
    } else if has_padding_before_extension(name) {
        findings.push(Finding::new(
            Severity::Warning,
            "Real extension pushed out of view",
            "There is a long run of spaces before the extension, which hides it in most file lists.",
        ));
    }

    // compare the name's promise with the bytes
    if let Some(extension) = &extension {
        if let Some(expected) = magic::expected_kind(extension) {
            if kind != FileKind::Unknown && !expected.contains(&kind) {
                let disguised_program = kind.is_executable()
                    && expected.iter().any(|k| magic::is_harmless_looking(*k));
                if disguised_program {
                    findings.push(Finding::new(
                        Severity::Critical,
                        format!("Named .{} but actually a {}",extension,kind.label()),
                        "The name says one thing and the contents say another. Programs disguised as documents or images are a standard way to get someone to run malware.",
                    ));
                } else if kind != FileKind::Text {
                    findings.push(Finding::new(
                        Severity::Warning,
                        format!("Named .{} but the contents are {}",extension,kind.label()),
                        "The extension does not match what the file contains. Sometimes that is a sloppy download, sometimes it is meant to mislead.",
                    ));
                }
            }
        }

        if MOUNTABLE_EXTENSIONS.contains(&extension.as_str()) {
            findings.push(Finding::new(
                Severity::Warning,
                "Disk image",
                "Opening this mounts it as a drive. Disk images are a popular way to deliver malware because the files inside can skip the \"downloaded from the internet\" warning.",
            ));
        }
    }

    let named_executable = extension.as_deref().is_some_and(|e| EXECUTABLE_EXTENSIONS.contains(&e));
    let already_flagged = findings.iter().any(|f| f.severity == Severity::Critical);
    if (named_executable || kind.is_executable()) && !already_flagged {
        findings.push(Finding::new(
            Severity::Warning,
            "This is a program",
            "Opening it runs code on your computer with your permissions. Only run it if you trust where it came from - otherwise run it inside a sandbox.",
        ));
    }

    findings
}

// ------------------------------------------------------------ archive entries

#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum EntryIssue {
    Traversal,
    Absolute,
    BidiControl,
    DisguisedProgram,
    ReservedName,
    ControlCharacter,
    Duplicate,
}

impl EntryIssue {
    fn finding(&self) -> (Severity,&'static str,&'static str) {
        match self {
            EntryIssue::Traversal => (
                Severity::Critical,
                "Path traversal (zip slip)",
                "An entry's name climbs out of the extraction folder with \"..\". Extracting it with a careless tool overwrites files elsewhere on your system - a startup script, for example.",
            ),
            EntryIssue::Absolute => (
                Severity::Critical,
                "Entry with an absolute path",
                "An entry names a location from the root of the drive rather than inside the archive, so extracting it can write anywhere.",
            ),
            EntryIssue::BidiControl => (
                Severity::Critical,
                "Entry name uses hidden reversing characters",
                "Invisible text-direction characters make an entry's extension display backwards, so a program can pass for a document.",
            ),
            EntryIssue::DisguisedProgram => (
                Severity::Critical,
                "Program disguised as a document inside the archive",
                "An entry ends in a document-looking extension followed by a program extension, e.g. invoice.pdf.exe.",
            ),
            EntryIssue::ReservedName => (
                Severity::Warning,
                "Entry uses a reserved Windows device name",
                "Names like CON, NUL or COM1 are devices on Windows. Extracting them misbehaves, and that is sometimes the point.",
            ),
            EntryIssue::ControlCharacter => (
                Severity::Warning,
                "Entry name contains control characters",
                "Control characters in names can confuse tools and hide what an entry really is.",
            ),
            EntryIssue::Duplicate => (
                Severity::Warning,
                "Two entries with the same name",
                "Different tools pick different copies when names collide, so what you inspect may not be what gets extracted.",
            ),
        }
    }
}

fn is_reserved_windows_name(component:&str) -> bool {
    let stem = component.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    matches!(stem.as_str(),"CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0')
}

pub fn check_entry_name(name:&str) -> Vec<EntryIssue> {
    let mut issues = Vec::new();
    let normalised = name.replace('\\',"/");

    if normalised.starts_with('/')
        || normalised.starts_with("//")
        || normalised.as_bytes().get(1) == Some(&b':')
    {
        issues.push(EntryIssue::Absolute);
    }
    if normalised.split('/').any(|part| part == "..") {
        issues.push(EntryIssue::Traversal);
    }
    if name.chars().any(is_bidi_control) {
        issues.push(EntryIssue::BidiControl);
    }
    if double_extension(name).is_some() {
        issues.push(EntryIssue::DisguisedProgram);
    }
    if normalised.split('/').any(is_reserved_windows_name) {
        issues.push(EntryIssue::ReservedName);
    }
    if name.chars().any(|c| c.is_control()) {
        issues.push(EntryIssue::ControlCharacter);
    }
    issues
}

// Collects entry issues across a whole archive and turns them into one finding
// per kind, with a count and an example. Ten thousand traversal entries are
// one problem, not ten thousand.
#[derive(Default)]
pub struct Tally {
    seen:BTreeMap<EntryIssue,(usize,String)>,
    names:std::collections::HashSet<String>,
}

impl Tally {
    pub fn record(&mut self,name:&str,prefix:&str) {
        let location = format!("{}{}",prefix,name);
        for issue in check_entry_name(name) {
            let slot = self.seen.entry(issue).or_insert((0,location.clone()));
            slot.0 += 1;
        }
        // case-insensitive, because the extraction target may be
        let key = name.replace('\\',"/").to_lowercase();
        if !key.ends_with('/') && !self.names.insert(key) {
            let slot = self.seen.entry(EntryIssue::Duplicate).or_insert((0,location));
            slot.0 += 1;
        }
    }

    pub fn into_findings(self) -> Vec<Finding> {
        self.seen
            .into_iter()
            .map(|(issue,(count,example))| {
                let (severity,title,detail) = issue.finding();
                let title = if count > 1 { format!("{} ({} entries)",title,count) } else { title.to_string() };
                Finding::new(severity,title,detail).at(example)
            })
            .collect()
    }
}

// The path an entry may be extracted to, relative to the destination - or None
// if the name is unsafe in any way. Unsafe names are refused, not repaired:
// guessing what a hostile name "meant" is how sanitisers get bypassed.
pub fn safe_relative_path(name:&str) -> Option<PathBuf> {
    if !check_entry_name(name).iter().all(|i| matches!(i,EntryIssue::Duplicate)) {
        return None;
    }
    let mut path = PathBuf::new();
    for part in name.split(['/','\\']) {
        match part {
            "" | "." => continue,
            // on Windows "name:stream" writes a hidden alternate data stream,
            // and a trailing dot or space is silently stripped - either way the
            // file on disk is not the one the name described
            part if part.contains(':') || part.ends_with('.') || part.ends_with(' ') => return None,
            part => path.push(part),
        }
    }
    // belt and braces: whatever the string said, only plain names may remain
    if path.as_os_str().is_empty()
        || !Path::new(&path).components().all(|c| matches!(c,Component::Normal(_)))
    {
        return None;
    }
    Some(path)
}
