// Safe extraction.
//
// Only runs on a file whose report is not Dangerous, and re-checks everything
// as it goes anyway - the report could be stale, and an extractor must never
// trust that someone checked first:
//
//   - every entry name goes through names::safe_relative_path; unsafe names
//     are skipped, never "repaired"
//   - links, devices and encrypted entries are skipped
//   - every byte written counts against the same budget the inspector uses,
//     and an entry that decompresses past its declared size stops extraction
//   - files are created with create_new into a brand-new folder, so nothing
//     that already exists is ever overwritten
//   - nothing gets an executable bit, whatever the archive asked for
//   - on Windows, the "downloaded from the internet" mark is copied from the
//     archive onto every extracted file, so SmartScreen still warns before
//     anything inside runs
//
// If extraction is stopped part way, the new folder is deleted.

use super::magic::FileKind;
use super::names::safe_relative_path;
use super::tar::{self,TarKind,WalkEnd};
use super::zip;
use super::{Budget,Capped,Limits,Report,human_bytes};
use flate2::read::MultiGzDecoder;
use std::fs::{self,File,OpenOptions};
use std::io::{self,BufReader,Read,Write};
use std::path::{Path,PathBuf};

#[derive(Debug)]
pub struct Outcome {
    pub folder:PathBuf,
    pub files:usize,
    pub bytes:u64,
    // entries left out, with the reason
    pub skipped:Vec<String>,
}

// a fresh folder next to nothing else: "name", then "name (2)", "name (3)"...
fn fresh_folder(parent:&Path,stem:&str) -> io::Result<PathBuf> {
    for attempt in 1..1000 {
        let name = if attempt == 1 { stem.to_string() } else { format!("{} ({})",stem,attempt) };
        let candidate = parent.join(name);
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists,"no free folder name"))
}

pub fn folder_stem(file_name:&str) -> String {
    let lower = file_name.to_ascii_lowercase();
    for suffix in [".tar.gz",".tgz",".tar",".zip",".gz"] {
        if lower.ends_with(suffix) && file_name.len() > suffix.len() {
            return file_name[..file_name.len() - suffix.len()].to_string();
        }
    }
    format!("{} (extracted)",file_name)
}

struct Writer<'a> {
    root:&'a Path,
    budget:Budget,
    limits:&'a Limits,
    zone:Option<Vec<u8>>,
    outcome:Outcome,
}

impl Writer<'_> {
    fn directory(&mut self,name:&str) -> io::Result<()> {
        match safe_relative_path(name) {
            Some(relative) => fs::create_dir_all(self.root.join(relative)),
            None => {
                self.outcome.skipped.push(format!("{} (unsafe name)",name));
                Ok(())
            }
        }
    }

    // write one file. `declared` is the size the archive claims, if it claims
    // one; going past it is treated as an attack, not a rounding error.
    fn file(&mut self,name:&str,declared:Option<u64>,data:&mut dyn Read) -> io::Result<()> {
        let Some(relative) = safe_relative_path(name) else {
            self.outcome.skipped.push(format!("{} (unsafe name)",name));
            return Ok(());
        };
        let target = self.root.join(&relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // the target must still be inside the root once the OS has resolved it
        let parent = target.parent().unwrap_or(self.root).canonicalize()?;
        if !parent.starts_with(self.root.canonicalize()?) {
            self.outcome.skipped.push(format!("{} (resolves outside the folder)",name));
            return Ok(());
        }

        let mut file = OpenOptions::new().write(true).create_new(true).open(&target)?;
        let limit = match declared {
            Some(size) => size.min(self.budget.remaining),
            None => self.budget.remaining,
        };
        let mut capped = Capped::new(data,limit);
        let written = io::copy(&mut capped,&mut file)?;
        file.flush()?;
        if capped.hit_limit {
            return Err(io::Error::other(match declared {
                Some(size) if size < self.budget.remaining => format!(
                    "{} decompresses to more than the {} it claims - stopped",
                    name,
                    human_bytes(size),
                ),
                _ => format!("the archive expands past the {} safety limit - stopped",human_bytes(self.limits.max_total_bytes)),
            }));
        }
        self.budget.remaining -= written;
        self.outcome.bytes += written;
        self.outcome.files += 1;
        if let Some(zone) = &self.zone {
            mark_downloaded(&target,zone);
        }
        Ok(())
    }
}

pub fn extract(report:&Report,parent:&Path,limits:&Limits) -> Result<Outcome,String> {
    if !report.kind.is_extractable() {
        return Err(format!("Petri cannot extract {} files",report.kind.label()));
    }
    if !report.can_extract() {
        return Err("this file was judged dangerous, so Petri will not extract it".into());
    }

    let folder = fresh_folder(parent,&folder_stem(&report.file_name))
        .map_err(|e| format!("could not create the destination folder: {}",e))?;

    let mut writer = Writer {
        root: &folder,
        budget: Budget::new(limits.max_total_bytes),
        limits,
        zone: read_zone_identifier(&report.path),
        outcome: Outcome { folder: folder.clone(), files: 0, bytes: 0, skipped: Vec::new() },
    };

    let result = match report.kind {
        FileKind::Zip => extract_zip(&report.path,&mut writer),
        FileKind::Tar => File::open(&report.path)
            .and_then(|file| extract_tar(&mut BufReader::new(file),&mut writer)),
        FileKind::Gzip => extract_gzip(&report.path,&report.file_name,&mut writer),
        _ => unreachable!("checked by is_extractable"),
    };

    match result {
        Ok(()) => Ok(writer.outcome),
        Err(error) => {
            // half an extraction is worse than none - take it all back
            let _ = fs::remove_dir_all(&folder);
            Err(error.to_string())
        }
    }
}

fn extract_zip(path:&Path,writer:&mut Writer) -> io::Result<()> {
    let mut reader = BufReader::new(File::open(path)?);
    let directory = zip::read_directory(&mut reader,writer.limits.max_entries)?;
    if directory.truncated {
        return Err(io::Error::other("too many entries"));
    }
    for entry in &directory.entries {
        if entry.is_directory() {
            writer.directory(&entry.name)?;
            continue;
        }
        if entry.is_symlink() {
            writer.outcome.skipped.push(format!("{} (link)",entry.name));
            continue;
        }
        if entry.is_encrypted() {
            writer.outcome.skipped.push(format!("{} (password protected)",entry.name));
            continue;
        }
        let mut stream = match zip::open_entry(&mut reader,entry) {
            Ok(stream) => stream,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                writer.outcome.skipped.push(format!("{} ({})",entry.name,error));
                continue;
            }
            Err(error) => return Err(error),
        };
        writer.file(&entry.name,Some(entry.uncompressed),&mut stream)?;
    }
    Ok(())
}

fn extract_tar(reader:&mut dyn Read,writer:&mut Writer) -> io::Result<()> {
    let max_entries = writer.limits.max_entries;
    let end = tar::walk(reader,max_entries,|entry,data| match entry.kind {
        TarKind::Directory => writer.directory(&entry.name),
        TarKind::File => writer.file(&entry.name,Some(entry.size),data),
        TarKind::Symlink | TarKind::Hardlink => {
            writer.outcome.skipped.push(format!("{} (link)",entry.name));
            Ok(())
        }
        _ => {
            writer.outcome.skipped.push(format!("{} (special file)",entry.name));
            Ok(())
        }
    })?;
    match end {
        WalkEnd::Finished => Ok(()),
        WalkEnd::TooManyEntries => Err(io::Error::other("too many entries")),
        WalkEnd::Damaged(why) => Err(io::Error::other(format!("damaged archive: {}",why))),
    }
}

fn extract_gzip(path:&Path,file_name:&str,writer:&mut Writer) -> io::Result<()> {
    let file = BufReader::new(File::open(path)?);
    let mut stream = MultiGzDecoder::new(file);
    let mut head = Vec::new();
    (&mut stream).take(512).read_to_end(&mut head)?;
    let is_tar = head.len() >= 262 && &head[257..262] == b"ustar";
    let mut whole = io::Cursor::new(head).chain(stream);
    if is_tar {
        extract_tar(&mut whole,writer)
    } else {
        let inner = file_name
            .strip_suffix(".gz")
            .or_else(|| file_name.strip_suffix(".GZ"))
            .unwrap_or(file_name);
        // gzip stores no trustworthy size, so the budget is the only cap
        writer.file(inner,None,&mut whole)
    }
}

// ------------------------------------------------------------ mark of the web

// Windows records where a download came from in a hidden "Zone.Identifier"
// stream on the file. Copying it onto extracted files is what keeps the
// "this came from the internet" warning in place for anything inside.
#[cfg(windows)]
pub(crate) fn read_zone_identifier(path:&Path) -> Option<Vec<u8>> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    fs::read(PathBuf::from(stream)).ok()
}

#[cfg(windows)]
pub(crate) fn mark_downloaded(path:&Path,zone:&[u8]) {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let _ = fs::write(PathBuf::from(stream),zone);
}

#[cfg(not(windows))]
pub(crate) fn read_zone_identifier(_path:&Path) -> Option<Vec<u8>> {
    None
}

#[cfg(not(windows))]
pub(crate) fn mark_downloaded(_path:&Path,_zone:&[u8]) {}
