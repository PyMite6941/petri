// tar and gzip.
//
// gzip compresses one stream, so a .gz bomb is just extreme compression - the
// budget catches it. tar is the interesting part: it has links, device files,
// and long-name extensions, any of which can carry a path out of the folder
// it is extracted into.

use super::magic::{self,FileKind};
use super::names::{self,Tally};
use super::{ArchiveSummary,Budget,Capped,Finding,Limits,budget_finding,depth_finding,drain,human_bytes,ratio_finding};
use crate::processes::monitor::Severity;
use flate2::read::MultiGzDecoder;
use std::io::{self,Cursor,Read};

const BLOCK:usize = 512;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum TarKind {
    File,
    Directory,
    Symlink,
    Hardlink,
    Device,
    Fifo,
    Sparse,
    Other,
}

#[derive(Debug,Clone)]
pub struct TarEntry {
    pub name:String,
    pub link:String,
    pub kind:TarKind,
    pub size:u64,
}

// how a walk ended
#[derive(Debug,PartialEq,Eq)]
pub enum WalkEnd {
    Finished,
    TooManyEntries,
    Damaged(String),
}

fn field_string(bytes:&[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

// sizes are octal text, or big-endian binary when the top bit is set (GNU)
fn parse_size(field:&[u8]) -> Option<u64> {
    if field[0] & 0x80 != 0 {
        let mut value:u64 = (field[0] & 0x7F) as u64;
        for &byte in &field[1..] {
            value = value.checked_mul(256)?.checked_add(byte as u64)?;
        }
        return Some(value);
    }
    let text = field_string(field);
    let text = text.trim_matches(|c:char| c == ' ' || c == '\0');
    if text.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(text,8).ok()
}

fn checksum_ok(header:&[u8]) -> bool {
    let stored = match parse_size(&header[148..156]) {
        Some(value) => value,
        None => return false,
    };
    let sum:u64 = header
        .iter()
        .enumerate()
        .map(|(i,&b)| if (148..156).contains(&i) { b' ' as u64 } else { b as u64 })
        .sum();
    sum == stored
}

fn read_block(reader:&mut dyn Read,block:&mut [u8;BLOCK]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < BLOCK {
        match reader.read(&mut block[filled..]) {
            Ok(0) => return if filled == 0 { Ok(false) } else { Err(io::ErrorKind::UnexpectedEof.into()) },
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn skip(reader:&mut dyn Read,count:u64) -> io::Result<()> {
    let copied = io::copy(&mut Read::take(&mut *reader,count),&mut io::sink())?;
    if copied < count { Err(io::ErrorKind::UnexpectedEof.into()) } else { Ok(()) }
}

// pax extended headers are "<length> key=value\n" records
fn pax_value(data:&[u8],key:&str) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    text.lines().find_map(|line| {
        let (_,record) = line.split_once(' ')?;
        let (k,v) = record.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}

// Walk every entry, handing each to `visit` with a reader over its data. The
// walker consumes whatever `visit` leaves unread, plus the block padding.
pub fn walk(
    reader:&mut dyn Read,
    max_entries:usize,
    mut visit:impl FnMut(&TarEntry,&mut dyn Read) -> io::Result<()>,
) -> io::Result<WalkEnd> {
    let mut header = [0u8;BLOCK];
    let mut long_name:Option<String> = None;
    let mut long_link:Option<String> = None;
    let mut count = 0usize;

    loop {
        if !read_block(reader,&mut header)? {
            return Ok(WalkEnd::Finished);
        }
        // two zero blocks end the archive; one is enough to stop reading
        if header.iter().all(|&b| b == 0) {
            return Ok(WalkEnd::Finished);
        }
        if !checksum_ok(&header) {
            return Ok(WalkEnd::Damaged("a header checksum is wrong".into()));
        }
        let size = match parse_size(&header[124..136]) {
            Some(size) => size,
            None => return Ok(WalkEnd::Damaged("a size field is unreadable".into())),
        };
        let padding = (BLOCK as u64 - size % BLOCK as u64) % BLOCK as u64;
        let typeflag = header[156];

        // metadata entries describe the next entry rather than being one.
        // their bodies are small by nature, so cap what is read of them.
        if matches!(typeflag,b'L' | b'K' | b'x') {
            if size > 1024 * 1024 {
                return Ok(WalkEnd::Damaged("an extended header is implausibly large".into()));
            }
            let mut data = vec![0u8;size as usize];
            reader.read_exact(&mut data)?;
            skip(reader,padding)?;
            match typeflag {
                b'L' => long_name = Some(field_string(&data)),
                b'K' => long_link = Some(field_string(&data)),
                _ => {
                    if let Some(path) = pax_value(&data,"path") {
                        long_name = Some(path);
                    }
                    if let Some(link) = pax_value(&data,"linkpath") {
                        long_link = Some(link);
                    }
                }
            }
            continue;
        }
        if typeflag == b'g' {
            skip(reader,size + padding)?;
            continue;
        }

        count += 1;
        if count > max_entries {
            return Ok(WalkEnd::TooManyEntries);
        }

        let name = long_name.take().unwrap_or_else(|| {
            let base = field_string(&header[0..100]);
            let prefix = if &header[257..262] == b"ustar" { field_string(&header[345..500]) } else { String::new() };
            if prefix.is_empty() { base } else { format!("{}/{}",prefix,base) }
        });
        let link = long_link.take().unwrap_or_else(|| field_string(&header[157..257]));
        let kind = match typeflag {
            b'0' | b'\0' | b'7' => TarKind::File,
            b'5' => TarKind::Directory,
            b'1' => TarKind::Hardlink,
            b'2' => TarKind::Symlink,
            b'3' | b'4' => TarKind::Device,
            b'6' => TarKind::Fifo,
            b'S' => TarKind::Sparse,
            _ => TarKind::Other,
        };
        let entry = TarEntry { name, link, kind, size };

        let mut data = Read::take(&mut *reader,size);
        visit(&entry,&mut data)?;
        io::copy(&mut data,&mut io::sink())?;
        // anything still owed means the stream ended inside this entry
        if data.limit() > 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        skip(reader,padding)?;
    }
}

// a link whose target leaves the archive is how tar path traversal is usually
// done: link first, then a file written "through" the link
fn link_escapes(target:&str) -> bool {
    let normalised = target.replace('\\',"/");
    normalised.starts_with('/')
        || normalised.as_bytes().get(1) == Some(&b':')
        || normalised.split('/').any(|part| part == "..")
}

// --------------------------------------------------------------- inspection

#[allow(clippy::too_many_arguments)]
pub fn inspect_tar(
    mut reader:impl Read,
    limits:&Limits,
    budget:&mut Budget,
    depth:u32,
    prefix:&str,
    findings:&mut Vec<Finding>,
    summary:&mut ArchiveSummary,
) {
    let mut tally = Tally::default();
    let mut escaping_link:Option<String> = None;
    let mut links = 0usize;
    let mut devices:Option<String> = None;
    let mut sparse:Option<String> = None;
    let mut nested:Vec<(String,FileKind,Vec<u8>)> = Vec::new();
    let mut too_deep:Option<String> = None;

    let end = walk(&mut reader,limits.max_entries,|entry,data| {
        summary.entries += 1;
        tally.record(&entry.name,prefix);
        if summary.sample_names.len() < 12 && depth == 0 {
            summary.sample_names.push(entry.name.clone());
        }
        let location = format!("{}{}",prefix,entry.name);
        match entry.kind {
            TarKind::Symlink | TarKind::Hardlink => {
                links += 1;
                if link_escapes(&entry.link) {
                    escaping_link.get_or_insert(format!("{} -> {}",location,entry.link));
                }
            }
            TarKind::Device | TarKind::Fifo => {
                devices.get_or_insert(location.clone());
            }
            TarKind::Sparse => {
                sparse.get_or_insert(location.clone());
            }
            _ => {}
        }
        if entry.kind != TarKind::File {
            return Ok(());
        }
        if names::is_executable_name(&entry.name) {
            summary.executables += 1;
        }

        let mut head = Vec::new();
        (&mut *data).take(4096).read_to_end(&mut head)?;
        let kind = magic::sniff(&head);
        if kind == FileKind::Script || names::is_script_name(&entry.name) {
            // read on past the first 4 KB, so padding cannot hide the rest
            (&mut *data).take(super::MIB - 4096).read_to_end(&mut head)?;
            let script:Vec<u8> = head.iter().copied().filter(|b| *b != 0).collect();
            let text = String::from_utf8_lossy(&script);
            findings.extend(crate::antivirus::commands::check(&text).into_iter().map(|f| f.at(format!("{}{}",prefix,entry.name))));
        }
        if kind.is_executable() && !names::is_executable_name(&entry.name) {
            findings.push(Finding::new(
                Severity::Critical,
                format!("A {} hiding behind a harmless name",kind.label()),
                "This entry's name says it is harmless, but its contents are a program.",
            ).at(location.clone()));
        }

        if kind.is_archive() {
            summary.nested_archives += 1;
            if depth + 1 > limits.max_depth {
                too_deep.get_or_insert(location.clone());
            } else if entry.size <= limits.max_nested_bytes {
                // small enough to hold: keep it all and look inside afterwards
                let mut whole = head;
                data.read_to_end(&mut whole)?;
                summary.expanded_bytes += whole.len() as u64;
                nested.push((entry.name.clone(),kind,whole));
                return Ok(());
            }
        }
        let rest = drain(&mut &mut *data,0,&mut Vec::new())?;
        summary.expanded_bytes += head.len() as u64 + rest;
        Ok(())
    });

    match end {
        Ok(WalkEnd::Finished) => {}
        Ok(WalkEnd::TooManyEntries) => findings.push(Finding::new(
            Severity::Critical,
            "Too many entries",
            format!("The archive holds more than {} entries. Huge entry counts are used to exhaust disk space or the extracting program.",limits.max_entries),
        ).at(display(prefix))),
        Ok(WalkEnd::Damaged(why)) => findings.push(Finding::new(
            Severity::Warning,
            "Damaged tar archive",
            format!("Reading stopped because {}. Tools disagree about broken archives, so what you see may not be what extracts.",why),
        ).at(display(prefix))),
        // a truncated stream; when it was the budget, the gzip layer says so
        Err(_) if budget.exhausted => {}
        Err(error) => findings.push(Finding::new(
            Severity::Warning,
            "Archive ends early",
            format!("The archive is cut short or corrupt ({}).",error),
        ).at(display(prefix))),
    }

    findings.extend(tally.into_findings());

    if let Some(location) = escaping_link {
        findings.push(Finding::new(
            Severity::Critical,
            "Link points outside the archive",
            "A link inside the archive targets an absolute path or climbs out with \"..\". Entries written through it after extraction land outside the folder - the standard tar path-traversal attack.",
        ).at(location));
    } else if links > 0 {
        findings.push(Finding::new(
            Severity::Info,
            format!("{} link{} inside",links,if links == 1 { "" } else { "s" }),
            "The links stay inside the archive, but Petri's safe extract skips links anyway.",
        ).at(display(prefix)));
    }
    if let Some(location) = devices {
        findings.push(Finding::new(
            Severity::Warning,
            "Archive contains device files",
            "Device files and pipes have no place in a download. Extracting them as an administrator can give access to hardware.",
        ).at(location));
    }
    if let Some(location) = sparse {
        findings.push(Finding::new(
            Severity::Warning,
            "Sparse file",
            "Sparse entries can be far larger on disk after extraction than they are in the archive.",
        ).at(location));
    }
    if let Some(location) = too_deep {
        findings.push(depth_finding(limits,&location));
    }

    for (name,kind,bytes) in nested {
        let location = format!("{}{} › ",prefix,name);
        let length = bytes.len() as u64;
        match kind {
            FileKind::Zip => super::zip::inspect(Cursor::new(bytes),limits,budget,depth + 1,&location,findings,summary),
            FileKind::Gzip => inspect_gzip(Cursor::new(bytes),length,&name,limits,budget,depth + 1,&location,findings,summary),
            FileKind::Tar => inspect_tar(Cursor::new(bytes),limits,budget,depth + 1,&location,findings,summary),
            other => findings.push(Finding::new(
                Severity::Warning,
                format!("Contains a {} archive Petri cannot open",other.label()),
                "Its contents were not checked.",
            ).at(format!("{}{}",prefix,name))),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn inspect_gzip(
    reader:impl Read,
    compressed_length:u64,
    file_name:&str,
    limits:&Limits,
    budget:&mut Budget,
    depth:u32,
    prefix:&str,
    findings:&mut Vec<Finding>,
    summary:&mut ArchiveSummary,
) {
    let mut capped = Capped::new(MultiGzDecoder::new(reader),budget.remaining);

    let mut head = Vec::new();
    if (&mut capped).take(BLOCK as u64).read_to_end(&mut head).is_err() {
        findings.push(Finding::new(
            Severity::Warning,
            "Damaged gzip data",
            "The compressed stream could not be read.",
        ).at(display(prefix)));
        return;
    }
    let inner = if head.len() >= 262 && &head[257..262] == b"ustar" { FileKind::Tar } else { magic::sniff(&head) };
    let inner_name = file_name
        .strip_suffix(".tgz")
        .map(|stem| format!("{}.tar",stem))
        .unwrap_or_else(|| file_name.trim_end_matches(".gz").to_string());
    let mut nested_bytes:Option<Vec<u8>> = None;

    if inner == FileKind::Tar {
        // the tar walker reads straight out of the capped decompressor, so
        // every byte it sees is counted against the budget, and it counts
        // those bytes into the summary itself
        {
            let mut stream = Cursor::new(head).chain(&mut capped);
            inspect_tar(&mut stream,limits,budget,depth,prefix,findings,summary);
            // trailing data after the end-of-archive marker still expands
            let _ = drain(&mut stream,0,&mut Vec::new());
        }
    } else {
        if inner.is_executable() && !names::is_executable_name(&inner_name) {
            findings.push(Finding::new(
                Severity::Critical,
                format!("A {} hiding inside gzip",inner.label()),
                "The compressed contents are a program, though the name does not say so.",
            ).at(display(prefix)));
        }
        let keep = if inner.is_archive() { limits.max_nested_bytes as usize } else { 0 };
        let mut kept = head;
        let _ = drain(&mut capped,keep,&mut kept);
        if inner.is_archive() {
            summary.nested_archives += 1;
            if kept.len() as u64 == capped.taken && !capped.hit_limit {
                nested_bytes = Some(kept);
            } else if !capped.hit_limit {
                findings.push(Finding::new(
                    Severity::Warning,
                    "Large nested archive not inspected",
                    format!("The archive inside is over {}, so its contents were not checked.",human_bytes(limits.max_nested_bytes)),
                ).at(display(prefix)));
            }
        }
        summary.expanded_bytes += capped.taken;
        if depth == 0 {
            summary.entries = summary.entries.max(1);
        }
    }

    let taken = capped.taken;
    budget.remaining = budget.remaining.saturating_sub(taken);
    if capped.hit_limit {
        budget.exhausted = true;
        findings.push(budget_finding(limits).at(display(prefix)));
        return;
    }
    if let Some(finding) = ratio_finding(file_name,compressed_length,taken,prefix) {
        findings.push(finding);
    }

    if let Some(bytes) = nested_bytes {
        let location = format!("{}{} › ",prefix,inner_name);
        if depth + 1 > limits.max_depth {
            findings.push(depth_finding(limits,&format!("{}{}",prefix,inner_name)));
            return;
        }
        let length = bytes.len() as u64;
        match inner {
            FileKind::Zip => super::zip::inspect(Cursor::new(bytes),limits,budget,depth + 1,&location,findings,summary),
            FileKind::Gzip => inspect_gzip(Cursor::new(bytes),length,&inner_name,limits,budget,depth + 1,&location,findings,summary),
            other => findings.push(Finding::new(
                Severity::Warning,
                format!("Contains a {} archive Petri cannot open",other.label()),
                "Its contents were not checked.",
            ).at(display(prefix))),
        }
    }
}

fn display(prefix:&str) -> String {
    let trimmed = prefix.trim_end_matches(" › ");
    if trimmed.is_empty() { "the archive".to_string() } else { trimmed.to_string() }
}
