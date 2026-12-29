// ZIP, read by hand.
//
// A general zip library hides exactly the details a bomb detector needs: where
// each entry's data actually sits (overlapping entries are the trick behind
// non-recursive zip bombs), and whether the sizes in the directory are true.
// So the central directory is parsed here directly, and every size that
// matters is measured by decompressing under a budget.

use super::magic::{self,FileKind};
use super::names::{self,Tally};
use super::{ArchiveSummary,Budget,Capped,Finding,Limits,budget_finding,depth_finding,drain,human_bytes,ratio_finding};
use crate::processes::monitor::Severity;
use flate2::read::DeflateDecoder;
use std::io::{self,Cursor,Read,Seek,SeekFrom};

const EOCD_SIGNATURE:u32 = 0x0605_4b50;
const ZIP64_LOCATOR_SIGNATURE:u32 = 0x0706_4b50;
const ZIP64_EOCD_SIGNATURE:u32 = 0x0606_4b50;
const CENTRAL_SIGNATURE:u32 = 0x0201_4b50;
const LOCAL_SIGNATURE:u32 = 0x0403_4b50;

// a central directory bigger than this is not something to read into memory
const MAX_CENTRAL_DIRECTORY:u64 = 256 * super::MIB;

pub const METHOD_STORED:u16 = 0;
pub const METHOD_DEFLATE:u16 = 8;

#[derive(Debug,Clone)]
pub struct Entry {
    pub name:String,
    pub flags:u16,
    pub method:u16,
    pub compressed:u64,
    pub uncompressed:u64,
    pub local_offset:u64,
    pub external_attributes:u32,
    pub made_by_host:u8,
}

impl Entry {
    pub fn is_directory(&self) -> bool {
        self.name.ends_with('/') || self.name.ends_with('\\')
    }

    pub fn is_encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    // only zips made on unix record a file mode, and S_IFLNK is 0o120000
    pub fn is_symlink(&self) -> bool {
        self.made_by_host == 3 && (self.external_attributes >> 16) & 0o170000 == 0o120000
    }
}

fn u16_at(bytes:&[u8],at:usize) -> u16 {
    u16::from_le_bytes([bytes[at],bytes[at + 1]])
}

fn u32_at(bytes:&[u8],at:usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes:&[u8],at:usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn read_exact_at<R:Read + Seek>(reader:&mut R,offset:u64,length:usize) -> io::Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut buffer = vec![0u8;length];
    reader.read_exact(&mut buffer)?;
    Ok(buffer)
}

fn invalid(message:&str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData,message.to_string())
}

pub struct Directory {
    pub entries:Vec<Entry>,
    // the count the archive claims, which a malformed one may disagree with
    pub declared_entries:u64,
    pub truncated:bool,
}

// Find and parse the central directory. Stops after max_entries + 1 entries,
// so a directory claiming millions of entries cannot exhaust memory.
pub fn read_directory<R:Read + Seek>(reader:&mut R,max_entries:usize) -> io::Result<Directory> {
    let length = reader.seek(SeekFrom::End(0))?;
    if length < 22 {
        return Err(invalid("too small to be a zip"));
    }

    // the end record is 22 bytes plus a comment of up to 64 KB, so it is
    // somewhere in the last 65557 bytes - search backwards for it
    let window = length.min(65_557);
    let tail = read_exact_at(reader,length - window,window as usize)?;
    let eocd = (0..=tail.len() - 22)
        .rev()
        .find(|&i| u32_at(&tail,i) == EOCD_SIGNATURE)
        .ok_or_else(|| invalid("no end-of-central-directory record"))?;
    let eocd_offset = length - window + eocd as u64;

    let mut declared = u16_at(&tail,eocd + 10) as u64;
    let mut size = u32_at(&tail,eocd + 12) as u64;
    let mut offset = u32_at(&tail,eocd + 16) as u64;

    // ZIP64: the 32-bit fields are saturated and the real values live in a
    // second record, found through a locator just before the end record
    if (declared == 0xFFFF || size == 0xFFFF_FFFF || offset == 0xFFFF_FFFF) && eocd_offset >= 20 {
        let locator = read_exact_at(reader,eocd_offset - 20,20)?;
        if u32_at(&locator,0) == ZIP64_LOCATOR_SIGNATURE {
            let record_offset = u64_at(&locator,8);
            let record = read_exact_at(reader,record_offset,56)?;
            if u32_at(&record,0) != ZIP64_EOCD_SIGNATURE {
                return Err(invalid("broken zip64 end record"));
            }
            declared = u64_at(&record,32);
            size = u64_at(&record,40);
            offset = u64_at(&record,48);
        }
    }

    if size > MAX_CENTRAL_DIRECTORY {
        return Err(invalid("central directory is unreasonably large"));
    }
    if offset.saturating_add(size) > length {
        return Err(invalid("central directory points past the end of the file"));
    }

    let directory = read_exact_at(reader,offset,size as usize)?;
    let mut entries = Vec::new();
    let mut at = 0usize;
    let mut truncated = false;

    while at + 46 <= directory.len() && u32_at(&directory,at) == CENTRAL_SIGNATURE {
        if entries.len() > max_entries {
            truncated = true;
            break;
        }
        let name_length = u16_at(&directory,at + 28) as usize;
        let extra_length = u16_at(&directory,at + 30) as usize;
        let comment_length = u16_at(&directory,at + 32) as usize;
        let end = at + 46 + name_length + extra_length + comment_length;
        if end > directory.len() {
            return Err(invalid("central directory entry runs off the end"));
        }

        let flags = u16_at(&directory,at + 8);
        let name_bytes = &directory[at + 46..at + 46 + name_length];
        // bit 11 says UTF-8; otherwise it is CP437, and lossy UTF-8 is close
        // enough for every check made on names here
        let name = String::from_utf8_lossy(name_bytes).into_owned();

        let mut entry = Entry {
            name,
            flags,
            method: u16_at(&directory,at + 10),
            compressed: u32_at(&directory,at + 20) as u64,
            uncompressed: u32_at(&directory,at + 24) as u64,
            local_offset: u32_at(&directory,at + 42) as u64,
            external_attributes: u32_at(&directory,at + 38),
            made_by_host: directory[at + 5],
        };

        // the zip64 extra field holds whichever values were saturated, in order
        let extra = &directory[at + 46 + name_length..at + 46 + name_length + extra_length];
        apply_zip64_extra(&mut entry,extra);

        entries.push(entry);
        at = end;
    }

    Ok(Directory { entries, declared_entries: declared, truncated })
}

fn apply_zip64_extra(entry:&mut Entry,extra:&[u8]) {
    let mut at = 0;
    while at + 4 <= extra.len() {
        let id = u16_at(extra,at);
        let length = u16_at(extra,at + 2) as usize;
        let body_end = (at + 4 + length).min(extra.len());
        if id == 0x0001 {
            let body = &extra[at + 4..body_end];
            let mut cursor = 0;
            let mut next = |field:&mut u64| {
                if *field == 0xFFFF_FFFF && cursor + 8 <= body.len() {
                    *field = u64_at(body,cursor);
                    cursor += 8;
                }
            };
            next(&mut entry.uncompressed);
            next(&mut entry.compressed);
            next(&mut entry.local_offset);
            return;
        }
        at = body_end;
    }
}

// where an entry's compressed bytes begin: past its local header, whose name
// and extra field lengths can differ from the central directory's copy
pub fn data_start<R:Read + Seek>(reader:&mut R,entry:&Entry) -> io::Result<u64> {
    let header = read_exact_at(reader,entry.local_offset,30)?;
    if u32_at(&header,0) != LOCAL_SIGNATURE {
        return Err(invalid("entry does not point at a local header"));
    }
    let name_length = u16_at(&header,26) as u64;
    let extra_length = u16_at(&header,28) as u64;
    Ok(entry.local_offset + 30 + name_length + extra_length)
}

// a reader over one entry's decompressed bytes. Err for methods Petri does not
// decompress (anything but stored and deflate).
pub fn open_entry<'a,R:Read + Seek>(
    reader:&'a mut R,
    entry:&Entry,
) -> io::Result<Box<dyn Read + 'a>> {
    let start = data_start(reader,entry)?;
    reader.seek(SeekFrom::Start(start))?;
    let raw = reader.take(entry.compressed);
    match entry.method {
        METHOD_STORED => Ok(Box::new(raw)),
        METHOD_DEFLATE => Ok(Box::new(DeflateDecoder::new(raw))),
        other => Err(io::Error::new(io::ErrorKind::Unsupported,format!("compression method {}",other))),
    }
}

fn method_name(method:u16) -> &'static str {
    match method {
        9 => "Deflate64",
        12 => "bzip2",
        14 => "LZMA",
        93 => "Zstandard",
        95 => "xz",
        98 => "PPMd",
        99 => "AES-encrypted",
        _ => "an unusual method",
    }
}

// ------------------------------------------------------------------ inspect

#[allow(clippy::too_many_arguments)]
pub fn inspect<R:Read + Seek>(
    mut reader:R,
    limits:&Limits,
    budget:&mut Budget,
    depth:u32,
    prefix:&str,
    findings:&mut Vec<Finding>,
    summary:&mut ArchiveSummary,
) {
    let file_length = reader.seek(SeekFrom::End(0)).unwrap_or(0);

    let directory = match read_directory(&mut reader,limits.max_entries) {
        Ok(directory) => directory,
        Err(error) => {
            findings.push(Finding::new(
                Severity::Warning,
                "Damaged or unusual ZIP",
                format!("Petri could not read the archive's table of contents ({}). Tools disagree about how to open broken archives, so what you see may not be what extracts.",error),
            ).at(display_prefix(prefix)));
            return;
        }
    };

    summary.entries += directory.entries.len();

    if directory.truncated || directory.declared_entries > limits.max_entries as u64 {
        findings.push(Finding::new(
            Severity::Critical,
            "Too many entries",
            format!(
                "The archive claims {} entries. Huge entry counts are used to exhaust disk space, file handles, or the extracting program's memory.",
                directory.declared_entries,
            ),
        ).at(display_prefix(prefix)));
    } else if directory.declared_entries != directory.entries.len() as u64 {
        findings.push(Finding::new(
            Severity::Warning,
            "Entry count does not add up",
            format!(
                "The archive says it holds {} entries but its directory lists {}. A malformed zip can extract differently in different tools.",
                directory.declared_entries,
                directory.entries.len(),
            ),
        ).at(display_prefix(prefix)));
    }

    // --- overlap: each entry's data must occupy its own bytes
    let mut spans:Vec<(u64,u64,&str)> = Vec::new();
    let mut out_of_bounds = None;
    for entry in &directory.entries {
        match data_start(&mut reader,entry) {
            Ok(start) => {
                let end = start.saturating_add(entry.compressed);
                if end > file_length {
                    out_of_bounds = Some(entry.name.clone());
                }
                spans.push((entry.local_offset,end,entry.name.as_str()));
            }
            Err(_) => out_of_bounds = Some(entry.name.clone()),
        }
    }
    spans.sort_by_key(|span| span.0);
    let overlap = spans.windows(2).find(|pair| pair[1].0 < pair[0].1);
    if let Some(pair) = overlap {
        findings.push(Finding::new(
            Severity::Critical,
            "Zip bomb: entries overlap",
            "Several entries point at the same compressed bytes, so a small file decompresses the same data again and again. No normal tool creates archives like this - it is the construction used by non-recursive zip bombs.",
        ).at(format!("{}{}",prefix,pair[1].2)));
    }
    if let Some(name) = out_of_bounds {
        findings.push(Finding::new(
            Severity::Warning,
            "Entry points outside the archive",
            "An entry's data runs past the end of the file or does not start where the directory says. The archive is damaged or deliberately malformed.",
        ).at(format!("{}{}",prefix,name)));
    }

    // --- per entry: names, type, real size
    let mut tally = Tally::default();
    let mut encrypted = 0usize;
    let mut symlinks:Option<String> = None;
    let mut unsupported:Option<(String,u16)> = None;
    let mut lying:Option<String> = None;
    let mut nested_macros:Option<String> = None;
    let mut ratio_reported = false;
    let mut depth_reported = false;

    for entry in &directory.entries {
        tally.record(&entry.name,prefix);
        if summary.sample_names.len() < 12 && depth == 0 {
            summary.sample_names.push(entry.name.clone());
        }
        if entry.is_directory() {
            continue;
        }
        if entry.is_symlink() {
            symlinks.get_or_insert_with(|| format!("{}{}",prefix,entry.name));
        }
        // the outermost file gets a proper look below; this is the quick check
        // for a document packed inside another archive
        if depth > 0 && entry.name.to_ascii_lowercase().ends_with("vbaproject.bin") {
            nested_macros.get_or_insert_with(|| format!("{}{}",prefix,entry.name));
        }
        if names::is_executable_name(&entry.name) {
            summary.executables += 1;
        }
        if entry.is_encrypted() {
            encrypted += 1;
            continue;
        }
        // nothing left to measure with once the budget is spent - and the
        // finding for that is already on its way
        if budget.exhausted || overlap.is_some() {
            continue;
        }

        // only the head is kept while measuring - enough to see what the
        // entry really is. a nested archive is read again, in full, below.
        let (measured,hit_limit,kept) = match measure(&mut reader,entry,budget.remaining) {
            Ok(result) => result,
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                unsupported.get_or_insert((format!("{}{}",prefix,entry.name),entry.method));
                continue;
            }
            Err(_) => continue,
        };

        let measured = match measured {
            Ok(measured) => measured,
            // corrupt deflate data: count what came out and move on
            Err(_) => kept.len() as u64,
        };
        budget.remaining = budget.remaining.saturating_sub(measured);
        summary.expanded_bytes += measured;
        if hit_limit {
            budget.exhausted = true;
            findings.push(budget_finding(limits).at(format!("{}{}",prefix,entry.name)));
            continue;
        }

        if measured > entry.uncompressed.saturating_add(1024) {
            lying.get_or_insert_with(|| format!("{}{}",prefix,entry.name));
        }

        if !ratio_reported {
            if let Some(finding) = ratio_finding(&entry.name,entry.compressed,measured,prefix) {
                ratio_reported = true;
                findings.push(finding);
            }
        }

        let inner_kind = magic::sniff(&kept);
        if inner_kind.is_executable() && !names::is_executable_name(&entry.name) {
            let looks_like = names::extension(&entry.name).unwrap_or_else(|| "no extension".into());
            findings.push(Finding::new(
                Severity::Critical,
                format!("A {} hiding behind .{}",inner_kind.label(),looks_like),
                "This entry's name says it is harmless, but its contents are a program.",
            ).at(format!("{}{}",prefix,entry.name)));
        }

        if inner_kind == FileKind::Script || names::is_script_name(&entry.name) {
            // read on past the first 4 KB, so padding cannot hide the rest
            let mut script = Vec::new();
            let _ = open_entry(&mut reader,entry).and_then(|stream| stream.take(measured.min(super::MIB)).read_to_end(&mut script));
            script.retain(|b| *b != 0);
            let text = String::from_utf8_lossy(&script);
            findings.extend(crate::antivirus::commands::check(&text).into_iter().map(|f| f.at(format!("{}{}",prefix,entry.name))));
        }

        if inner_kind.is_archive() {
            summary.nested_archives += 1;
            let location = format!("{}{} › ",prefix,entry.name);
            if depth + 1 > limits.max_depth {
                if !depth_reported {
                    depth_reported = true;
                    findings.push(depth_finding(limits,&format!("{}{}",prefix,entry.name)));
                }
            } else if measured <= limits.max_nested_bytes {
                // read it again in full. its size was just measured, and that
                // decompression was already charged to the budget
                let mut whole = Vec::new();
                let read = open_entry(&mut reader,entry)
                    .and_then(|stream| stream.take(measured).read_to_end(&mut whole));
                if read.is_err() {
                    continue;
                }
                let kept = whole;
                // the whole nested archive is in memory - look inside it
                match inner_kind {
                    FileKind::Zip => inspect(Cursor::new(kept),limits,budget,depth + 1,&location,findings,summary),
                    FileKind::Gzip => {
                        let length = kept.len() as u64;
                        super::tar::inspect_gzip(Cursor::new(kept),length,&entry.name,limits,budget,depth + 1,&location,findings,summary)
                    }
                    FileKind::Tar => super::tar::inspect_tar(Cursor::new(kept),limits,budget,depth + 1,&location,findings,summary),
                    other => findings.push(Finding::new(
                        Severity::Warning,
                        format!("Contains a {} archive Petri cannot open",other.label()),
                        "Its contents were not checked.",
                    ).at(format!("{}{}",prefix,entry.name))),
                }
            } else {
                findings.push(Finding::new(
                    Severity::Warning,
                    "Large nested archive not inspected",
                    format!("An archive inside this one is over {}, so its contents were not checked.",human_bytes(limits.max_nested_bytes)),
                ).at(format!("{}{}",prefix,entry.name)));
            }
        }
    }

    findings.extend(tally.into_findings());

    if encrypted > 0 {
        findings.push(Finding::new(
            Severity::Warning,
            format!("{} password-protected entr{}",encrypted,if encrypted == 1 { "y" } else { "ies" }),
            "Nobody can look inside an encrypted entry without the password - not Petri, and not your antivirus. That is exactly why malware is often sent as a password-protected zip with the password in the message.",
        ).at(display_prefix(prefix)));
    }
    if let Some(location) = symlinks {
        findings.push(Finding::new(
            Severity::Warning,
            "Archive contains links",
            "A symbolic link can point outside the extraction folder, so a later entry written \"through\" it lands somewhere else. Petri's safe extract skips links.",
        ).at(location));
    }
    if let Some((location,method)) = unsupported {
        findings.push(Finding::new(
            Severity::Warning,
            format!("Entries compressed with {}",method_name(method)),
            "Petri cannot decompress this method, so the size and contents of these entries were not checked.",
        ).at(location));
    }
    if let Some(location) = lying {
        findings.push(Finding::new(
            Severity::Critical,
            "Entry lies about its size",
            "This entry decompresses to more than the archive says it should. Tools that trust the stated size can be overrun - a classic zip bomb trick.",
        ).at(location));
    }
    // a document's own macros and templates. skipped for a bomb, which is
    // already dangerous and not worth decompressing any more of
    if depth == 0 && !budget.exhausted && overlap.is_none() {
        findings.extend(super::office::check(&mut reader,&directory.entries));
    }
    if let Some(location) = nested_macros {
        findings.push(Finding::new(
            Severity::Warning,
            "Office document with macros",
            "It contains VBA macros, which run code when enabled. Keep macros disabled unless you were expecting them from someone you trust.",
        ).at(location));
    }
}

// decompress one entry under a cap: (bytes out, hit the cap, first 4 KB)
fn measure<R:Read + Seek>(reader:&mut R,entry:&Entry,cap:u64) -> io::Result<(io::Result<u64>,bool,Vec<u8>)> {
    let mut stream = open_entry(reader,entry)?;
    let mut kept = Vec::new();
    let mut capped = Capped::new(&mut stream,cap);
    let measured = drain(&mut capped,4096,&mut kept);
    Ok((measured,capped.hit_limit,kept))
}

fn display_prefix(prefix:&str) -> String {
    let trimmed = prefix.trim_end_matches(" › ");
    if trimmed.is_empty() { "the archive".to_string() } else { trimmed.to_string() }
}
