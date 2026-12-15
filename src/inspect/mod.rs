// The download inspector.
//
// Looks at a file *without opening it the way its author intended* and says
// whether it is using one of the tricks that make downloads dangerous:
//
//   - zip bombs: archives that expand to far more than they look, built from
//     extreme compression, overlapping entries, lying size fields, or deep
//     nesting
//   - path traversal ("zip slip"): entries named ../../something or with an
//     absolute path, which write outside the folder you extract into
//   - links and device files inside archives
//   - disguised executables: invoice.pdf.exe, a right-to-left override in the
//     name, or a .jpg whose bytes are actually a Windows program
//   - archives that cannot be looked inside (encrypted entries, unsupported
//     formats) - antivirus cannot see in either, which is why they are used
//   - active content: PDF JavaScript and launch actions, Office macros
//
// What this is NOT: a virus scanner. It has no signatures and does not know
// whether a program is malicious. A clean report means "none of these tricks",
// not "safe to run". The UI says so.
//
// Every decompression runs under a byte budget, and sizes are measured by
// actually decompressing, not by trusting the numbers an archive claims about
// itself - a bomb is exactly the file that lies about those.

pub mod extract;
pub mod magic;
pub mod names;
pub mod service;
pub mod tar;
pub mod zip;

use crate::processes::monitor::Severity;
use magic::FileKind;
use sha2::{Digest,Sha256};
use std::fs::File;
use std::io::{self,BufReader,Read};
use std::path::{Path,PathBuf};

// ------------------------------------------------------------------ limits

#[derive(Debug,Clone,Copy)]
pub struct Limits {
    // the most Petri will decompress in total while inspecting one download,
    // across every nested archive. reaching it is itself the finding.
    pub max_total_bytes:u64,
    // how many entries an archive may hold before that alone is suspicious
    pub max_entries:usize,
    // how many archives-inside-archives deep to follow
    pub max_depth:u32,
    // a nested archive is held in memory to inspect it, so it must be small
    pub max_nested_bytes:u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_total_bytes: 4 * GIB,
            max_entries: 20_000,
            max_depth: 3,
            max_nested_bytes: 128 * MIB,
        }
    }
}

pub const KIB:u64 = 1024;
pub const MIB:u64 = 1024 * KIB;
pub const GIB:u64 = 1024 * MIB;

// how much compression is believable. ordinary files compress at most around
// 10:1 (text, logs) and occasionally ~100:1 (very repetitive data). deflate
// tops out near 1032:1, so a ratio in the hundreds on a big entry is a file
// built to be small on disk and huge in memory.
pub const RATIO_WARNING:f64 = 100.0;
pub const RATIO_CRITICAL:f64 = 500.0;
// ratios only mean something once there is real size behind them - a 2 KB file
// of zeros compresses absurdly and harms nothing
pub const RATIO_MIN_BYTES:u64 = 10 * MIB;
pub const RATIO_CRITICAL_MIN_BYTES:u64 = 100 * MIB;

// ----------------------------------------------------------------- findings

#[derive(Debug,Clone)]
pub struct Finding {
    pub severity:Severity,
    pub title:String,
    // plain-language explanation of why it matters
    pub detail:String,
    // the archive entry it was found in, when there is one
    pub location:Option<String>,
}

impl Finding {
    pub fn new(severity:Severity,title:impl Into<String>,detail:impl Into<String>) -> Self {
        Self { severity, title: title.into(), detail: detail.into(), location: None }
    }

    pub fn at(mut self,location:impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }
}

#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Verdict {
    Clean,
    Caution,
    Dangerous,
}

impl Verdict {
    pub fn headline(&self) -> &'static str {
        match self {
            Verdict::Clean => "No known tricks found",
            Verdict::Caution => "Be careful with this file",
            Verdict::Dangerous => "Do not open this file",
        }
    }

    pub fn explanation(&self) -> &'static str {
        match self {
            Verdict::Clean => {
                "Petri checked for zip bombs, disguised programs, path tricks and hidden content, and found none. This is not a virus scan: only open it if you trust where it came from."
            }
            Verdict::Caution => {
                "Something here deserves a second look. Read the findings before opening it, and if you need to run it, do that inside a sandbox."
            }
            Verdict::Dangerous => {
                "This file uses a technique built to cause harm or to hide what it is. Delete it unless you know exactly why it is like this."
            }
        }
    }
}

// what was inside, when the file is an archive
#[derive(Debug,Clone,Default)]
pub struct ArchiveSummary {
    pub entries:usize,
    // measured by decompressing, not taken from the archive's own claims
    pub expanded_bytes:u64,
    // true if inspection stopped at the budget, so expanded_bytes is a floor
    pub budget_exhausted:bool,
    pub nested_archives:usize,
    pub executables:usize,
    // the first few entry names, for the report
    pub sample_names:Vec<String>,
}

#[derive(Debug,Clone)]
pub struct Report {
    pub path:PathBuf,
    pub file_name:String,
    pub size:u64,
    pub sha256:String,
    pub kind:FileKind,
    pub findings:Vec<Finding>,
    pub archive:Option<ArchiveSummary>,
    // how the inspection was started - a person, or the downloads watcher
    pub source:Source,
}

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Source {
    Manual,
    Watcher,
}

impl Report {
    pub fn verdict(&self) -> Verdict {
        match self.findings.iter().map(|f| f.severity).max() {
            Some(Severity::Critical) => Verdict::Dangerous,
            Some(Severity::Warning) => Verdict::Caution,
            _ => Verdict::Clean,
        }
    }

    pub fn can_extract(&self) -> bool {
        self.kind.is_extractable() && self.verdict() != Verdict::Dangerous
    }

    // the report as plain text, for the command line and for "copy report"
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let verdict = self.verdict();
        out.push_str(&format!("{}\n",self.path.display()));
        out.push_str(&format!("  verdict  {}\n",verdict.headline()));
        out.push_str(&format!("  type     {}\n",self.kind.label()));
        out.push_str(&format!("  size     {}\n",human_bytes(self.size)));
        out.push_str(&format!("  sha256   {}\n",self.sha256));
        if let Some(archive) = &self.archive {
            let floor = if archive.budget_exhausted { "more than " } else { "" };
            out.push_str(&format!(
                "  contents {} entries, expands to {}{}\n",
                archive.entries,
                floor,
                human_bytes(archive.expanded_bytes),
            ));
        }
        if self.findings.is_empty() {
            out.push_str("  findings none\n");
        }
        for finding in &self.findings {
            let place = finding.location.as_deref().map(|l| format!(" ({})",l)).unwrap_or_default();
            out.push_str(&format!("  [{}] {}{}\n",finding.severity.label(),finding.title,place));
            out.push_str(&format!("           {}\n",finding.detail));
        }
        out
    }
}

pub fn human_bytes(bytes:u64) -> String {
    const UNITS:[&str;5] = ["B","KB","MB","GB","TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{} B",bytes) } else { format!("{:.1} {}",value,UNITS[unit]) }
}

// ----------------------------------------------------------------- budget

// Bytes left to decompress for this whole inspection. Shared by every nested
// archive, so a bomb cannot hide by splitting its payload across layers.
#[derive(Debug)]
pub struct Budget {
    pub remaining:u64,
    pub exhausted:bool,
}

impl Budget {
    pub fn new(total:u64) -> Self {
        Self { remaining: total, exhausted: false }
    }
}

// Reads at most `limit` bytes from the inner reader. Once the limit is hit it
// reports end of file and remembers that it cut the stream short. The bytes
// are counted as they come out of the decompressor, so a lying size field in
// the archive makes no difference.
pub struct Capped<R> {
    inner:R,
    pub limit:u64,
    pub taken:u64,
    pub hit_limit:bool,
}

impl<R:Read> Capped<R> {
    pub fn new(inner:R,limit:u64) -> Self {
        Self { inner, limit, taken: 0, hit_limit: false }
    }
}

impl<R:Read> Read for Capped<R> {
    fn read(&mut self,buf:&mut [u8]) -> io::Result<usize> {
        if self.taken >= self.limit {
            // probe one byte: if the stream really is finished, the limit was
            // never exceeded and this is an ordinary end of file
            let mut probe = [0u8;1];
            if self.inner.read(&mut probe)? > 0 {
                self.hit_limit = true;
            }
            return Ok(0);
        }
        let room = (self.limit - self.taken).min(buf.len() as u64) as usize;
        let read = self.inner.read(&mut buf[..room])?;
        self.taken += read as u64;
        Ok(read)
    }
}

// drain a reader, keeping only its first `keep` bytes; returns bytes read
pub fn drain(reader:&mut impl Read,keep:usize,kept:&mut Vec<u8>) -> io::Result<u64> {
    let mut buffer = [0u8;64 * 1024];
    let mut total = 0u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => return Ok(total),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        if kept.len() < keep {
            let room = (keep - kept.len()).min(read);
            kept.extend_from_slice(&buffer[..room]);
        }
        total += read as u64;
    }
}

// --------------------------------------------------------------- entry point

// Inspect one file on disk. An Err is only for "could not read the file at
// all"; anything wrong *with* the file comes back as findings in the report.
pub fn inspect_path(path:&Path,limits:&Limits,source:Source) -> io::Result<Report> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,"not a regular file"));
    }
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());

    let sha256 = hash_file(path)?;

    let mut head = Vec::new();
    File::open(path)?.take(4096).read_to_end(&mut head)?;
    let kind = magic::sniff(&head);

    let mut findings = Vec::new();
    findings.extend(names::check_download_name(&file_name,kind));

    let mut budget = Budget::new(limits.max_total_bytes);
    let mut archive = None;

    match kind {
        FileKind::Zip => {
            let file = BufReader::new(File::open(path)?);
            let mut summary = ArchiveSummary::default();
            zip::inspect(file,limits,&mut budget,0,"",&mut findings,&mut summary);
            summary.budget_exhausted = budget.exhausted;
            archive = Some(summary);
        }
        FileKind::Gzip => {
            let file = BufReader::new(File::open(path)?);
            let mut summary = ArchiveSummary::default();
            tar::inspect_gzip(file,metadata.len(),&file_name,limits,&mut budget,0,"",&mut findings,&mut summary);
            summary.budget_exhausted = budget.exhausted;
            archive = Some(summary);
        }
        FileKind::Tar => {
            let file = BufReader::new(File::open(path)?);
            let mut summary = ArchiveSummary::default();
            tar::inspect_tar(file,limits,&mut budget,0,"",&mut findings,&mut summary);
            summary.budget_exhausted = budget.exhausted;
            archive = Some(summary);
        }
        FileKind::Pdf => {
            findings.extend(magic::check_pdf(path)?);
        }
        FileKind::Ole => {
            findings.push(Finding::new(
                Severity::Warning,
                "Legacy Office document",
                "Old-style .doc/.xls/.ppt files can carry macros, and Petri cannot look inside this format. Open it with macros disabled, or convert it first.",
            ));
        }
        _ => {}
    }
    if let Some(unopenable) = kind.unsupported_archive_note() {
        findings.push(Finding::new(
            Severity::Warning,
            format!("Petri cannot look inside {} archives",kind.label()),
            unopenable,
        ));
    }

    findings.sort_by(|a,b| b.severity.cmp(&a.severity));

    Ok(Report {
        path: path.to_path_buf(),
        file_name,
        size: metadata.len(),
        sha256,
        kind,
        findings,
        archive,
        source,
    })
}

fn hash_file(path:&Path) -> io::Result<String> {
    let mut file = BufReader::new(File::open(path)?);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8;64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{:02x}",b)).collect())
}

// shared by zip and tar: what to say about one entry's compression ratio
pub fn ratio_finding(name:&str,compressed:u64,expanded:u64,prefix:&str) -> Option<Finding> {
    if compressed == 0 || expanded < RATIO_MIN_BYTES {
        return None;
    }
    let ratio = expanded as f64 / compressed as f64;
    let location = format!("{}{}",prefix,name);
    if ratio >= RATIO_CRITICAL && expanded >= RATIO_CRITICAL_MIN_BYTES {
        Some(Finding::new(
            Severity::Critical,
            format!("Compression bomb: {:.0}x expansion",ratio),
            format!(
                "{} of data is packed into {}. Real files do not compress like this - it is built to fill your disk or memory when opened.",
                human_bytes(expanded),
                human_bytes(compressed),
            ),
        ).at(location))
    } else if ratio >= RATIO_WARNING {
        Some(Finding::new(
            Severity::Warning,
            format!("Unusually high compression ({:.0}x)",ratio),
            format!(
                "{} expands to {}. That can be legitimate (very repetitive data), but it is also how zip bombs start.",
                human_bytes(compressed),
                human_bytes(expanded),
            ),
        ).at(location))
    } else {
        None
    }
}

// the budget ran out - said once, however many archives hit it
pub fn budget_finding(limits:&Limits) -> Finding {
    Finding::new(
        Severity::Critical,
        "Zip bomb: expands beyond the safety limit",
        format!(
            "Petri stopped after decompressing {} and it still was not finished. Opening this would try to write far more than that to your disk or memory.",
            human_bytes(limits.max_total_bytes),
        ),
    )
}

pub fn depth_finding(limits:&Limits,location:&str) -> Finding {
    Finding::new(
        Severity::Critical,
        "Archives nested too deep",
        format!(
            "This contains archives inside archives more than {} levels deep. Legitimate downloads almost never do this; it is how recursive zip bombs work.",
            limits.max_depth,
        ),
    ).at(location)
}

#[cfg(test)]
mod tests;
