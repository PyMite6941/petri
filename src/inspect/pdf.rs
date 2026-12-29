// PDF active content: scripts, commands that start programs, and actions that
// run by themselves when the document opens.
//
// A PDF spells every feature as a "name", a slash and a word: /JavaScript,
// /Launch. Finding the names finds the features. Two ways of hiding them are
// handled here:
//
//   - any letter may be written as #xx, so /J#61vaScript is /JavaScript
//   - objects may be packed into a compressed "object stream", where a plain
//     byte search sees nothing. those are decompressed and searched too.
//
// The same scanner drives `disarm`, which switches features off in a copy.

use super::{Capped,Feature,Finding,MIB};
use crate::processes::monitor::Severity;
use flate2::read::ZlibDecoder;
use std::fs::File;
use std::io::{self,Read};
use std::ops::Range;
use std::path::Path;

// a PDF bigger than this is only searched this far, and the report says so
pub const SCAN_LIMIT:u64 = 64 * MIB;
// the most to decompress, across every object stream in one PDF
const UNPACK_LIMIT:u64 = 256 * MIB;

// a finding that means "Petri could not look at all of it"
pub const PARTLY_CHECKED:&str = "Part of this PDF could not be checked";

fn ends_name(byte:u8) -> bool {
    matches!(byte,0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

// undo #xx escapes
fn decode_name(raw:&[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while at < raw.len() {
        if raw[at] == b'#' && at + 2 < raw.len() {
            let digits = std::str::from_utf8(&raw[at + 1..at + 3]).ok();
            if let Some(byte) = digits.and_then(|d| u8::from_str_radix(d,16).ok()) {
                out.push(byte);
                at += 3;
                continue;
            }
        }
        out.push(raw[at]);
        at += 1;
    }
    out
}

// every name in the bytes: where it is (without its slash) and what it spells
fn names(bytes:&[u8]) -> impl Iterator<Item = (Range<usize>,Vec<u8>)> + '_ {
    bytes.iter().enumerate().filter(|(_,byte)| **byte == b'/').filter_map(|(slash,_)| {
        let start = slash + 1;
        // no name Petri cares about is long, even fully escaped, so binary
        // data that happens to hold a slash costs next to nothing
        let window = &bytes[start..bytes.len().min(start + 64)];
        let length = window.iter().position(|&b| ends_name(b)).unwrap_or(window.len());
        (length > 0).then(|| (start..start + length,decode_name(&window[..length])))
    })
}

fn feature_of(name:&[u8]) -> Option<Feature> {
    match name {
        // XFA is the old form format that carries its own scripts
        b"JavaScript" | b"JS" | b"XFA" => Some(Feature::PdfScripts),
        b"Launch" => Some(Feature::PdfLaunch),
        b"OpenAction" | b"AA" => Some(Feature::PdfAutoActions),
        _ => None,
    }
}

fn find(bytes:&[u8],needle:&[u8],from:usize) -> Option<usize> {
    bytes.get(from..)?.windows(needle.len()).position(|window| window == needle).map(|at| at + from)
}

#[derive(Default)]
struct Scan {
    features:Vec<Feature>,
    embedded_files:bool,
    // an object stream that would not decompress
    unreadable:bool,
}

impl Scan {
    fn names_in(&mut self,bytes:&[u8]) {
        for (_,name) in names(bytes) {
            if let Some(feature) = feature_of(&name) {
                if !self.features.contains(&feature) {
                    self.features.push(feature);
                }
            }
            if name == b"EmbeddedFile" {
                self.embedded_files = true;
            }
        }
    }
}

fn scan(bytes:&[u8]) -> Scan {
    let mut scan = Scan::default();
    scan.names_in(bytes);

    // where every object stream's data could start. a decoy "stream" inside a
    // comment could hide the real one, so all of them up to "endstream" count.
    let mut expected = Vec::new();
    for (range,name) in names(bytes) {
        if name == b"ObjStm" {
            let end = find(bytes,b"endstream",range.end).unwrap_or(bytes.len());
            let mut at = range.end;
            let before = expected.len();
            while let Some(word) = find(&bytes[..end],b"stream",at) {
                expected.push(word);
                at = word + 1;
            }
            // object streams that are not written the normal way
            scan.unreadable |= expected.len() == before;
        }
    }
    expected.sort();
    expected.dedup();

    let mut allowance = UNPACK_LIMIT;
    for word in expected {
        let unpacked = {
            let mut start = word + b"stream".len();
            if bytes.get(start) == Some(&b'\r') {
                start += 1;
            }
            if bytes.get(start) == Some(&b'\n') {
                start += 1;
            }
            let mut capped = Capped::new(ZlibDecoder::new(&bytes[start..]),allowance);
            let mut out = Vec::new();
            let finished = capped.read_to_end(&mut out).is_ok() && !capped.hit_limit;
            allowance -= capped.taken;
            // what did come out is still worth reading
            scan.names_in(&out);
            finished
        };
        if !unpacked {
            scan.unreadable = true;
        }
        if allowance == 0 {
            scan.unreadable = true;
            break;
        }
    }
    scan
}

pub fn check(path:&Path) -> io::Result<Vec<Finding>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(SCAN_LIMIT).read_to_end(&mut bytes)?;
    let cut_short = std::fs::metadata(path)?.len() > SCAN_LIMIT;
    let scan = scan(&bytes);
    let mut findings = Vec::new();

    if scan.features.contains(&Feature::PdfLaunch) {
        findings.push(Finding::new(
            Severity::Critical,
            "PDF tries to launch a program",
            "This PDF contains a /Launch action, which asks your PDF reader to run a program or command. Legitimate documents have no reason to do that.",
        ).about(Feature::PdfLaunch));
    }
    if scan.features.contains(&Feature::PdfScripts) {
        findings.push(Finding::new(
            Severity::Warning,
            "PDF contains JavaScript",
            "Scripts in PDFs are rare in ordinary documents and are a common way to exploit PDF readers. Open it in a browser's built-in viewer, which sandboxes it, rather than a desktop reader.",
        ).about(Feature::PdfScripts));
    }
    if scan.features.contains(&Feature::PdfAutoActions) {
        findings.push(Finding::new(
            Severity::Info,
            "PDF runs an action when opened",
            "It asks the reader to do something automatically on open. Often harmless (jump to a page), but worth knowing alongside any other finding.",
        ).about(Feature::PdfAutoActions));
    }
    if scan.embedded_files {
        findings.push(Finding::new(
            Severity::Warning,
            "PDF has files attached inside it",
            "Attachments inside a PDF are not shown until you look for them, and are a way to slip a program past email and download filters.",
        ));
    }
    if scan.unreadable || cut_short {
        findings.push(Finding::new(
            Severity::Warning,
            PARTLY_CHECKED,
            "Some of it is encrypted, damaged or beyond the size Petri reads, so scripts could be hiding there. Allow PDF scripts for this file if you trust where it came from.",
        ).about(Feature::PdfScripts));
    }
    Ok(findings)
}

// Switch features off by misspelling their names, in place. PDF names are
// case-sensitive, so a reader does not know what /lAUNCH is and ignores it.
//
// The length never changes. A PDF ends with a table of byte offsets to every
// object, and moving anything would break all of them.
//
// Names inside compressed object streams cannot be changed this way. The
// caller inspects the result and will find them still there.
pub fn disarm(bytes:&mut [u8],blocked:&[Feature]) {
    let targets:Vec<(Range<usize>,Vec<u8>)> = names(bytes)
        .filter(|(_,name)| feature_of(name).is_some_and(|f| blocked.contains(&f)))
        .collect();
    for (range,name) in targets {
        let mut replacement:Vec<u8> = name
            .iter()
            .map(|b| if b.is_ascii_uppercase() { b.to_ascii_lowercase() } else { b.to_ascii_uppercase() })
            .collect();
        // an escaped name takes more bytes than it spells
        replacement.resize(range.len(),b'x');
        bytes[range].copy_from_slice(&replacement);
    }
}
