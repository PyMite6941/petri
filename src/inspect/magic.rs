// What a file really is, from its first bytes - not from its name.

use super::{Finding,MIB};
use crate::processes::monitor::Severity;
use std::fs::File;
use std::io::{self,Read};
use std::path::Path;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum FileKind {
    Zip,
    Gzip,
    Tar,
    SevenZip,
    Rar,
    Xz,
    Bzip2,
    Zstd,
    Cab,
    // Windows program or library (MZ)
    WindowsProgram,
    // Linux program (ELF)
    LinuxProgram,
    // macOS program (Mach-O)
    MacProgram,
    // starts with #! - a script that runs when executed
    Script,
    Shortcut,
    // OLE compound file: old Office documents, and MSI installers
    Ole,
    DiskImage,
    Pdf,
    Png,
    Jpeg,
    Gif,
    WebP,
    Text,
    Unknown,
}

impl FileKind {
    pub fn label(&self) -> &'static str {
        match self {
            FileKind::Zip => "ZIP",
            FileKind::Gzip => "gzip",
            FileKind::Tar => "tar",
            FileKind::SevenZip => "7-Zip",
            FileKind::Rar => "RAR",
            FileKind::Xz => "xz",
            FileKind::Bzip2 => "bzip2",
            FileKind::Zstd => "Zstandard",
            FileKind::Cab => "Windows cabinet",
            FileKind::WindowsProgram => "Windows program",
            FileKind::LinuxProgram => "Linux program",
            FileKind::MacProgram => "macOS program",
            FileKind::Script => "script",
            FileKind::Shortcut => "Windows shortcut",
            FileKind::Ole => "Office document or installer (OLE)",
            FileKind::DiskImage => "disk image",
            FileKind::Pdf => "PDF",
            FileKind::Png => "PNG image",
            FileKind::Jpeg => "JPEG image",
            FileKind::Gif => "GIF image",
            FileKind::WebP => "WebP image",
            FileKind::Text => "text",
            FileKind::Unknown => "unknown",
        }
    }

    pub fn is_executable(&self) -> bool {
        matches!(
            self,
            FileKind::WindowsProgram
                | FileKind::LinuxProgram
                | FileKind::MacProgram
                | FileKind::Script
                | FileKind::Shortcut
        )
    }

    pub fn is_archive(&self) -> bool {
        matches!(
            self,
            FileKind::Zip
                | FileKind::Gzip
                | FileKind::Tar
                | FileKind::SevenZip
                | FileKind::Rar
                | FileKind::Xz
                | FileKind::Bzip2
                | FileKind::Zstd
                | FileKind::Cab
        )
    }

    // formats Petri can both inspect and safely extract
    pub fn is_extractable(&self) -> bool {
        matches!(self,FileKind::Zip | FileKind::Gzip | FileKind::Tar)
    }

    pub fn unsupported_archive_note(&self) -> Option<&'static str> {
        match self {
            FileKind::SevenZip | FileKind::Rar | FileKind::Xz | FileKind::Bzip2 | FileKind::Zstd | FileKind::Cab => Some(
                "Its contents could not be checked for zip bombs, path tricks or disguised programs. If you need what is inside, extract it inside a sandbox rather than on your own system.",
            ),
            _ => None,
        }
    }
}

pub fn sniff(head:&[u8]) -> FileKind {
    let starts = |magic:&[u8]| head.starts_with(magic);

    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") {
        return FileKind::Zip;
    }
    if starts(&[0x1F,0x8B]) {
        return FileKind::Gzip;
    }
    if head.len() >= 262 && &head[257..262] == b"ustar" {
        return FileKind::Tar;
    }
    if starts(&[0x37,0x7A,0xBC,0xAF,0x27,0x1C]) {
        return FileKind::SevenZip;
    }
    if starts(b"Rar!\x1A\x07") {
        return FileKind::Rar;
    }
    if starts(&[0xFD,b'7',b'z',b'X',b'Z',0x00]) {
        return FileKind::Xz;
    }
    if starts(b"BZh") {
        return FileKind::Bzip2;
    }
    if starts(&[0x28,0xB5,0x2F,0xFD]) {
        return FileKind::Zstd;
    }
    if starts(b"MSCF") {
        return FileKind::Cab;
    }
    if starts(b"MZ") {
        return FileKind::WindowsProgram;
    }
    if starts(&[0x7F,b'E',b'L',b'F']) {
        return FileKind::LinuxProgram;
    }
    if starts(&[0xCF,0xFA,0xED,0xFE])
        || starts(&[0xCE,0xFA,0xED,0xFE])
        || starts(&[0xFE,0xED,0xFA,0xCF])
        || starts(&[0xFE,0xED,0xFA,0xCE])
        || starts(&[0xCA,0xFE,0xBA,0xBE])
    {
        // CAFEBABE is also Java .class, which is executable code too
        return FileKind::MacProgram;
    }
    if starts(b"#!") {
        return FileKind::Script;
    }
    if starts(&[0x4C,0x00,0x00,0x00,0x01,0x14,0x02,0x00]) {
        return FileKind::Shortcut;
    }
    if starts(&[0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1]) {
        return FileKind::Ole;
    }
    if starts(b"%PDF-") {
        return FileKind::Pdf;
    }
    if starts(&[0x89,b'P',b'N',b'G']) {
        return FileKind::Png;
    }
    if starts(&[0xFF,0xD8,0xFF]) {
        return FileKind::Jpeg;
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return FileKind::Gif;
    }
    if starts(b"RIFF") && head.len() >= 12 && &head[8..12] == b"WEBP" {
        return FileKind::WebP;
    }
    // ISO 9660 keeps its marker 32 KB in; VHDX and VHD have their own
    if starts(b"vhdxfile") || starts(b"conectix") {
        return FileKind::DiskImage;
    }
    if !head.is_empty() && looks_like_text(head) {
        return FileKind::Text;
    }
    FileKind::Unknown
}

fn looks_like_text(head:&[u8]) -> bool {
    // a NUL byte essentially never appears in text
    !head.contains(&0) && std::str::from_utf8(head).is_ok()
        || head.iter().all(|&b| b == b'\t' || b == b'\n' || b == b'\r' || (0x20..0x7F).contains(&b))
}

// what the extension promises. None means the extension promises nothing in
// particular, so there is no mismatch to report.
pub fn expected_kind(extension:&str) -> Option<&'static [FileKind]> {
    use FileKind::*;
    let kinds:&'static [FileKind] = match extension {
        // office open xml, java, android and friends are zips underneath
        "zip" | "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" | "odt" | "ods" | "odp"
        | "jar" | "apk" | "epub" | "nupkg" | "vsix" | "whl" | "xpi" => &[Zip],
        "gz" | "tgz" => &[Gzip],
        "tar" => &[Tar],
        "7z" => &[SevenZip],
        "rar" => &[Rar],
        "xz" | "txz" => &[Xz],
        "bz2" | "tbz2" => &[Bzip2],
        "zst" => &[Zstd],
        "cab" => &[Cab],
        "exe" | "dll" | "scr" | "sys" | "com" | "cpl" | "ocx" => &[WindowsProgram],
        "msi" | "doc" | "xls" | "ppt" | "msg" => &[Ole],
        "pdf" => &[Pdf],
        "png" => &[Png],
        "jpg" | "jpeg" => &[Jpeg],
        "gif" => &[Gif],
        "webp" => &[WebP],
        "txt" | "csv" | "md" | "json" | "xml" | "html" | "htm" | "log" => &[Text],
        "lnk" => &[Shortcut],
        _ => return None,
    };
    Some(kinds)
}

// documents and media: the extensions a disguised program pretends to be
pub fn is_harmless_looking(kind:FileKind) -> bool {
    matches!(
        kind,
        FileKind::Pdf
            | FileKind::Png
            | FileKind::Jpeg
            | FileKind::Gif
            | FileKind::WebP
            | FileKind::Text
            | FileKind::Ole
            | FileKind::Zip
    )
}

// ----------------------------------------------------------------------- pdf

// PDF can carry JavaScript, actions that run when the document opens, and
// commands that launch programs. Look for the names those features use.
// PDF objects can be compressed, which hides these from a byte search, so a
// clean result here is weak evidence; a hit is strong evidence.
pub fn check_pdf(path:&Path) -> io::Result<Vec<Finding>> {
    const SCAN_LIMIT:u64 = 64 * MIB;
    let mut bytes = Vec::new();
    File::open(path)?.take(SCAN_LIMIT).read_to_end(&mut bytes)?;

    let has = |token:&[u8]| bytes.windows(token.len()).any(|window| window == token);
    let mut findings = Vec::new();

    if has(b"/Launch") {
        findings.push(Finding::new(
            Severity::Critical,
            "PDF tries to launch a program",
            "This PDF contains a /Launch action, which asks your PDF reader to run a program or command. Legitimate documents have no reason to do that.",
        ));
    }
    if has(b"/JavaScript") || has(b"/JS") {
        findings.push(Finding::new(
            Severity::Warning,
            "PDF contains JavaScript",
            "Scripts in PDFs are rare in ordinary documents and are a common way to exploit PDF readers. Open it in a browser's built-in viewer, which sandboxes it, rather than a desktop reader.",
        ));
    }
    if has(b"/OpenAction") || has(b"/AA") {
        findings.push(Finding::new(
            Severity::Info,
            "PDF runs an action when opened",
            "It asks the reader to do something automatically on open. Often harmless (jump to a page), but worth knowing alongside any other finding.",
        ));
    }
    if has(b"/EmbeddedFile") {
        findings.push(Finding::new(
            Severity::Warning,
            "PDF has files attached inside it",
            "Attachments inside a PDF are not shown until you look for them, and are a way to slip a program past email and download filters.",
        ));
    }
    Ok(findings)
}
