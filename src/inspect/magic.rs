// What a file really is, from its first bytes - not from its name.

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
    Rtf,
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
            FileKind::Rtf => "RTF document",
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
    // Word accepts a header cut short
    if starts(b"{\\rt") {
        return FileKind::Rtf;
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
    // readers accept a PDF that starts a little way into the file
    if head[..head.len().min(1024 + 5)].windows(5).any(|window| window == b"%PDF-") {
        return FileKind::Pdf;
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
        "msi" | "xls" | "ppt" | "msg" => &[Ole],
        // Word has always saved RTF under this name too
        "doc" => &[Ole,Rtf],
        "pdf" => &[Pdf],
        "rtf" => &[Rtf],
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
