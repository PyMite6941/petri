// What an Office document can run.
//
// A .docx is a zip of XML "parts". Which part does what is not decided by its
// file name but by two kinds of index file:
//
//   [Content_Types].xml   says what type each part is
//   _rels/*.rels          say which part uses which, and how
//
// So a macro project can be called anything - looking for "vbaProject.bin"
// alone misses one that was renamed. This reads the indexes, the same way
// Office does.
//
// LibreOffice files (.odt, .ods, .odp) are zips too, but simpler: macros live
// in the Basic/ and Scripts/ folders.

use super::magic::FileKind;
use super::zip::{self,Entry};
use super::{Capped,Feature,Finding,MIB};
use crate::processes::monitor::Severity;
use quick_xml::Reader;
use quick_xml::events::{BytesStart,Event};
use std::collections::{BTreeSet,HashMap};
use std::io::{Read,Seek};

// index files are small. one that is not is not worth trusting.
const MAX_INDEX_BYTES:u64 = 64 * MIB;
// the document text is bigger, and is searched for DDE
const MAX_TEXT_BYTES:u64 = 256 * MIB;

pub const CONTENT_TYPES:&str = "[content_types].xml";
pub const ODF_MANIFEST:&str = "meta-inf/manifest.xml";

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Suite {
    // Word, Excel, PowerPoint
    Microsoft,
    // LibreOffice and friends
    OpenDocument,
}

#[derive(Debug)]
pub struct Scan {
    pub suite:Suite,
    // parts holding macros, as normalised names
    pub macro_parts:BTreeSet<String>,
    // Excel 4 macros live in the worksheets themselves
    pub macro_sheets:bool,
    // an address a Word template is fetched from
    pub remote_template:Option<String>,
    // an address a linked object or frame is fetched from
    pub remote_object:Option<String>,
    // the same for a picture, which can track who opens the file
    pub remote_picture:Option<String>,
    // parts holding a DDE command
    pub dde_parts:BTreeSet<String>,
    // files packed inside as objects, and ActiveX controls
    pub embedded_object:Option<String>,
    // OpenDocument parts that start a macro when something happens. The macro
    // itself may be installed on the computer rather than in the file.
    pub event_parts:BTreeSet<String>,
    pub active_x:Option<String>,
}

impl Scan {
    fn empty(suite:Suite) -> Self {
        Self {
            suite,
            macro_parts: BTreeSet::new(),
            macro_sheets: false,
            remote_template: None,
            remote_object: None,
            remote_picture: None,
            dde_parts: BTreeSet::new(),
            embedded_object: None,
            event_parts: BTreeSet::new(),
            active_x: None,
        }
    }
}

// Part names are case-insensitive, may be percent-encoded, and are written
// with a leading slash in some places and without one in others. One spelling
// for all of them, so they can be compared.
pub fn normalise(name:&str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' && at + 2 < bytes.len() {
            let digits = std::str::from_utf8(&bytes[at + 1..at + 3]).ok();
            if let Some(byte) = digits.and_then(|d| u8::from_str_radix(d,16).ok()) {
                out.push(byte);
                at += 3;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }
    let text = String::from_utf8_lossy(&out).replace('\\',"/").to_lowercase();
    let mut parts:Vec<&str> = Vec::new();
    for part in text.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

// "word/_rels/document.xml.rels" describes "word/document.xml"
pub fn rels_owner(rels:&str) -> Option<String> {
    let (folder,file) = rels.rsplit_once('/')?;
    let owner = file.strip_suffix(".rels")?;
    let folder = if folder == "_rels" { "" } else { folder.strip_suffix("/_rels")? };
    Some(if folder.is_empty() { owner.to_string() } else { format!("{}/{}",folder,owner) })
}

fn resolve(owner:&str,target:&str) -> String {
    if target.starts_with('/') {
        return normalise(target);
    }
    match owner.rsplit_once('/') {
        Some((folder,_)) => normalise(&format!("{}/{}",folder,target)),
        None => normalise(target),
    }
}

// one attribute, with &#x41; style escapes undone. matched on the part after
// any namespace prefix. Err when the escape is not valid XML.
pub fn attribute(tag:&BytesStart,wanted:&str) -> Result<Option<String>,String> {
    for attribute in tag.attributes() {
        let attribute = attribute.map_err(|e| e.to_string())?;
        if attribute.key.local_name().as_ref().eq_ignore_ascii_case(wanted.as_bytes()) {
            let text = std::str::from_utf8(&attribute.value).map_err(|e| e.to_string())?;
            let text = quick_xml::escape::unescape(text).map_err(|e| e.to_string())?;
            return Ok(Some(text.into_owned()));
        }
    }
    Ok(None)
}

// call `each` for every element. Anything Petri cannot be sure it reads the
// way Office does is an error: text that is not UTF-8, or a DOCTYPE, which can
// define its own escapes and has no place in these files.
pub fn elements(xml:&[u8],mut each:impl FnMut(&BytesStart) -> Result<(),String>) -> Result<(),String> {
    let text = std::str::from_utf8(xml).map_err(|_| "an index file is not UTF-8".to_string())?;
    let mut reader = Reader::from_str(text);
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(tag) | Event::Empty(tag) => each(&tag)?,
            Event::DocType(_) => return Err("an index file has a DOCTYPE".into()),
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
}

pub fn is_macro_type(kind:&str) -> bool {
    let kind = kind.to_ascii_lowercase();
    // the project, its signature, and Word's list of which macros exist
    kind.contains("vbaproject") || kind.contains("vbadata")
}

fn is_macro_sheet_type(kind:&str) -> bool {
    kind.to_ascii_lowercase().contains("macrosheet")
}

pub fn is_template_type(kind:&str) -> bool {
    kind.to_ascii_lowercase().ends_with("/attachedtemplate")
}

// Word also records plain local templates this way (file:///C:/...), which are
// the user's own. Only one that comes from another computer matters.
pub fn is_remote(target:&str) -> bool {
    let target = target.trim().to_ascii_lowercase().replace('\\',"/");
    match target.split_once(':') {
        Some(("file",rest)) => {
            let slashes = rest.len() - rest.trim_start_matches('/').len();
            let host = rest.trim_start_matches('/').split('/').next().unwrap_or("");
            // file:///C:/x is local; file://server/x and file://///server/x are not
            !(slashes == 1 || slashes == 3 || host.ends_with(':') || host == "localhost")
        }
        // a drive letter
        Some((scheme,_)) if scheme.len() == 1 => false,
        Some(_) => true,
        None => target.starts_with("//"),
    }
}

// Does opening the document fetch this? Everything marked External and on
// another computer is, except ordinary links, which wait to be clicked.
pub fn is_fetched(relation:&BytesStart) -> Result<bool,String> {
    let kind = attribute(relation,"Type")?.unwrap_or_default().to_ascii_lowercase();
    let external = attribute(relation,"TargetMode")?.is_some_and(|mode| mode.eq_ignore_ascii_case("external"));
    let target = attribute(relation,"Target")?.unwrap_or_default();
    Ok(external && !kind.ends_with("/hyperlink") && is_remote(&target))
}

// Word keeps DDE in its text, Excel in the files describing outside links
pub fn may_hold_dde(name:&str) -> bool {
    name.ends_with(".xml") && (name.starts_with("word/") || name.starts_with("xl/externallinks/"))
}

// A Word "field" is a small instruction such as PAGE or TOC. DDE and DDEAUTO
// are fields that start a program. The instruction is often cut into pieces to
// hide the word, so the pieces are joined up before looking.
fn has_dde(xml:&[u8]) -> Result<bool,String> {
    let text = std::str::from_utf8(xml).map_err(|_| "part of the document is not UTF-8".to_string())?;
    let mut reader = Reader::from_str(text);
    let mut instructions = String::new();
    let mut inside = false;
    loop {
        match reader.read_event().map_err(|e| e.to_string())? {
            Event::Start(tag) | Event::Empty(tag) if tag.local_name().as_ref() == b"ddeLink" => return Ok(true),
            Event::Start(tag) if tag.local_name().as_ref() == b"instrText" => inside = true,
            Event::Start(tag) | Event::Empty(tag) if tag.local_name().as_ref() == b"fldSimple" => {
                instructions.push_str(&attribute(&tag,"instr")?.unwrap_or_default());
                instructions.push(' ');
            }
            // a new field begins or one ends: do not join across it
            Event::Start(tag) | Event::Empty(tag) if tag.local_name().as_ref() == b"fldChar" => instructions.push(' '),
            Event::End(tag) if tag.local_name().as_ref() == b"instrText" => inside = false,
            Event::Text(text) if inside => instructions.push_str(&String::from_utf8_lossy(&text)),
            Event::CData(text) if inside => instructions.push_str(&String::from_utf8_lossy(&text)),
            // letters written as &#68; count too
            Event::GeneralRef(reference) if inside => {
                if let Ok(Some(letter)) = reference.resolve_char_ref() {
                    instructions.push(letter);
                }
            }
            Event::DocType(_) => return Err("part of the document has a DOCTYPE".into()),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(instructions
        .split(|c:char| !c.is_ascii_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case("dde") || word.eq_ignore_ascii_case("ddeauto")))
}

// read one whole entry, taking its size off a shared allowance
pub fn read_part<R:Read + Seek>(reader:&mut R,entry:&Entry,allowance:&mut u64) -> Result<Vec<u8>,String> {
    let stream = zip::open_entry(reader,entry).map_err(|e| format!("{}: {}",entry.name,e))?;
    let mut capped = Capped::new(stream,*allowance);
    let mut bytes = Vec::new();
    capped.read_to_end(&mut bytes).map_err(|e| format!("{}: {}",entry.name,e))?;
    if capped.hit_limit {
        return Err(format!("{} is too large",entry.name));
    }
    *allowance -= capped.taken;
    Ok(bytes)
}

// None when the zip is not an Office document
pub fn scan<R:Read + Seek>(reader:&mut R,entries:&[Entry]) -> Option<Result<Scan,String>> {
    let names:HashMap<String,&Entry> = entries.iter().map(|e| (normalise(&e.name),e)).collect();
    if names.contains_key(CONTENT_TYPES) {
        Some(scan_microsoft(reader,&names))
    } else if names.contains_key(ODF_MANIFEST) {
        let mut scan = Scan::empty(Suite::OpenDocument);
        scan.macro_parts = names.keys().filter(|name| is_odf_macro(name)).cloned().collect();
        let mut allowance = MAX_TEXT_BYTES;
        for (name,entry) in &names {
            if !is_odf_text(name) {
                continue;
            }
            let read = read_part(reader,entry,&mut allowance).and_then(|xml| elements(&xml,|tag| {
                match tag.local_name().as_ref() {
                    b"event-listener" => {
                        scan.event_parts.insert(name.clone());
                    }
                    b"dde-source" | b"dde-connection-decl" => {
                        scan.dde_parts.insert(name.clone());
                    }
                    _ => {}
                }
                if let Some(address) = odf_fetched(tag)? {
                    scan.remote_object = Some(address);
                }
                Ok(())
            }));
            // includes password-protected documents, which look like noise
            if let Err(error) = read {
                return Some(Err(error));
            }
        }
        Some(Ok(scan))
    } else {
        None
    }
}

pub fn is_odf_text(name:&str) -> bool {
    name.ends_with("content.xml") || name.ends_with("styles.xml")
}

// an address this element loads by itself. ordinary links (<text:a>, <draw:a>)
// wait to be clicked.
pub fn odf_fetched(tag:&BytesStart) -> Result<Option<String>,String> {
    if matches!(tag.local_name().as_ref(),b"a" | b"event-listener") {
        return Ok(None);
    }
    Ok(attribute(tag,"href")?.filter(|address| is_remote(address)))
}

pub fn is_odf_macro(name:&str) -> bool {
    if let Some(rest) = name.strip_prefix("basic/") {
        // LibreOffice writes these two lists even when there are no macros
        return !rest.is_empty() && !rest.ends_with("script-lc.xml") && !rest.ends_with("script-lb.xml");
    }
    name.starts_with("scripts/")
}

fn scan_microsoft<R:Read + Seek>(reader:&mut R,names:&HashMap<String,&Entry>) -> Result<Scan,String> {
    let mut scan = Scan::empty(Suite::Microsoft);
    let mut allowance = MAX_INDEX_BYTES;

    // types: an Override names one part, a Default covers an extension
    let xml = read_part(reader,names[CONTENT_TYPES],&mut allowance)?;
    let mut overridden = BTreeSet::new();
    let mut macro_extensions = Vec::new();
    elements(&xml,|tag| {
        let kind = attribute(tag,"ContentType")?.unwrap_or_default();
        if let Some(part) = attribute(tag,"PartName")? {
            let part = normalise(&part);
            if is_macro_type(&kind) {
                scan.macro_parts.insert(part.clone());
            }
            scan.macro_sheets |= is_macro_sheet_type(&kind);
            overridden.insert(part);
        } else if let Some(extension) = attribute(tag,"Extension")? {
            if is_macro_type(&kind) {
                macro_extensions.push(format!(".{}",extension.to_lowercase()));
            }
            scan.macro_sheets |= is_macro_sheet_type(&kind);
        }
        Ok(())
    })?;

    for name in names.keys() {
        let by_type = !overridden.contains(name) && macro_extensions.iter().any(|e| name.ends_with(e));
        if by_type || name.ends_with("/vbaproject.bin") {
            scan.macro_parts.insert(name.clone());
        }
    }

    for (name,entry) in names {
        if !name.ends_with(".rels") {
            continue;
        }
        let owner = rels_owner(name).unwrap_or_default();
        let xml = read_part(reader,entry,&mut allowance)?;
        elements(&xml,|tag| {
            let kind = attribute(tag,"Type")?.unwrap_or_default();
            let target = attribute(tag,"Target")?.unwrap_or_default();
            if is_macro_type(&kind) {
                scan.macro_parts.insert(resolve(&owner,&target));
            }
            scan.macro_sheets |= is_macro_sheet_type(&kind);
            if is_fetched(tag)? {
                let slot = if is_template_type(&kind) {
                    &mut scan.remote_template
                } else if kind.to_ascii_lowercase().ends_with("/image") {
                    &mut scan.remote_picture
                } else {
                    &mut scan.remote_object
                };
                *slot = Some(target);
            } else if kind.to_ascii_lowercase().ends_with("/oleobject") {
                scan.embedded_object = Some(resolve(&owner,&target));
            } else if kind.to_ascii_lowercase().ends_with("/control") {
                scan.active_x = Some(resolve(&owner,&target));
            }
            Ok(())
        })?;
    }

    let mut allowance = MAX_TEXT_BYTES;
    for (name,entry) in names {
        if may_hold_dde(name) && has_dde(&read_part(reader,entry,&mut allowance)?)? {
            scan.dde_parts.insert(name.clone());
        }
    }
    Ok(scan)
}

pub fn check<R:Read + Seek>(reader:&mut R,entries:&[Entry]) -> Vec<Finding> {
    let scan = match scan(reader,entries) {
        None => return Vec::new(),
        Some(Ok(scan)) => scan,
        // could be hiding macros, so treat it as if it is
        Some(Err(error)) => return vec![Finding::new(
            Severity::Warning,
            "Office document Petri could not fully read",
            format!("Petri could not tell whether it contains macros ({}). Treat it as though it does.",error),
        ).about(Feature::Macros)],
    };

    let mut findings = Vec::new();
    if let Some(part) = scan.macro_parts.first() {
        findings.push(Finding::new(
            Severity::Warning,
            "Office document with macros",
            "It contains macros, which are programs that run inside Office. Petri can open a copy with them taken out.",
        ).at(part.clone()).about(Feature::Macros));
    }
    if let (true,Some(part)) = (scan.macro_parts.is_empty(),scan.event_parts.first()) {
        findings.push(Finding::new(
            Severity::Warning,
            "Document starts macros by itself",
            "It holds no macros of its own, but asks LibreOffice to run ones installed on your computer.",
        ).at(part.clone()).about(Feature::Macros));
    }
    if scan.macro_sheets {
        findings.push(Finding::new(
            Severity::Warning,
            "Excel 4 macro sheet",
            "It uses an old kind of macro that lives in the worksheet cells. Real spreadsheets have not needed these since 1993, but attackers still use them.",
        ).about(Feature::Macros));
    }
    if let Some(address) = scan.remote_template {
        findings.push(Finding::new(
            Severity::Warning,
            "Loads its template from another computer",
            "Word fetches this template when the document opens, and the template can bring macros with it. It is a way to get macros past a check of the document itself.",
        ).at(address).about(Feature::RemoteContent));
    }
    if let Some(address) = scan.remote_object {
        findings.push(Finding::new(
            Severity::Warning,
            "Loads content from another computer",
            "The document fetches this as soon as it opens. Attackers have used it to run code from a .docx with no macros in it.",
        ).at(address).about(Feature::RemoteContent));
    }
    if let Some(address) = scan.remote_picture {
        findings.push(Finding::new(
            Severity::Info,
            "Shows a picture from the internet",
            "Whoever runs that server can see when, and from where, the document is opened.",
        ).at(address).about(Feature::RemoteContent));
    }
    if let Some(part) = scan.dde_parts.first() {
        findings.push(Finding::new(
            Severity::Warning,
            "Document can start another program (DDE)",
            "DDE is an old way for Office files to give commands to other programs. It needs no macros, so it works from a plain .docx or .xlsx.",
        ).at(part.clone()).about(Feature::Dde));
    }
    if let Some(part) = scan.embedded_object {
        findings.push(Finding::new(
            Severity::Warning,
            "Another file is embedded in this document",
            "It opens if you double-click it on the page, and it can be a program. Petri does not take these out, so do not click it unless you know what it is.",
        ).at(part));
    }
    if let Some(part) = scan.active_x {
        findings.push(Finding::new(
            Severity::Warning,
            "Document contains ActiveX controls",
            "These are small programs placed on the page. Petri does not take them out. If Office asks to enable them, say no.",
        ).at(part));
    }
    findings
}

// ------------------------------------------------- documents that are plain text

// RTF, single-file XML and MHT documents, and spreadsheets saved as text. Word
// and Excel open all of these, and each has its own way of doing the same few
// harmful things.
pub fn check_text(path:&std::path::Path,kind:FileKind,name:&str) -> std::io::Result<Vec<Finding>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?.take(64 * MIB).read_to_end(&mut bytes)?;
    // line breaks and zero bytes are often put in to split words up
    let text:String = String::from_utf8_lossy(&bytes).chars().filter(|c| !matches!(c,'\r' | '\n' | '\0')).collect::<String>().to_lowercase();
    let mut findings = Vec::new();

    if kind == FileKind::Rtf {
        if ["\\*\\template","\\objupdate","\\objautlink","\\objlink"].iter().any(|word| text.contains(word)) {
            findings.push(Finding::new(
                Severity::Warning,
                "Loads content by itself",
                "This RTF document fetches a template or an object as soon as it opens, which can bring harmful code with it.",
            ).about(Feature::RemoteContent));
        }
        // field instructions can be broken up with braces and formatting codes
        let letters:String = text.chars().filter(|c| !matches!(c,'{' | '}' | ' ')).collect();
        if letters.contains("fldinstdde") || text.contains("ddeauto") {
            findings.push(Finding::new(
                Severity::Warning,
                "Document can start another program (DDE)",
                "DDE is an old way for Office files to give commands to other programs.",
            ).about(Feature::Dde));
        }
        if text.contains("\\objdata") || text.contains("\\objemb") {
            findings.push(Finding::new(
                Severity::Warning,
                "Another file is embedded in this document",
                "It opens if you double-click it on the page, and it can be a program. Hidden objects in RTF files are also a common way to attack Word itself.",
            ));
        }
        return Ok(findings);
    }

    if text.contains("mso-application") || text.contains("activemime") || text.contains("editdata.mso") {
        findings.push(Finding::new(
            Severity::Warning,
            "Office document saved as text",
            "Word or Excel will open this, and this format can carry macros that Petri cannot look inside.",
        ).about(Feature::Macros));
    }
    let table = super::names::extension(name).is_some_and(|e| matches!(e.as_str(),"csv" | "tsv" | "tab" | "txt" | "prn"));
    // =cmd|'/c calc'!A1
    static FORMULA:std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let formula = FORMULA.get_or_init(|| regex::Regex::new(r#"[=+\-@][^,;|]{0,200}\|[^,;]{0,500}!"#).expect("formula pattern"));
    if table && formula.is_match(&text) {
        findings.push(Finding::new(
            Severity::Warning,
            "Spreadsheet formula that can start a program",
            "Excel can treat this formula as a command to another program (DDE), even in a plain .csv file.",
        ).about(Feature::Dde));
    }
    Ok(findings)
}
