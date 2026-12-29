// Rewrites an Office document without its macros, remote content or DDE.
//
// Deleting the macro file alone is not enough: the indexes would still point
// at it and Office would call the document damaged. So every mention goes too,
// and the document's declared type changes from "macro-enabled" to plain.
//
// The result is a brand-new zip, built only from what Petri read. Anything
// odd about how the original was put together does not survive the trip.

use crate::inspect::office::{self,Suite,attribute,is_fetched,is_macro_type,is_odf_macro,is_remote,is_template_type,normalise,read_part,rels_owner};
use crate::inspect::zip::{self,Entry};
use crate::inspect::{Feature,Limits,MIB};
use flate2::write::DeflateEncoder;
use flate2::{Compression,Crc};
use quick_xml::events::{BytesStart,Event};
use quick_xml::{Reader,Writer};
use std::collections::{HashMap,HashSet};
use std::fs::File;
use std::io::{BufReader,Write};
use std::path::Path;

// the document is rebuilt in memory
const MAX_DOCUMENT_BYTES:u64 = 512 * MIB;

// macro-enabled type, plain type, plain extension
const PLAIN_TYPES:[(&str,&str,&str);7] = [
    ("application/vnd.ms-word.document.macroenabled.main+xml","application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml","docx"),
    ("application/vnd.ms-word.template.macroenabledtemplate.main+xml","application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml","dotx"),
    ("application/vnd.ms-excel.sheet.macroenabled.main+xml","application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml","xlsx"),
    ("application/vnd.ms-excel.template.macroenabled.main+xml","application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml","xltx"),
    ("application/vnd.ms-powerpoint.presentation.macroenabled.main+xml","application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml","pptx"),
    ("application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml","application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml","ppsx"),
    ("application/vnd.ms-powerpoint.template.macroenabled.main+xml","application/vnd.openxmlformats-officedocument.presentationml.template.main+xml","potx"),
];

enum Edit {
    Keep,
    // the element and everything inside it
    Drop,
    Replace(BytesStart<'static>),
}

// copy XML through, letting `edit` decide the fate of each element
fn edit_xml(xml:&[u8],mut edit:impl FnMut(&BytesStart) -> Result<Edit,String>) -> Result<Vec<u8>,String> {
    let text = std::str::from_utf8(xml).map_err(|_| "part of the document is not UTF-8".to_string())?;
    let mut reader = Reader::from_str(text);
    let mut writer = Writer::new(Vec::new());
    // how deep inside a dropped element we are
    let mut dropping = 0usize;
    loop {
        let event = reader.read_event().map_err(|e| e.to_string())?;
        let out = match event {
            Event::Eof => return Ok(writer.into_inner()),
            Event::Start(_) if dropping > 0 => {
                dropping += 1;
                continue;
            }
            Event::End(_) if dropping > 0 => {
                dropping -= 1;
                continue;
            }
            _ if dropping > 0 => continue,
            Event::Start(tag) => match edit(&tag)? {
                Edit::Keep => Event::Start(tag),
                Edit::Replace(new) => Event::Start(new),
                Edit::Drop => {
                    dropping = 1;
                    continue;
                }
            },
            Event::Empty(tag) => match edit(&tag)? {
                Edit::Keep => Event::Empty(tag),
                Edit::Replace(new) => Event::Empty(new),
                Edit::Drop => continue,
            },
            other => other,
        };
        writer.write_event(out).map_err(|e| e.to_string())?;
    }
}

// the same element with one attribute changed
fn with_attribute(tag:&BytesStart,wanted:&str,value:&str) -> Result<BytesStart<'static>,String> {
    let name = String::from_utf8_lossy(tag.name().as_ref()).into_owned();
    let mut new = BytesStart::new(name);
    for attribute in tag.attributes() {
        let attribute = attribute.map_err(|e| e.to_string())?;
        if attribute.key.local_name().as_ref().eq_ignore_ascii_case(wanted.as_bytes()) {
            let key = std::str::from_utf8(attribute.key.as_ref()).map_err(|e| e.to_string())?;
            new.push_attribute((key,value));
        } else {
            new.push_attribute(attribute);
        }
    }
    Ok(new)
}

// Word shows the last result of every field from the text beside it, so
// emptying the instructions keeps the page looking the same. All fields in
// the part are emptied, because a DDE command can be spread over several;
// page numbers and such stop updating in the copy.
fn without_dde(xml:&[u8]) -> Result<Vec<u8>,String> {
    edit_xml(xml,|tag| Ok(match tag.local_name().as_ref() {
        // ddeLink is Excel's, and names the program to start
        b"instrText" | b"ddeLink" => Edit::Drop,
        b"fldSimple" => Edit::Replace(with_attribute(tag,"instr","")?),
        _ => Edit::Keep,
    }))
}

// The document without `blocked`, and the extension it should now have when
// that is different.
pub fn without(path:&Path,blocked:&[Feature],limits:&Limits) -> Result<(Vec<u8>,Option<&'static str>),String> {
    let mut reader = BufReader::new(File::open(path).map_err(|e| e.to_string())?);
    let directory = zip::read_directory(&mut reader,limits.max_entries).map_err(|e| e.to_string())?;
    let entries = directory.entries;

    let mut seen = HashSet::new();
    for entry in &entries {
        if entry.is_encrypted() {
            return Err("the document has password-protected parts, so Petri cannot make a safe copy".into());
        }
        // with two parts of the same name, which one counts depends on the
        // program that opens it
        if !entry.is_directory() && !seen.insert(normalise(&entry.name)) {
            return Err(format!("the document has two parts called {}, so Petri cannot tell which is real",entry.name));
        }
    }

    let scan = match office::scan(&mut reader,&entries) {
        Some(Ok(scan)) => scan,
        Some(Err(error)) => return Err(format!("Petri could not read the document's structure: {}",error)),
        None => return Err("this is not an Office document".into()),
    };
    let macros = blocked.contains(&Feature::Macros);
    if macros && scan.macro_sheets {
        return Err("its macros are written into the worksheets (Excel 4 macros), so they cannot be taken out without breaking it. Open it in a sandbox.".into());
    }

    let mut allowance = MAX_DOCUMENT_BYTES.min(limits.max_total_bytes);
    let mut parts:Vec<(&Entry,String,Vec<u8>)> = Vec::new();
    for entry in entries.iter().filter(|e| !e.is_directory()) {
        let name = normalise(&entry.name);
        let dropped = macros && match scan.suite {
            // a part's own .rels file goes with it
            Suite::Microsoft => scan.macro_parts.contains(&name) || rels_owner(&name).is_some_and(|o| scan.macro_parts.contains(&o)),
            Suite::OpenDocument => is_odf_macro(&name) || name.starts_with("basic/") || name == "meta-inf/macrosignatures.xml",
        };
        if !dropped {
            let data = read_part(&mut reader,entry,&mut allowance)?;
            parts.push((entry,name,data));
        }
    }

    let mut extension = None;
    match scan.suite {
        Suite::OpenDocument => {
            for (_,name,data) in &mut parts {
                if office::is_odf_text(name) {
                    let (dde,remote) = (blocked.contains(&Feature::Dde),blocked.contains(&Feature::RemoteContent));
                    *data = edit_xml(data,|tag| Ok(match tag.local_name().as_ref() {
                        b"event-listener" if macros => Edit::Drop,
                        b"dde-source" | b"dde-connection-decl" if dde => Edit::Drop,
                        _ if remote && office::odf_fetched(tag)?.is_some() => Edit::Replace(with_attribute(tag,"href","")?),
                        _ => Edit::Keep,
                    }))?;
                }
                if name == office::ODF_MANIFEST {
                    *data = edit_xml(data,|tag| {
                        let listed = normalise(&attribute(tag,"full-path")?.unwrap_or_default());
                        let gone = macros && ["basic","scripts"].iter().any(|f| listed == *f || listed.starts_with(&format!("{}/",f)));
                        Ok(if gone { Edit::Drop } else { Edit::Keep })
                    })?;
                }
            }
        }
        Suite::Microsoft => {
            // which relationship ids were removed, by the part that used them
            let mut removed_templates:HashMap<String,HashSet<String>> = HashMap::new();
            for (_,name,data) in &mut parts {
                if name == office::CONTENT_TYPES {
                    *data = edit_xml(data,|tag| {
                        if !macros {
                            return Ok(Edit::Keep);
                        }
                        let kind = attribute(tag,"ContentType")?.unwrap_or_default();
                        let part = attribute(tag,"PartName")?.map(|p| normalise(&p));
                        if is_macro_type(&kind) || part.is_some_and(|p| scan.macro_parts.contains(&p)) {
                            return Ok(Edit::Drop);
                        }
                        match PLAIN_TYPES.iter().find(|(from,_,_)| kind.eq_ignore_ascii_case(from)) {
                            Some((_,to,plain)) => {
                                extension = Some(*plain);
                                Ok(Edit::Replace(with_attribute(tag,"ContentType",to)?))
                            }
                            None => Ok(Edit::Keep),
                        }
                    })?;
                } else if name.ends_with(".rels") {
                    let owner = rels_owner(name).unwrap_or_default();
                    *data = edit_xml(data,|tag| {
                        let kind = attribute(tag,"Type")?.unwrap_or_default();
                        if macros && is_macro_type(&kind) {
                            return Ok(Edit::Drop);
                        }
                        let remote = is_template_type(&kind) && is_remote(&attribute(tag,"Target")?.unwrap_or_default());
                        if remote && blocked.contains(&Feature::RemoteContent) {
                            let id = attribute(tag,"Id")?.unwrap_or_default();
                            removed_templates.entry(owner.clone()).or_default().insert(id);
                            return Ok(Edit::Drop);
                        }
                        // the page still refers to these by id, so the link
                        // stays but leads to a file that does not exist
                        if blocked.contains(&Feature::RemoteContent) && is_fetched(tag)? {
                            return Ok(Edit::Replace(with_attribute(tag,"Target","file:///petri-removed")?));
                        }
                        Ok(Edit::Keep)
                    })?;
                } else if blocked.contains(&Feature::Dde) && scan.dde_parts.contains(name) {
                    *data = without_dde(data)?;
                }
            }
            // <w:attachedTemplate r:id="rId1"/> would now point at nothing
            for (_,name,data) in &mut parts {
                let Some(ids) = removed_templates.get(name) else { continue };
                *data = edit_xml(data,|tag| {
                    let template = tag.local_name().as_ref().eq_ignore_ascii_case(b"attachedTemplate");
                    let gone = template && attribute(tag,"id")?.is_some_and(|id| ids.contains(&id));
                    Ok(if gone { Edit::Drop } else { Edit::Keep })
                })?;
            }
        }
    }

    let parts:Vec<(&str,&[u8])> = parts.iter().map(|(entry,_,data)| (entry.name.as_str(),data.as_slice())).collect();
    Ok((write_zip(&parts)?,extension))
}

// A plain zip: one local header and one directory record per file. Sizes fit
// in 32 bits because MAX_DOCUMENT_BYTES caps the lot.
pub(crate) fn write_zip(parts:&[(&str,&[u8])]) -> Result<Vec<u8>,String> {
    let mut out:Vec<u8> = Vec::new();
    let mut directory:Vec<u8> = Vec::new();
    for (name,data) in parts {
        // OpenDocument requires this one uncompressed, so the file type can be
        // read straight from the first bytes
        let stored = *name == "mimetype";
        let packed = if stored {
            data.to_vec()
        } else {
            let mut encoder = DeflateEncoder::new(Vec::new(),Compression::default());
            encoder.write_all(data).and_then(|_| encoder.finish()).map_err(|e| e.to_string())?
        };
        let mut crc = Crc::new();
        crc.update(data);

        // the 26 bytes both headers share, from "version needed" to the
        // extra-field length
        let mut shared:Vec<u8> = Vec::new();
        shared.extend(20u16.to_le_bytes());
        shared.extend((1u16 << 11).to_le_bytes()); // names are UTF-8
        shared.extend((if stored { zip::METHOD_STORED } else { zip::METHOD_DEFLATE }).to_le_bytes());
        shared.extend([0,0,0x21,0]); // midnight, 1 January 1980: the earliest valid date
        shared.extend(crc.sum().to_le_bytes());
        shared.extend((packed.len() as u32).to_le_bytes());
        shared.extend((data.len() as u32).to_le_bytes());
        shared.extend((name.len() as u16).to_le_bytes());
        shared.extend(0u16.to_le_bytes());

        let offset = out.len() as u32;
        out.extend(b"PK\x03\x04");
        out.extend(&shared);
        out.extend(name.as_bytes());
        out.extend(&packed);

        directory.extend(b"PK\x01\x02");
        directory.extend(20u16.to_le_bytes()); // made by
        directory.extend(&shared);
        directory.extend([0;10]); // comment, disk, attributes
        directory.extend(offset.to_le_bytes());
        directory.extend(name.as_bytes());
    }
    let start = out.len() as u32;
    let count = (parts.len() as u16).to_le_bytes();
    out.extend(&directory);
    out.extend(b"PK\x05\x06");
    out.extend([0;4]);
    out.extend(count);
    out.extend(count);
    out.extend((directory.len() as u32).to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0;2]);
    Ok(out)
}
