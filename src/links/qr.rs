// Reading QR codes out of a picture, and saying what they would do.
//
// A QR code is only text. The danger is that you cannot read it: a sticker
// over the real code on a parking meter looks no different. Petri shows the
// text and never acts on it.

use super::{Checked,check,decode};
use crate::antivirus::commands;
use crate::inspect::Finding;
use crate::processes::monitor::Severity::{Info,Warning};
use image::{DynamicImage,ImageReader,Limits,imageops::FilterType};
use std::path::Path;

const MAX_FILE:u64 = 50 * 1024 * 1024;
const MAX_SIDE:u32 = 12_000;
const MAX_MEMORY:u64 = 512 * 1024 * 1024;
// photos are bigger than the reader needs, and shrinking also hides noise
const SIZES:&[u32] = &[1600,800,3200];
const PICTURES:&[&str] = &["png","jpg","jpeg","gif","webp","bmp"];

#[derive(Debug,Clone)]
pub struct Code {
    pub text:String,
    pub checked:Checked,
}

pub fn is_picture(path:&Path) -> bool {
    path.extension().is_some_and(|e| PICTURES.contains(&e.to_string_lossy().to_lowercase().as_str()))
}

pub fn read_file(path:&Path) -> Result<Vec<Code>,String> {
    let failed = |e:std::io::Error| format!("could not read the picture: {}",e);
    if std::fs::metadata(path).map_err(failed)?.len() > MAX_FILE {
        return Err("the picture is too big to read".into());
    }
    // the format is worked out from the contents, not the name
    let mut reader = ImageReader::open(path).map_err(failed)?.with_guessed_format().map_err(failed)?;
    // a tiny file can claim to be a gigantic picture, like a zip bomb
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_MEMORY);
    reader.limits(limits);
    let picture = reader.decode().map_err(|e| format!("this picture cannot be read ({}). Petri reads PNG, JPEG, GIF, WebP and BMP",e))?;
    read(picture)
}

// the picture last copied, for a code that is on the screen
pub fn read_clipboard() -> Result<Vec<Code>,String> {
    let picture = arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.get_image())
        .map_err(|_| "there is no picture on the clipboard. Take a screenshot of the code first".to_string())?;
    let (width,height) = (picture.width as u32,picture.height as u32);
    let picture = image::RgbaImage::from_raw(width,height,picture.bytes.into_owned()).ok_or("the copied picture is damaged")?;
    read(DynamicImage::ImageRgba8(picture))
}

fn read(picture:DynamicImage) -> Result<Vec<Code>,String> {
    let grey = on_white(picture);
    let largest = grey.width().max(grey.height());
    let mut tried = Vec::new();
    for size in SIZES.iter().map(|size| (*size).min(largest)) {
        if tried.contains(&size) {
            continue;
        }
        tried.push(size);
        let scaled = if size == largest { grey.clone() } else { DynamicImage::ImageLuma8(grey.clone()).resize(size,size,FilterType::Triangle).into_luma8() };
        // some codes are printed light on dark
        for inverted in [false,true] {
            let texts = scan(&scaled,inverted);
            if !texts.is_empty() {
                return Ok(texts.into_iter().map(|text| Code { checked: explain(&text), text }).collect());
            }
        }
    }
    Err("no QR code found. Try a sharper or closer picture, with the whole code and a little space around it".into())
}

// see-through parts count as white, as they do on a page
fn on_white(picture:DynamicImage) -> image::GrayImage {
    let mut picture = picture.into_rgba8();
    for pixel in picture.pixels_mut() {
        let alpha = pixel[3] as u32;
        for channel in 0..3 {
            pixel[channel] = ((pixel[channel] as u32 * alpha + 255 * (255 - alpha)) / 255) as u8;
        }
        pixel[3] = 255;
    }
    DynamicImage::ImageRgba8(picture).into_luma8()
}

fn scan(picture:&image::GrayImage,inverted:bool) -> Vec<String> {
    let (width,height) = (picture.width() as usize,picture.height() as usize);
    let pixels = picture.as_raw();
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width,height,|x,y| {
        let shade = pixels[y * width + x];
        if inverted { 255 - shade } else { shade }
    });
    let mut texts = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_,text)) = grid.decode() && !texts.contains(&text) {
            texts.push(text);
        }
    }
    texts
}

pub fn explain(text:&str) -> Checked {
    let upper = text.trim_start().to_uppercase();
    let only = |finding:Finding| Checked { findings: vec![finding], ..Checked::default() };

    if upper.starts_with("WIFI:") {
        return only(wifi(text.trim()));
    }
    if upper.starts_with("OTPAUTH") {
        return only(Finding::new(Warning,"A secret for making login codes","Add it to your authenticator app only while you are setting up a login yourself. Never send it to anyone: it lets them make your codes."));
    }
    if ["BITCOIN:","ETHEREUM:","LITECOIN:","DOGECOIN:","MONERO:","SOLANA:","LIGHTNING:","UPI:","EPC","BCD\n","SPC\n","SPC\r"].iter().any(|start| upper.starts_with(start)) {
        return only(Finding::new(Warning,"Asks for a payment","It fills in who gets the money, and sometimes how much. Check the name with the person you are paying. Cryptocurrency payments cannot be taken back."));
    }
    if upper.starts_with("BEGIN:VCARD") || upper.starts_with("MECARD:") {
        return only(Finding::new(Info,"A contact card","It adds a person to your contacts. Anybody can write any name on one."));
    }
    if upper.starts_with("BEGIN:VEVENT") || upper.starts_with("BEGIN:VCALENDAR") {
        return only(Finding::new(Info,"A calendar event","Be careful with links inside the event."));
    }

    let mut checked = check(text);
    if checked.url.is_none() {
        // "scan this, then paste it into Run" is a real trick
        checked.findings.extend(commands::check(text));
        checked.findings.sort_by(|a,b| b.severity.cmp(&a.severity));
    }
    checked
}

// WIFI:T:WPA;S:name;P:password;;  with \ in front of ; , : and \ in values
fn wifi(text:&str) -> Finding {
    let mut fields = vec![String::new()];
    let mut letters = text[5..].chars();
    while let Some(c) = letters.next() {
        match c {
            '\\' => fields.last_mut().unwrap().extend(letters.next()),
            ';' => fields.push(String::new()),
            c => fields.last_mut().unwrap().push(c),
        }
    }
    let field = |key:&str| fields.iter().find_map(|f| f.get(..2).filter(|start| start.eq_ignore_ascii_case(key)).map(|_| f[2..].to_string())).unwrap_or_default();
    let (name,kind) = (field("S:"),field("T:").to_uppercase());
    let detail = format!("It connects you to \"{}\". Whoever runs a network can see which sites you visit, so only join one you know.",decode(&name));
    if matches!(kind.as_str(),"" | "NOPASS" | "WEP") {
        return Finding::new(Warning,"Joins an unprotected Wi-Fi network",format!("{} This one is not protected, so people nearby can listen in too.",detail));
    }
    Finding::new(Info,"Joins a Wi-Fi network",detail)
}
