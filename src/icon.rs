// Runtime side of the icon: the window icon, and exporting the icon as a file
// for the installers (`petri --export-icon petri.png` / `petri.ico`).

use crate::icon_art::{encode_ico,render_icon};
use flate2::Crc;
use flate2::write::ZlibEncoder;
use std::io::Write;
use std::path::Path;

pub fn window_icon() -> eframe::egui::IconData {
    const SIZE:u32 = 128;
    eframe::egui::IconData { rgba: render_icon(SIZE), width: SIZE, height: SIZE }
}

// write the icon to disk; the extension picks the format
pub fn export(path:&Path) -> std::io::Result<()> {
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let bytes = match extension.as_str() {
        "ico" => encode_ico(&[16,24,32,48,64,128,256]),
        "png" => encode_png(256,&render_icon(256))?,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "icon path must end in .png or .ico",
            ));
        }
    };
    std::fs::write(path,bytes)
}

// the smallest correct PNG: one IHDR, one IDAT, IEND. filter type 0 per row.
fn encode_png(size:u32,rgba:&[u8]) -> std::io::Result<Vec<u8>> {
    let mut raw = Vec::with_capacity(rgba.len() + size as usize);
    for row in rgba.chunks(size as usize * 4) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(),flate2::Compression::best());
    encoder.write_all(&raw)?;
    let compressed = encoder.finish()?;

    let mut header = Vec::new();
    header.extend_from_slice(&size.to_be_bytes());
    header.extend_from_slice(&size.to_be_bytes());
    // 8-bit depth, colour type 6 (RGBA), deflate, standard filters, no interlace
    header.extend_from_slice(&[8,6,0,0,0]);

    let mut png = vec![0x89,b'P',b'N',b'G',0x0D,0x0A,0x1A,0x0A];
    chunk(&mut png,b"IHDR",&header);
    chunk(&mut png,b"IDAT",&compressed);
    chunk(&mut png,b"IEND",&[]);
    Ok(png)
}

fn chunk(png:&mut Vec<u8>,kind:&[u8;4],data:&[u8]) {
    png.extend_from_slice(&(data.len() as u32).to_be_bytes());
    png.extend_from_slice(kind);
    png.extend_from_slice(data);
    let mut crc = Crc::new();
    crc.update(kind);
    crc.update(data);
    png.extend_from_slice(&crc.sum().to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_is_opaque_in_the_middle_and_clear_in_the_corner() {
        let pixels = render_icon(64);
        let alpha = |x:u32,y:u32| pixels[((y * 64 + x) * 4 + 3) as usize];
        assert_eq!(alpha(0,0),0);
        assert_eq!(alpha(32,32),255);
    }

    #[test]
    fn ico_header_counts_its_images() {
        let ico = encode_ico(&[16,32,256]);
        assert_eq!(&ico[0..4],&[0,0,1,0]);
        assert_eq!(u16::from_le_bytes([ico[4],ico[5]]),3);
    }

    #[test]
    fn png_has_signature_and_end() {
        let png = encode_png(8,&render_icon(8)).unwrap();
        assert_eq!(&png[1..4],b"PNG");
        assert_eq!(&png[png.len() - 8..png.len() - 4],b"IEND");
    }
}
