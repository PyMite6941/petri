// Petri's icon, drawn in code.
//
// There are no image files in the repo: the icon is a function. The same code
// draws the window icon at runtime, the .exe icon at build time (build.rs
// include!s this file), and the PNG/ICO that the installers use.
//
// This file must stay dependency-free - std only, no `crate::` paths - because
// build.rs compiles it on its own.

// a petri dish from above: glass rim, agar, a few colonies, and a highlight
pub fn render_icon(size:u32) -> Vec<u8> {
    let mut pixels = vec![0u8;(size * size * 4) as usize];
    // 4x4 supersampling for smooth edges
    const SAMPLES:u32 = 4;
    let scale = size as f32;

    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0f32;4];
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let u = (x as f32 + (sx as f32 + 0.5) / SAMPLES as f32) / scale;
                    let v = (y as f32 + (sy as f32 + 0.5) / SAMPLES as f32) / scale;
                    let [r,g,b,a] = shade(u,v);
                    // premultiply so edges blend cleanly
                    acc[0] += r * a;
                    acc[1] += g * a;
                    acc[2] += b * a;
                    acc[3] += a;
                }
            }
            let n = (SAMPLES * SAMPLES) as f32;
            let alpha = acc[3] / n;
            let index = ((y * size + x) * 4) as usize;
            if alpha > 0.0 {
                pixels[index] = to_byte(acc[0] / acc[3]);
                pixels[index + 1] = to_byte(acc[1] / acc[3]);
                pixels[index + 2] = to_byte(acc[2] / acc[3]);
            }
            pixels[index + 3] = to_byte(alpha);
        }
    }
    pixels
}

fn to_byte(value:f32) -> u8 {
    (value.clamp(0.0,1.0) * 255.0 + 0.5) as u8
}

fn mix(a:[f32;3],b:[f32;3],t:f32) -> [f32;3] {
    let t = t.clamp(0.0,1.0);
    [a[0] + (b[0] - a[0]) * t,a[1] + (b[1] - a[1]) * t,a[2] + (b[2] - a[2]) * t]
}

// colour of one point in unit space (0..1 on both axes)
fn shade(u:f32,v:f32) -> [f32;4] {
    let (cx,cy) = (u - 0.5,v - 0.5);
    let distance = (cx * cx + cy * cy).sqrt();

    const OUTER:f32 = 0.47;
    const AGAR:f32 = 0.40;

    if distance > OUTER {
        return [0.0,0.0,0.0,0.0];
    }

    // glass rim: pale, slightly blue, brighter at the top-left
    if distance > AGAR {
        let light = 0.5 - (cx + cy) * 0.6;
        let rim = mix([0.55,0.70,0.74],[0.88,0.96,0.97],light);
        return [rim[0],rim[1],rim[2],1.0];
    }

    // agar: deep teal at the edge, lighter toward the middle
    let mut colour = mix([0.10,0.55,0.52],[0.05,0.33,0.34],distance / AGAR);

    // colonies - (x, y, radius, colour)
    const COLONIES:[(f32,f32,f32,[f32;3]);5] = [
        (0.38,0.40,0.085,[0.98,0.83,0.42]),
        (0.62,0.36,0.055,[0.97,0.55,0.50]),
        (0.58,0.62,0.105,[0.98,0.83,0.42]),
        (0.36,0.64,0.045,[0.86,0.95,0.70]),
        (0.70,0.52,0.035,[0.86,0.95,0.70]),
    ];
    for (x,y,radius,tint) in COLONIES {
        let d = ((u - x).powi(2) + (v - y).powi(2)).sqrt();
        if d < radius {
            // a soft darker ring at the colony edge, like a real culture
            let edge = (d / radius).powi(3);
            colour = mix(tint,mix(tint,[0.0,0.0,0.0],0.25),edge);
        }
    }

    // a curved highlight on the glass over the agar
    let angle = cy.atan2(cx);
    let on_arc = (distance - 0.34).abs() < 0.018 && angle > -2.7 && angle < -1.7;
    if on_arc {
        colour = mix(colour,[1.0,1.0,1.0],0.55);
    }

    [colour[0],colour[1],colour[2],1.0]
}

// Encode a set of square RGBA images as a .ico file. Each image is stored as a
// 32-bit BMP, which every Windows version reads; sizes up to 256 are allowed.
pub fn encode_ico(sizes:&[u32]) -> Vec<u8> {
    let images:Vec<(u32,Vec<u8>)> = sizes.iter().map(|&size| (size,bmp_entry(size))).collect();

    let mut out = Vec::new();
    // ICONDIR: reserved, type 1 = icon, image count
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());

    let mut offset = 6 + 16 * images.len() as u32;
    for (size,data) in &images {
        // 256 is written as 0 - the field is one byte
        let dimension = if *size >= 256 { 0 } else { *size as u8 };
        out.push(dimension);
        out.push(dimension);
        out.push(0); // palette size
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // colour planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bits per pixel
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_,data) in images {
        out.extend_from_slice(&data);
    }
    out
}

// one icon image: BITMAPINFOHEADER, then BGRA rows bottom-up, then the 1-bit
// AND mask (all zero - the alpha channel already says what is transparent)
fn bmp_entry(size:u32) -> Vec<u8> {
    let rgba = render_icon(size);
    let mut out = Vec::new();
    out.extend_from_slice(&40u32.to_le_bytes()); // header size
    out.extend_from_slice(&(size as i32).to_le_bytes());
    // height is doubled: colour image plus mask
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&0u32.to_le_bytes()); // image size, may be 0 for BI_RGB
    out.extend_from_slice(&[0u8;16]); // resolution and palette fields

    for y in (0..size).rev() {
        for x in 0..size {
            let index = ((y * size + x) * 4) as usize;
            out.push(rgba[index + 2]);
            out.push(rgba[index + 1]);
            out.push(rgba[index]);
            out.push(rgba[index + 3]);
        }
    }
    // mask rows are padded to 32 bits
    let mask_row = size.div_ceil(32) * 4;
    out.extend(std::iter::repeat_n(0u8,(mask_row * size) as usize));
    out
}
