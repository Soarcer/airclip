//! Conversions between the wire's image formats (PNG, JPEG) and the Windows clipboard's
//! device-independent bitmaps. Portable on purpose: only the clipboard calls around it
//! are Windows-only, so everything that can go wrong with bytes is tested on any host.

use airclip_core::ContentType;
use anyhow::{bail, ensure, Context, Result};
use image::metadata::Orientation;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, RgbaImage};
use std::io::Cursor;

/// Decode budget. A phone photo is ~12 MP (48 MB as RGBA); this leaves headroom while
/// refusing a small file that claims to be a gigapixel (decompression bomb).
const MAX_DIMENSION: u32 = 16_384;
const MAX_DECODE_ALLOC: u64 = 512 * 1024 * 1024;

const BITMAPINFOHEADER_LEN: usize = 40;
const BI_RGB: u32 = 0;
const BI_BITFIELDS: u32 = 3;
const BI_ALPHABITFIELDS: u32 = 6;

fn limits() -> Limits {
    let mut l = Limits::default();
    l.max_image_width = Some(MAX_DIMENSION);
    l.max_image_height = Some(MAX_DIMENSION);
    l.max_alloc = Some(MAX_DECODE_ALLOC);
    l
}

fn decode(bytes: &[u8], format: ImageFormat) -> Result<RgbaImage> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    reader.limits(limits());
    let mut decoder = reader.into_decoder().context("decoding image")?;
    // iPhone cameras store rotation as an EXIF flag rather than rotated pixels. A DIB has
    // no such flag, so bake it in or portrait photos paste sideways.
    let orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder).context("decoding image")?;
    img.apply_orientation(orientation);
    Ok(img.into_rgba8())
}

/// PNG or JPEG from the wire -> `CF_DIB` bytes (BITMAPINFOHEADER, 32 bpp, bottom-up).
///
/// 32 bpp `BI_RGB` is the one layout every Windows consumer reads; apps that care about
/// alpha read the "PNG" format the agent sets alongside it.
pub fn wire_to_dib(content_type: ContentType, bytes: &[u8]) -> Result<Vec<u8>> {
    let format = match content_type {
        ContentType::Png => ImageFormat::Png,
        ContentType::Jpeg => ImageFormat::Jpeg,
        other => bail!("{other:?} is not an image"),
    };
    let img = decode(bytes, format)?;
    let (w, h) = img.dimensions();
    let row = w as usize * 4;
    let mut out = Vec::with_capacity(BITMAPINFOHEADER_LEN + row * h as usize);
    out.extend_from_slice(&(BITMAPINFOHEADER_LEN as u32).to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(h as i32).to_le_bytes()); // positive height = bottom-up
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bit count
    out.extend_from_slice(&BI_RGB.to_le_bytes());
    out.extend_from_slice(&((row * h as usize) as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes()); // 72 dpi
    out.extend_from_slice(&2835i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // colours used
    out.extend_from_slice(&0u32.to_le_bytes()); // colours important
    for y in (0..h).rev() {
        for x in 0..w {
            let [r, g, b, a] = img.get_pixel(x, y).0;
            out.extend_from_slice(&[b, g, r, a]);
        }
    }
    Ok(out)
}

/// `CF_DIB` / `CF_DIBV5` bytes from the clipboard -> PNG for the wire.
///
/// The clipboard holds a DIB without the 14-byte BITMAPFILEHEADER; rebuilding that
/// header lets the BMP decoder handle every bit depth and mask layout Windows produces.
pub fn dib_to_png(dib: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        dib.len() >= BITMAPINFOHEADER_LEN,
        "DIB shorter than its header"
    );
    let u32_at = |o: usize| u32::from_le_bytes(dib[o..o + 4].try_into().unwrap());
    let u16_at = |o: usize| u16::from_le_bytes(dib[o..o + 2].try_into().unwrap());
    let header_len = u32_at(0) as usize;
    ensure!(
        matches!(header_len, 40 | 52 | 56 | 108 | 124) && header_len <= dib.len(),
        "unsupported DIB header size {header_len}"
    );
    let bit_count = u16_at(14);
    let compression = u32_at(16);
    let colours_used = u32_at(32) as usize;

    let palette = if bit_count <= 8 {
        if colours_used == 0 {
            1usize << bit_count
        } else {
            colours_used
        }
    } else {
        colours_used
    };
    // A 40-byte header keeps its channel masks after it; larger headers contain them.
    let masks = match (header_len, compression) {
        (40, BI_BITFIELDS) => 12,
        (40, BI_ALPHABITFIELDS) => 16,
        _ => 0,
    };
    let pixel_offset = 14 + header_len + masks + palette * 4;
    ensure!(
        pixel_offset <= 14 + dib.len(),
        "DIB palette runs past its data"
    );

    let mut bmp = Vec::with_capacity(14 + dib.len());
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&((14 + dib.len()) as u32).to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&(pixel_offset as u32).to_le_bytes());
    bmp.extend_from_slice(dib);

    let mut img = decode(&bmp, ImageFormat::Bmp)?;
    // Many apps leave the fourth byte of a 32 bpp BI_RGB bitmap at zero, meaning
    // "unused", not "transparent". An all-zero alpha channel is that, not a real image.
    if bit_count == 32 && img.pixels().all(|p| p.0[3] == 0) {
        for p in img.pixels_mut() {
            p.0[3] = 255;
        }
    }
    let mut png = Vec::new();
    img.write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
        .context("encoding PNG")?;
    Ok(png)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgba;

    fn sample(w: u32, h: u32) -> RgbaImage {
        RgbaImage::from_fn(w, h, |x, y| {
            Rgba([(x * 40) as u8, (y * 60) as u8, 200, 255])
        })
    }

    fn encode(img: &RgbaImage, format: ImageFormat) -> Vec<u8> {
        let mut out = Vec::new();
        if format == ImageFormat::Jpeg {
            image::DynamicImage::ImageRgba8(img.clone())
                .into_rgb8()
                .write_to(&mut Cursor::new(&mut out), format)
                .unwrap();
        } else {
            img.write_to(&mut Cursor::new(&mut out), format).unwrap();
        }
        out
    }

    #[test]
    fn png_survives_a_trip_through_the_clipboard_dib() {
        let img = sample(5, 3);
        let png = encode(&img, ImageFormat::Png);
        let dib = wire_to_dib(ContentType::Png, &png).unwrap();
        assert_eq!(dib.len(), 40 + 5 * 3 * 4);
        // First stored row is the bottom row (bottom-up), in BGRA.
        let p = img.get_pixel(0, 2).0;
        assert_eq!(&dib[40..44], &[p[2], p[1], p[0], p[3]]);

        let back = dib_to_png(&dib).unwrap();
        assert!(ContentType::Png.matches_body(&back));
        let decoded = image::load_from_memory(&back).unwrap().into_rgba8();
        assert_eq!(decoded, img, "pixel-exact round trip");
    }

    #[test]
    fn jpeg_decodes_into_a_dib() {
        let jpeg = encode(&sample(8, 8), ImageFormat::Jpeg);
        assert!(ContentType::Jpeg.matches_body(&jpeg));
        let dib = wire_to_dib(ContentType::Jpeg, &jpeg).unwrap();
        assert_eq!(dib.len(), 40 + 8 * 8 * 4);
    }

    #[test]
    fn exif_rotation_is_baked_into_the_dib() {
        // 8x4 landscape pixels tagged "rotate 90° CW" (EXIF 6), as an iPhone shoots portrait.
        let jpeg = encode(&sample(8, 4), ImageFormat::Jpeg);
        #[rustfmt::skip]
        let app1: &[u8] = &[
            0xFF, 0xE1, 0x00, 0x22, b'E', b'x', b'i', b'f', 0, 0,
            b'M', b'M', 0x00, 0x2A, 0, 0, 0, 8, // big-endian TIFF, IFD at 8
            0, 1,                               // one entry
            0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0, // Orientation, SHORT, 1, value 6
            0, 0, 0, 0,                         // no next IFD
        ];
        let mut tagged = jpeg[..2].to_vec(); // SOI
        tagged.extend_from_slice(app1);
        tagged.extend_from_slice(&jpeg[2..]);

        let dib = wire_to_dib(ContentType::Jpeg, &tagged).unwrap();
        let w = i32::from_le_bytes(dib[4..8].try_into().unwrap());
        let h = i32::from_le_bytes(dib[8..12].try_into().unwrap());
        assert_eq!((w, h), (4, 8), "portrait after rotation");
    }

    #[test]
    fn zero_alpha_bitmaps_come_out_opaque() {
        let mut dib =
            wire_to_dib(ContentType::Png, &encode(&sample(2, 2), ImageFormat::Png)).unwrap();
        for px in dib[40..].chunks_mut(4) {
            px[3] = 0; // what Snipping Tool and friends actually put on the clipboard
        }
        let png = dib_to_png(&dib).unwrap();
        let img = image::load_from_memory(&png).unwrap().into_rgba8();
        assert!(img.pixels().all(|p| p.0[3] == 255));
    }

    #[test]
    fn hostile_inputs_fail_cleanly() {
        assert!(dib_to_png(&[]).is_err());
        assert!(dib_to_png(&[0u8; 40]).is_err(), "header size 0");
        let mut huge =
            wire_to_dib(ContentType::Png, &encode(&sample(1, 1), ImageFormat::Png)).unwrap();
        huge[4..8].copy_from_slice(&100_000i32.to_le_bytes()); // claims 100k px wide
        assert!(
            dib_to_png(&huge).is_err(),
            "over the dimension limit or short data"
        );
        assert!(wire_to_dib(ContentType::Text, b"hi").is_err());
        assert!(wire_to_dib(ContentType::Png, b"\x89PNG\r\n\x1a\ngarbage").is_err());
    }
}
