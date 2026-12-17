//! `vroom android camera VM image FILE | mac | off | status`: what the
//! VM's virtual camera (`[virtual_camera]`) shows, while it runs.
//!
//! The picture is decoded here (PNG, JPEG), not in the VMM: it gets RGB
//! pixels, at most 2048 a side, transparency flattened onto white.

use std::io::{Read, Write};
use std::path::PathBuf;

use clap::Subcommand;
use vroom_display::{CameraCmd, CameraSource, CameraState, Decoder, ToViewer, ToVmm, CAMERA_PIXELS_MAX};

/// Biggest image file read.
const FILE_MAX: u64 = 64 << 20;
/// Pictures are shrunk to this side (frames are at most 1920x1080).
const SIDE: u32 = 2048;

#[derive(Debug, Subcommand)]
pub enum CameraCmdArg {
    /// Show a picture (PNG or JPEG), whole, on a light border.
    Image { file: PathBuf },
    /// The Mac's camera (the VM file must allow it; frames only while
    /// the VM's window is open).
    Mac,
    /// A placeholder saying no picture is set.
    Off,
    /// What it shows now.
    Status,
}

pub fn run(vm: &str, state_dir: Option<PathBuf>, c: CameraCmdArg) -> Result<(), String> {
    let cmd = match c {
        CameraCmdArg::Image { file } => {
            let (width, height, rgb) = load(&file)?;
            CameraCmd::Image { width, height, rgb }
        }
        CameraCmdArg::Mac => CameraCmd::Mac,
        CameraCmdArg::Off => CameraCmd::Off,
        CameraCmdArg::Status => CameraCmd::Status,
    };
    let (mut s, cfg) = crate::guest::connect_state(&crate::guest::find(vm), state_dir)?;
    if cfg.virtual_camera.is_none() {
        return Err(format!("{}: no [virtual_camera] in the VM file", cfg.name));
    }
    s.write_all(&ToVmm::Camera(cmd).encode()).map_err(|e| format!("{}: {e}", cfg.name))?;
    let mut b = Vec::new();
    s.take(4096).read_to_end(&mut b).map_err(|e| format!("{}: {e}", cfg.name))?;
    let mut d = Decoder::default();
    d.push(&b);
    match d.next_to_viewer() {
        Ok(Some(ToViewer::CameraState(st))) => {
            println!("{}", describe(&st));
            if st.error.is_empty() {
                Ok(())
            } else {
                Err(st.error)
            }
        }
        _ => Err(format!("{}: no answer from the VM (an older vroom?)", cfg.name)),
    }
}

fn describe(st: &CameraState) -> String {
    let source = match st.source {
        CameraSource::Off => "off (placeholder)".to_string(),
        CameraSource::Image => format!("image {}x{}", st.width, st.height),
        CameraSource::Mac => "Mac camera".to_string(),
    };
    let reading = match st.streaming {
        Some((w, h, fps)) => format!("guest reads {w}x{h} at {fps} fps"),
        None => "guest not reading".to_string(),
    };
    let mac = if st.mac_allowed { "Mac camera allowed" } else { "Mac camera not allowed" };
    format!("source: {source}; {reading}; {} facing; {mac}", if st.front { "front" } else { "back" })
}

/// A picture file as RGB, upright (EXIF), on white where it was
/// transparent, shrunk to fit SIDE.
pub fn load(path: &std::path::Path) -> Result<(u32, u32, Vec<u8>), String> {
    let err = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let f = std::fs::File::open(path).map_err(|e| err(&e))?;
    if f.metadata().map_err(|e| err(&e))?.len() > FILE_MAX {
        return Err(err(&format!("bigger than {} MiB", FILE_MAX >> 20)));
    }
    let mut bytes = Vec::new();
    f.take(FILE_MAX).read_to_end(&mut bytes).map_err(|e| err(&e))?;
    decode(&bytes).map_err(|e| err(&e))
}

pub fn decode(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    use image::{ImageDecoder, ImageReader};
    let mut r = ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().map_err(|e| e.to_string())?;
    if !matches!(r.format(), Some(image::ImageFormat::Png | image::ImageFormat::Jpeg)) {
        return Err("not a PNG or JPEG".into());
    }
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(16384);
    limits.max_image_height = Some(16384);
    limits.max_alloc = Some(512 << 20);
    r.limits(limits);
    let mut dec = r.into_decoder().map_err(|e| e.to_string())?;
    let orientation = dec.orientation().unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img = image::DynamicImage::from_decoder(dec).map_err(|e| e.to_string())?;
    img.apply_orientation(orientation);
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    // Over white: transparent QR codes are mostly black pixels at alpha 0.
    let mut rgb = image::RgbImage::new(w, h);
    for (o, p) in rgb.pixels_mut().zip(rgba.pixels()) {
        let a = p[3] as u32;
        for k in 0..3 {
            o[k] = ((p[k] as u32 * a + 255 * (255 - a) + 127) / 255) as u8;
        }
    }
    let (mut nw, mut nh) = (w, h);
    if nw > SIDE || nh > SIDE || nw as u64 * nh as u64 > CAMERA_PIXELS_MAX {
        let k = (SIDE as f64 / w.max(h) as f64).min((CAMERA_PIXELS_MAX as f64 / (w as f64 * h as f64)).sqrt());
        nw = ((w as f64 * k) as u32).max(1);
        nh = ((h as f64 * k) as u32).max(1);
        rgb = image::imageops::resize(&rgb, nw, nh, image::imageops::FilterType::Triangle);
    }
    Ok((nw, nh, rgb.into_raw()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png(w: u32, h: u32, px: [u8; 4]) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(w, h, image::Rgba(px));
        let mut out = std::io::Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn transparent_becomes_white_and_big_shrinks() {
        let (w, h, rgb) = decode(&png(3, 2, [0, 0, 0, 0])).unwrap();
        assert_eq!((w, h), (3, 2));
        assert!(rgb.iter().all(|&b| b == 255));
        let (w, h, rgb) = decode(&png(3000, 1000, [10, 20, 30, 255])).unwrap();
        assert_eq!((w, h), (2048, 682));
        assert_eq!(&rgb[..3], &[10, 20, 30]);
    }

    #[test]
    fn jpeg_decodes_and_junk_doesnt() {
        let img = image::RgbImage::from_pixel(16, 8, image::Rgb([200, 200, 200]));
        let mut out = std::io::Cursor::new(Vec::new());
        // No JPEG encoder built in: then only the decoding is tested.
        let _ = img.write_to(&mut out, image::ImageFormat::Jpeg);
        if !out.get_ref().is_empty() {
            let (w, h, _) = decode(out.get_ref()).unwrap();
            assert_eq!((w, h), (16, 8));
        }
        assert!(decode(b"GIF89a....").is_err());
        assert!(decode(b"").is_err());
        let mut cut = png(10, 10, [1, 2, 3, 255]);
        cut.truncate(40);
        assert!(decode(&cut).is_err());
    }

    #[test]
    fn states_read_well() {
        let st = CameraState { source: CameraSource::Image, width: 400, height: 300, streaming: Some((1280, 720, 30)), ..Default::default() };
        assert_eq!(describe(&st), "source: image 400x300; guest reads 1280x720 at 30 fps; back facing; Mac camera not allowed");
    }
}
