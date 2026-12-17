//! Pictures for the virtual camera: a still image fitted into a frame,
//! the Mac camera's YUY2 as NV12, a placeholder with words on it.
//!
//! Frames are NV12, full range BT.601 (what the device advertises: JPEG
//! colors), no mirroring.

/// Biggest picture side we keep.
pub const MAX_SIDE: u32 = 4096;
/// Most pixels a picture may have (16 Mpx: 48 MiB of RGB).
pub const MAX_PIXELS: u64 = 16 << 20;
/// Around the picture: a light, even border (a QR code's quiet zone
/// whatever the image had).
const BORDER: [u8; 3] = [0xee, 0xee, 0xee];
/// The placeholder's background and text.
const PLACEHOLDER_BG: [u8; 3] = [0x60, 0x64, 0x6a];
const PLACEHOLDER_FG: [u8; 3] = [0xf2, 0xf2, 0xf2];

/// An RGB picture, 8 bits a channel, rows top down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

impl Picture {
    /// Checked: sides 1..=MAX_SIDE, at most MAX_PIXELS, exactly 3 bytes
    /// a pixel.
    pub fn new(width: u32, height: u32, rgb: Vec<u8>) -> Result<Picture, String> {
        if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE || width as u64 * height as u64 > MAX_PIXELS {
            return Err(format!("picture {width}x{height}: sides 1 to {MAX_SIDE}"));
        }
        if rgb.len() as u64 != width as u64 * height as u64 * 3 {
            return Err("picture: wrong number of bytes".into());
        }
        Ok(Picture { width, height, rgb })
    }

    fn px(&self, x: u32, y: u32) -> [u8; 3] {
        let i = (y as usize * self.width as usize + x as usize) * 3;
        [self.rgb[i], self.rgb[i + 1], self.rgb[i + 2]]
    }
}

/// NV12 bytes for `w` x `h` (both even here).
pub fn nv12_len(w: u32, h: u32) -> usize {
    vroom_virtio::devices::media::cam::nv12_size(w, h) as usize
}

fn yuv(p: [u8; 3]) -> (i32, i32, i32) {
    let (r, g, b) = (p[0] as i32, p[1] as i32, p[2] as i32);
    // BT.601 full range, fixed point (16 bits).
    let y = (19595 * r + 38470 * g + 7471 * b + 32768) >> 16;
    let u = ((-11059 * r - 21709 * g + 32768 * b + 32768) >> 16) + 128;
    let v = ((32768 * r - 27439 * g - 5329 * b + 32768) >> 16) + 128;
    (y.clamp(0, 255), u.clamp(0, 255), v.clamp(0, 255))
}

/// RGB rows (`w` x `h`, both even) to NV12.
fn rgb_to_nv12(rgb: &[u8], w: u32, h: u32) -> Vec<u8> {
    let (w, h) = (w as usize, h as usize);
    let mut out = vec![0u8; nv12_len(w as u32, h as u32)];
    let (ys, uv) = out.split_at_mut(w * h);
    for y in (0..h).step_by(2) {
        for x in (0..w).step_by(2) {
            let (mut su, mut sv) = (0, 0);
            for (dy, dx) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                let (xx, yy) = ((x + dx).min(w - 1), (y + dy).min(h - 1));
                let i = (yy * w + xx) * 3;
                let (l, u, v) = yuv([rgb[i], rgb[i + 1], rgb[i + 2]]);
                ys[yy * w + xx] = l as u8;
                su += u;
                sv += v;
            }
            let o = (y / 2) * w + x;
            uv[o] = ((su + 2) / 4) as u8;
            uv[o + 1] = ((sv + 2) / 4) as u8;
        }
    }
    out
}

/// Where the picture goes in a `w` x `h` frame: the biggest box with its
/// shape inside the frame less a margin (a twelfth of the short side, at
/// least 8 px). (x, y, width, height).
pub fn placement(pw: u32, ph: u32, w: u32, h: u32) -> (u32, u32, u32, u32) {
    let m = (w.min(h) / 12).max(8).min(w.min(h) / 4);
    let (bw, bh) = (w.saturating_sub(2 * m).max(1), h.saturating_sub(2 * m).max(1));
    // Scale so the whole picture fits: by width or by height.
    let (dw, dh) = if pw as u64 * bh as u64 >= ph as u64 * bw as u64 {
        (bw, ((ph as u64 * bw as u64 + pw as u64 / 2) / pw as u64).max(1) as u32)
    } else {
        (((pw as u64 * bh as u64 + ph as u64 / 2) / ph as u64).max(1) as u32, bh)
    };
    ((w - dw) / 2, (h - dh) / 2, dw, dh)
}

/// The picture in a `w` x `h` frame (even sides), its shape kept, all of
/// it visible, on a light border; NV12. Bigger: each frame pixel is the
/// source pixel under it (sharp module edges). Smaller: the average of
/// the source pixels it covers.
pub fn fit(p: &Picture, w: u32, h: u32) -> Vec<u8> {
    let (x0, y0, dw, dh) = placement(p.width, p.height, w, h);
    let mut rgb = Vec::with_capacity(w as usize * h as usize * 3);
    for _ in 0..w as usize * h as usize {
        rgb.extend_from_slice(&BORDER);
    }
    let down = dw < p.width || dh < p.height;
    for y in 0..dh {
        let (sy0, sy1) = ((y as u64 * p.height as u64 / dh as u64) as u32, (((y + 1) as u64 * p.height as u64).div_ceil(dh as u64)) as u32);
        for x in 0..dw {
            let c = if down {
                let (sx0, sx1) = ((x as u64 * p.width as u64 / dw as u64) as u32, (((x + 1) as u64 * p.width as u64).div_ceil(dw as u64)) as u32);
                let (sx1, sy1) = (sx1.clamp(sx0 + 1, p.width), sy1.clamp(sy0 + 1, p.height));
                let mut sum = [0u32; 3];
                for sy in sy0..sy1 {
                    for sx in sx0..sx1 {
                        let q = p.px(sx, sy);
                        for k in 0..3 {
                            sum[k] += q[k] as u32;
                        }
                    }
                }
                let n = (sx1 - sx0) * (sy1 - sy0);
                [((sum[0] + n / 2) / n) as u8, ((sum[1] + n / 2) / n) as u8, ((sum[2] + n / 2) / n) as u8]
            } else {
                // Pixel centers: x + 0.5 in the frame maps into the source.
                let sx = (((2 * x + 1) as u64 * p.width as u64) / (2 * dw as u64)) as u32;
                let sy = (((2 * y + 1) as u64 * p.height as u64) / (2 * dh as u64)) as u32;
                p.px(sx.min(p.width - 1), sy.min(p.height - 1))
            };
            let i = (((y0 + y) * w + x0 + x) * 3) as usize;
            rgb[i..i + 3].copy_from_slice(&c);
        }
    }
    rgb_to_nv12(&rgb, w, h)
}

/// NV12 `src` (`w` x `h`, even sides) turned a quarter: counter-clockwise
/// (`ccw`) or clockwise. The result is `h` x `w`. A short `src`: None.
pub fn rotate_nv12(src: &[u8], w: u32, h: u32, ccw: bool) -> Option<Vec<u8>> {
    let (w, h) = (w as usize, h as usize);
    if src.len() < w * h + w * h / 2 {
        return None;
    }
    // Destination (x, y), dw = h: counter-clockwise takes source
    // (w-1-y, x); clockwise (y, h-1-x).
    let mut out = vec![0u8; w * h + w * h / 2];
    let (dw, dh) = (h, w);
    for y in 0..dh {
        for x in 0..dw {
            let (sx, sy) = if ccw { (w - 1 - y, x) } else { (y, h - 1 - x) };
            out[y * dw + x] = src[sy * w + sx];
        }
    }
    // Chroma: (w/2) x (h/2) pairs, turned the same way.
    let (cw, ch) = (w / 2, h / 2);
    let (uv, ouv) = (&src[w * h..], w * h);
    let (dcw, dch) = (ch, cw);
    for y in 0..dch {
        for x in 0..dcw {
            let (sx, sy) = if ccw { (cw - 1 - y, x) } else { (y, ch - 1 - x) };
            let (s, d) = ((sy * cw + sx) * 2, ouv + (y * dcw + x) * 2);
            out[d] = uv[s];
            out[d + 1] = uv[s + 1];
        }
    }
    Some(out)
}

/// The Mac camera's YUY2 (`w` x `h`, even sides) as NV12.
pub fn yuy2_to_nv12(src: &[u8], w: u32, h: u32) -> Option<Vec<u8>> {
    let (w, h) = (w as usize, h as usize);
    if w % 2 != 0 || h % 2 != 0 || src.len() != w * h * 2 {
        return None;
    }
    let mut out = vec![0u8; nv12_len(w as u32, h as u32)];
    let (ys, uv) = out.split_at_mut(w * h);
    for y in 0..h {
        let row = &src[y * w * 2..(y + 1) * w * 2];
        for x in 0..w {
            ys[y * w + x] = row[x * 2];
        }
        if y % 2 == 0 {
            let next = &src[(y + 1) * w * 2..(y + 2) * w * 2];
            for x in (0..w).step_by(2) {
                let o = (y / 2) * w + x;
                uv[o] = (row[x * 2 + 1] as u16 + next[x * 2 + 1] as u16).div_ceil(2) as u8;
                uv[o + 1] = (row[x * 2 + 3] as u16 + next[x * 2 + 3] as u16).div_ceil(2) as u8;
            }
        }
    }
    Some(out)
}

/// A neutral frame with these lines of text, centered (ASCII; letters
/// shown upper case, what the font lacks as blanks).
pub fn placeholder(w: u32, h: u32, lines: &[&str]) -> Vec<u8> {
    let (wu, hu) = (w as usize, h as usize);
    let mut rgb = Vec::with_capacity(wu * hu * 3);
    for _ in 0..wu * hu {
        rgb.extend_from_slice(&PLACEHOLDER_BG);
    }
    // First line big, the rest half as big.
    let cols = |s: &str| s.chars().count().max(1) as u32 * 6;
    let big = (w * 3 / 4 / cols(lines.first().copied().unwrap_or(""))).clamp(1, h / 16 + 1);
    let small = (big / 2).max(1);
    let scale = |i: usize| if i == 0 { big } else { small.min((w * 9 / 10 / cols(lines[i])).max(1)) };
    let total: u32 = (0..lines.len()).map(|i| scale(i) * 12).sum();
    let mut top = h.saturating_sub(total) / 2;
    for (i, line) in lines.iter().enumerate() {
        let s = scale(i);
        let left = w.saturating_sub(cols(line) * s) / 2;
        for (n, ch) in line.chars().enumerate() {
            let g = glyph(ch);
            for (gy, bits) in g.iter().enumerate() {
                for gx in 0..5 {
                    if bits & (0x10 >> gx) == 0 {
                        continue;
                    }
                    for dy in 0..s {
                        for dx in 0..s {
                            let x = left + (n as u32 * 6 + gx) * s + dx;
                            let y = top + gy as u32 * s + dy;
                            if x < w && y < h {
                                let o = (y as usize * wu + x as usize) * 3;
                                rgb[o..o + 3].copy_from_slice(&PLACEHOLDER_FG);
                            }
                        }
                    }
                }
            }
        }
        top += s * 12;
    }
    rgb_to_nv12(&rgb, w, h)
}

/// 5x7 glyphs, a row a byte (bit 4 leftmost).
fn glyph(c: char) -> [u8; 7] {
    match c.to_ascii_uppercase() {
        'A' => [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'B' => [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
        'C' => [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
        'D' => [0x1e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1e],
        'E' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
        'F' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
        'G' => [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
        'H' => [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        'I' => [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0c],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
        'M' => [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11],
        'O' => [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'P' => [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
        'Q' => [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
        'R' => [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
        'S' => [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
        'T' => [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x15, 0x0a],
        'X' => [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f],
        '0' => [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
        '1' => [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
        '2' => [0x0e, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1f],
        '3' => [0x1f, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0e],
        '4' => [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
        '5' => [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
        '6' => [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e],
        '7' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
        '9' => [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c],
        '.' => [0, 0, 0, 0, 0, 0x0c, 0x0c],
        ',' => [0, 0, 0, 0, 0x0c, 0x04, 0x08],
        ':' => [0, 0x0c, 0x0c, 0, 0x0c, 0x0c, 0],
        '-' => [0, 0, 0, 0x1f, 0, 0, 0],
        '/' => [0, 0x01, 0x02, 0x04, 0x08, 0x10, 0],
        '(' => [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02],
        ')' => [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08],
        '\'' => [0x04, 0x04, 0x08, 0, 0, 0, 0],
        _ => [0; 7],
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn quarter_turns() {
        // 4x2 luma 0..8, chroma 2x1 pairs (10,11) (12,13).
        let src: Vec<u8> = (0..8).chain([10, 11, 12, 13]).collect();
        // Counter-clockwise: the right column becomes the top row.
        let l = rotate_nv12(&src, 4, 2, true).unwrap();
        assert_eq!(&l[..8], &[3, 7, 2, 6, 1, 5, 0, 4]);
        assert_eq!(&l[8..], &[12, 13, 10, 11]);
        let r = rotate_nv12(&src, 4, 2, false).unwrap();
        assert_eq!(&r[..8], &[4, 0, 5, 1, 6, 2, 7, 3]);
        assert_eq!(&r[8..], &[10, 11, 12, 13]);
        // Back and forth: the same frame.
        assert_eq!(rotate_nv12(&l, 2, 4, false).unwrap(), src);
        assert!(rotate_nv12(&src[..5], 4, 2, true).is_none());
    }

    use super::*;

    fn y_at(f: &[u8], w: u32, x: u32, y: u32) -> u8 {
        f[(y * w + x) as usize]
    }

    /// A tiny "QR code": a black and white checkerboard of 2x2 modules.
    fn checker(n: u32) -> Picture {
        let mut rgb = Vec::new();
        for y in 0..n {
            for x in 0..n {
                let v = if (x + y) % 2 == 0 { 0 } else { 255 };
                rgb.extend_from_slice(&[v, v, v]);
            }
        }
        Picture::new(n, n, rgb).unwrap()
    }

    #[test]
    fn pictures_are_checked() {
        assert!(Picture::new(0, 1, vec![]).is_err());
        assert!(Picture::new(MAX_SIDE + 1, 1, vec![0; (MAX_SIDE as usize + 1) * 3]).is_err());
        assert!(Picture::new(2, 2, vec![0; 11]).is_err());
        assert!(Picture::new(2, 2, vec![0; 12]).is_ok());
    }

    #[test]
    fn placement_keeps_shape_and_margin() {
        // Square into 16:9: height-bound, centered, margin of h/12.
        assert_eq!(placement(100, 100, 1280, 720), (340, 60, 600, 600));
        // Wide into 4:3: width-bound.
        let (x, y, w, h) = placement(400, 100, 640, 480);
        assert_eq!((x, w), (40, 560));
        assert_eq!((y, h), (170, 140));
        // Tiny frames: no overflow.
        let (x, y, w, h) = placement(1, 1000, 2, 2);
        assert!(x + w <= 2 && y + h <= 2 && w >= 1 && h >= 1);
    }

    #[test]
    fn upscaled_modules_stay_sharp_and_unmirrored() {
        let p = checker(8);
        let (w, h) = (640, 480);
        let f = fit(&p, w, h);
        assert_eq!(f.len(), nv12_len(w, h));
        let (x0, y0, dw, _) = placement(8, 8, w, h);
        let m = dw / 8; // 50 px a module
        // Only black or white inside (no blur), border light gray.
        for y in y0..y0 + dw {
            for x in x0..x0 + dw {
                let v = y_at(&f, w, x, y);
                assert!(v == 0 || v == 255, "({x},{y}) = {v}");
            }
        }
        assert_eq!(y_at(&f, w, 0, 0), 0xee);
        // Top left module black, the next one right white: not mirrored.
        assert_eq!(y_at(&f, w, x0 + m / 2, y0 + m / 2), 0);
        assert_eq!(y_at(&f, w, x0 + m + m / 2, y0 + m / 2), 255);
        // Gray: no color.
        assert!(f[(w * h) as usize..].iter().all(|&c| c == 128));
    }

    #[test]
    fn downscaling_averages() {
        // 1000x1000 checkerboard of single pixels into 640x480: gray.
        let p = checker(1000);
        let f = fit(&p, 640, 480);
        let (x0, y0, dw, dh) = placement(1000, 1000, 640, 480);
        let v = y_at(&f, 640, x0 + dw / 2, y0 + dh / 2);
        assert!((100..=155).contains(&v), "{v}");
    }

    #[test]
    fn colors_convert() {
        let red = Picture::new(2, 2, [255, 0, 0].repeat(4)).unwrap();
        let f = fit(&red, 64, 64);
        let (x0, y0, ..) = placement(2, 2, 64, 64);
        assert_eq!(y_at(&f, 64, x0 + 1, y0 + 1), 76);
        // The frame's center: chroma row 16, pair at column 32.
        let uv = 64 * 64 + 16 * 64 + 32;
        assert_eq!((f[uv], f[uv + 1]), (85, 255));
    }

    #[test]
    fn yuy2_converts() {
        // 2x2: Y 1 2 / 3 4, U 10 / 30, V 20 / 40.
        let src = [1, 10, 2, 20, 3, 30, 4, 40];
        assert_eq!(yuy2_to_nv12(&src, 2, 2).unwrap(), vec![1, 2, 3, 4, 20, 30]);
        assert_eq!(yuy2_to_nv12(&src[..6], 2, 2), None);
        assert_eq!(yuy2_to_nv12(&[0; 6], 3, 1), None);
    }

    #[test]
    fn placeholder_has_text_on_gray() {
        let f = placeholder(640, 480, &["No image set", "vroom android camera VM image FILE"]);
        assert_eq!(f.len(), nv12_len(640, 480));
        let ys = &f[..640 * 480];
        let bg = ys[0];
        assert!((80..120).contains(&bg), "neutral, not black: {bg}");
        assert!(ys.iter().filter(|&&v| v > 200).count() > 1000, "text drawn");
        // Odd input never panics.
        placeholder(2, 2, &["\u{1F600}", ""]);
        placeholder(64, 64, &[]);
    }
}
