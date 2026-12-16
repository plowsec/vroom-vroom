//! Google's prebuilt Cuttlefish images from ci.android.com: the latest
//! build id, the image zip (size and CRC32C checked against what Google
//! Cloud Storage reports), the files we need out of it.

use std::path::{Path, PathBuf};

pub const BRANCH: &str = "aosp-android-latest-release";
pub const TARGET: &str = "aosp_cf_arm64_only_phone-userdebug";
const CI: &str = "https://ci.android.com/builds";

/// What we take out of the zip. `pvmfw.img` is optional.
pub const FILES: &[&str] = &[
    "boot.img",
    "init_boot.img",
    "vendor_boot.img",
    "super.img",
    "vbmeta.img",
    "vbmeta_system.img",
    "vbmeta_system_dlkm.img",
    "vbmeta_vendor_dlkm.img",
    "pvmfw.img",
    "android-info.txt",
];

/// The image zip is about 1.3 GB; refuse anything absurd.
const MAX_ZIP: u64 = 8 << 30;

fn curl(args: &[&str]) -> Result<Vec<u8>, String> {
    let o = std::process::Command::new("curl").args(["-sS", "--retry", "3", "--proto", "=https"]).args(args).output().map_err(|e| format!("curl: {e}"))?;
    if o.status.success() {
        Ok(o.stdout)
    } else {
        Err(format!("download failed: {}", String::from_utf8_lossy(&o.stderr).trim()))
    }
}

/// A build id: digits only.
pub fn valid_build(b: &str) -> bool {
    !b.is_empty() && b.len() <= 20 && b.bytes().all(|c| c.is_ascii_digit())
}

/// The build id in a ci.android.com redirect
/// (`/builds/submitted/<bid>/<target>/latest/...`).
pub fn build_from_location(loc: &str) -> Option<String> {
    let rest = loc.split("/builds/submitted/").nth(1)?;
    let bid = rest.split('/').next()?;
    valid_build(bid).then(|| bid.to_string())
}

/// The latest build of `TARGET` on `BRANCH`. ci.android.com answers a
/// GET (not HEAD) with a redirect naming it.
pub fn latest_build() -> Result<String, String> {
    let url = format!("{CI}/latest/branches/{BRANCH}/targets/{TARGET}/view/BUILD_INFO");
    let out = curl(&["-o", "/dev/null", "-w", "%{redirect_url}", &url])?;
    let loc = String::from_utf8_lossy(&out).into_owned();
    build_from_location(&loc).ok_or_else(|| format!("ci.android.com: no build id in the redirect {loc:?}"))
}

pub fn zip_name(build: &str) -> String {
    format!("{}-img-{build}.zip", TARGET.trim_end_matches("-userdebug"))
}

fn artifact_url(build: &str, file: &str) -> String {
    format!("{CI}/submitted/{build}/{TARGET}/latest/raw/{file}")
}

/// Size and CRC32C Google Cloud Storage gives for the file a redirect
/// leads to (headers `content-length`, `x-goog-hash: crc32c=<base64>`).
fn remote_info(url: &str) -> Result<(u64, Option<u32>), String> {
    let out = curl(&["-o", "/dev/null", "-w", "%{redirect_url}", url])?;
    let storage = String::from_utf8_lossy(&out).into_owned();
    if !storage.starts_with("https://storage.googleapis.com/") {
        return Err(format!("ci.android.com: unexpected redirect for {url}"));
    }
    let head = String::from_utf8_lossy(&curl(&["-I", &storage])?).into_owned();
    parse_info(&head).ok_or_else(|| "storage.googleapis.com: no content-length".into())
}

pub(crate) fn parse_info(head: &str) -> Option<(u64, Option<u32>)> {
    let mut size = None;
    let mut crc = None;
    for l in head.lines() {
        let Some((k, v)) = l.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        if k == "content-length" {
            size = v.parse().ok();
        } else if k == "x-goog-hash" {
            if let Some(b) = v.strip_prefix("crc32c=") {
                crc = base64_u32(b);
            }
        }
    }
    Some((size?, crc))
}

/// 4 bytes from 8 base64 characters (big endian, as GCS sends CRC32C).
fn base64_u32(s: &str) -> Option<u32> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let b = s.as_bytes();
    if b.len() != 8 || &b[6..] != b"==" {
        return None;
    }
    let mut n: u64 = 0;
    for &c in &b[..6] {
        n = n << 6 | val(c)? as u64;
    }
    // 36 bits, the last 4 padding.
    Some((n >> 4) as u32)
}

/// CRC-32C (Castagnoli), as Google Cloud Storage reports it.
pub struct Crc32c {
    table: [u32; 256],
    crc: u32,
}

impl std::fmt::Debug for Crc32c {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Crc32c({:08x})", !self.crc)
    }
}

impl Default for Crc32c {
    fn default() -> Self {
        let mut table = [0u32; 256];
        for (i, t) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0x82f6_3b78 ^ (c >> 1) } else { c >> 1 };
            }
            *t = c;
        }
        Crc32c { table, crc: !0 }
    }
}

impl Crc32c {
    pub fn update(&mut self, b: &[u8]) {
        let mut c = self.crc;
        for &x in b {
            c = self.table[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8);
        }
        self.crc = c;
    }
    pub fn value(&self) -> u32 {
        !self.crc
    }
}

fn file_crc32c(p: &Path) -> Result<u32, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut c = Crc32c::default();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("{}: {e}", p.display()))?;
        if n == 0 {
            return Ok(c.value());
        }
        c.update(&buf[..n]);
    }
}

/// The image zip of `build` in `dir` (made if needed), downloaded unless
/// a complete one is there.
pub fn download(build: &str, dir: &Path, progress: &mut dyn FnMut(&str)) -> Result<PathBuf, String> {
    if !valid_build(build) {
        return Err(format!("build id {build:?}: digits only"));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let name = zip_name(build);
    let url = artifact_url(build, &name);
    let (size, crc) = remote_info(&url)?;
    if size > MAX_ZIP {
        return Err(format!("{name}: {size} bytes, more than expected"));
    }
    let path = dir.join(&name);
    if std::fs::symlink_metadata(&path).map(|m| m.is_file() && m.len() == size).unwrap_or(false) {
        return Ok(path);
    }
    progress(&format!("Downloading Android build {build} ({} MB)", size / 1_000_000));
    let part = dir.join(format!("{name}.part"));
    curl(&["-fL", "--max-filesize", &MAX_ZIP.to_string(), "-o", &part.to_string_lossy(), &url])?;
    let got = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    if got != size {
        let _ = std::fs::remove_file(&part);
        return Err(format!("{name}: got {got} bytes, expected {size}"));
    }
    if let Some(want) = crc {
        progress("Checking the download");
        if file_crc32c(&part)? != want {
            let _ = std::fs::remove_file(&part);
            return Err(format!("{name}: CRC32C doesn't match what Google reports"));
        }
    }
    std::fs::rename(&part, &path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

/// Extract `FILES` from the zip into `dir` (a new folder). Only regular
/// files come out (unzip is told the names; links are refused after).
pub fn extract(zip: &Path, dir: &Path) -> Result<(), String> {
    std::fs::create_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let o = std::process::Command::new("/usr/bin/unzip")
        .arg("-qq")
        .arg("-o")
        .arg(zip)
        .args(FILES)
        .arg("-d")
        .arg(dir)
        .output()
        .map_err(|e| format!("unzip: {e}"))?;
    // 11: some names weren't in the zip (pvmfw.img is optional).
    if !o.status.success() && o.status.code() != Some(11) {
        return Err(format!("unzip {}: {}", zip.display(), String::from_utf8_lossy(&o.stderr).trim()));
    }
    check_images(dir)
}

/// The image folder has what we need, as regular files.
pub fn check_images(dir: &Path) -> Result<(), String> {
    for f in FILES {
        let p = dir.join(f);
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Err(format!("{}: not a regular file", p.display())),
            Err(_) if *f == "pvmfw.img" || *f == "android-info.txt" => {}
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    Ok(())
}

/// The images of `build` (default: the latest), downloaded and extracted
/// under `cache`/android/<build>/ unless already there. Returns the
/// folder holding them, and the build id.
pub fn images(cache: &Path, build: Option<&str>, progress: &mut dyn FnMut(&str)) -> Result<(PathBuf, String), String> {
    let build = match build {
        Some(b) => b.to_string(),
        None => {
            progress("Looking up the latest Android build");
            latest_build()?
        }
    };
    if !valid_build(&build) {
        return Err(format!("build id {build:?}: digits only"));
    }
    let dir = cache.join("android").join(&build);
    let img = dir.join("img");
    if check_images(&img).is_ok() {
        return Ok((img, build));
    }
    let zip = download(&build, &dir, progress)?;
    progress("Extracting the images");
    if img.exists() {
        return Err(format!("{} is incomplete: remove it and try again", img.display()));
    }
    extract(&zip, &img)?;
    Ok((img, build))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ids() {
        assert_eq!(build_from_location("/builds/submitted/17174557/aosp_cf_arm64_only_phone-userdebug/latest/view/BUILD_INFO").as_deref(), Some("17174557"));
        assert_eq!(build_from_location("https://ci.android.com/builds/submitted/123/x").as_deref(), Some("123"));
        assert_eq!(build_from_location("/builds/submitted/12a3/x"), None);
        assert_eq!(build_from_location("/elsewhere"), None);
        assert!(!valid_build("../1"));
        assert_eq!(zip_name("17174557"), "aosp_cf_arm64_only_phone-img-17174557.zip");
    }

    #[test]
    fn storage_headers() {
        let h = "HTTP/2 200\r\ncontent-length: 1314229765\r\nx-goog-hash: crc32c=Cma4Ww==\r\nx-goog-hash: md5=BeHiM4w892ve+WDYbOlRxg==\r\n";
        assert_eq!(parse_info(h), Some((1314229765, Some(0x0a66_b85b))));
        assert_eq!(parse_info("HTTP/2 200\r\n"), None);
        assert_eq!(base64_u32("AAAAAA=="), Some(0));
        assert_eq!(base64_u32("/////w=="), Some(u32::MAX));
        assert_eq!(base64_u32("bad"), None);
    }

    #[test]
    fn crc32c_known_value() {
        let mut c = Crc32c::default();
        c.update(b"123456789");
        assert_eq!(c.value(), 0xe306_9283);
    }
}
