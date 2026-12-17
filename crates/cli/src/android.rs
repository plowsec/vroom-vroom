//! Android VMs: `vroom new NAME --os android` (vroom_tools::android), and
//! `vroom android` helpers.

use std::path::PathBuf;

use clap::Subcommand;
use vroom_tools::android::{self, bootconfig};

#[derive(Debug, Subcommand)]
pub enum AndroidCmd {
    /// Write an initrd with a bootconfig appended (what the VMM does at
    /// start), for other VMMs: QEMU's -initrd.
    Initrd {
        /// The VM's initrd.img.
        initrd: PathBuf,
        /// The VM's bootconfig (key = value lines).
        bootconfig: PathBuf,
        /// Where to write it.
        #[arg(short, long)]
        out: PathBuf,
    },
    /// The latest Android build id on ci.android.com.
    Latest,
    /// What a running VM's camera shows ([virtual_camera]): a picture,
    /// the Mac's camera, or nothing.
    Camera {
        /// VM definition (TOML), or the name of one of the app's VMs.
        vm: String,
        #[command(subcommand)]
        what: crate::android_camera::CameraCmdArg,
    },
}

pub fn run(c: AndroidCmd) -> Result<(), String> {
    match c {
        AndroidCmd::Initrd { initrd, bootconfig, out } => {
            let mut b = std::fs::read(&initrd).map_err(|e| format!("{}: {e}", initrd.display()))?;
            let text = std::fs::read_to_string(&bootconfig).map_err(|e| format!("{}: {e}", bootconfig.display()))?;
            // Checked the way we wrote it.
            bootconfig::render(&bootconfig::parse(&text)?)?;
            bootconfig::append(&mut b, &text)?;
            std::fs::write(&out, &b).map_err(|e| format!("{}: {e}", out.display()))
        }
        AndroidCmd::Camera { vm, what } => crate::android_camera::run(&vm, what),
        AndroidCmd::Latest => {
            println!("{}", android::fetch::latest_build()?);
            Ok(())
        }
    }
}

/// Settings `vroom new --os android` takes.
#[derive(Debug)]
pub struct New {
    pub name: String,
    pub dir: PathBuf,
    pub cpus: Option<u32>,
    pub memory_mib: Option<u64>,
    /// userdata size, bytes.
    pub userdata: u64,
    /// A folder of images, or the image zip.
    pub image: Option<PathBuf>,
    pub build: Option<String>,
    pub cache: Option<PathBuf>,
    pub screen: Option<String>,
    pub dpi: Option<u32>,
    pub selinux_permissive: bool,
}

fn screen(s: &str) -> Result<(u32, u32), String> {
    let (w, h) = s.split_once('x').ok_or("--screen: WIDTHxHEIGHT, e.g. 720x1280")?;
    let n = |v: &str| v.parse::<u32>().ok().filter(|n| (320..=4096).contains(n));
    Ok((n(w).ok_or("--screen: width 320 to 4096")?, n(h).ok_or("--screen: height 320 to 4096")?))
}

pub fn new(a: New) -> Result<(), String> {
    let (width, height) = screen(a.screen.as_deref().unwrap_or("720x1280"))?;
    let memory_mib = a.memory_mib.unwrap_or(4096);
    if memory_mib < 2048 {
        return Err("Android needs 2048 MiB of memory or more".into());
    }
    let mut spec = android::Spec {
        name: a.name.clone(),
        dir: a.dir.join(&a.name),
        cpus: a.cpus.unwrap_or(4),
        memory_mib,
        userdata: a.userdata,
        width,
        height,
        adb_port: android::adb_port(&[]),
        knobs: bootconfig::Knobs { dpi: a.dpi.unwrap_or(320), memory_mib, selinux_permissive: a.selinux_permissive, ..bootconfig::Knobs::default() },
        build: "local".into(),
    };
    if spec.dir.exists() {
        return Err(format!("{} exists already", spec.dir.display()));
    }
    let mut say = |s: &str| println!("{s}");
    let cfg = match a.image {
        Some(p) if p.is_dir() => android::create(&p, &spec, &mut say)?,
        Some(zip) => {
            // Extracted beside the VM, then removed file by file.
            let tmp = a.dir.join(format!(".{}-images", a.name));
            say("Extracting the images");
            let r = android::fetch::extract(&zip, &tmp).and_then(|()| android::create(&tmp, &spec, &mut say));
            for f in android::fetch::FILES {
                let _ = std::fs::remove_file(tmp.join(f));
            }
            let _ = std::fs::remove_dir(&tmp);
            r?
        }
        None => {
            let cache = a.cache.unwrap_or_else(cache_dir);
            let (images, build) = android::fetch::images(&cache, a.build.as_deref(), &mut say)?;
            spec.build = build;
            android::create(&images, &spec, &mut say)?
        }
    };
    println!("created {}", cfg.display());
    println!("adb: adb connect localhost:{}", spec.adb_port);
    Ok(())
}

fn cache_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"));
    if cfg!(target_os = "macos") {
        home.join("Library/Caches/vroom")
    } else {
        home.join(".cache/vroom")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screens() {
        assert_eq!(screen("720x1280"), Ok((720, 1280)));
        assert!(screen("720").is_err());
        assert!(screen("10x1280").is_err());
        assert!(screen("720x99999").is_err());
    }
}
