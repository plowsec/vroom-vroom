//! The virtual camera (`[virtual_camera]`): a virtio-media camera whose
//! picture we pick. Sources:
//! - image: a still picture the user gave (`vroom android camera VM image
//!   FILE`, the window), fitted whole into each frame;
//! - mac: the Mac's camera through the camera helper, with its gates
//!   (VM file allows it, window open, macOS permission);
//! - off: a placeholder saying no picture is set.
//!
//! The choice and the picture survive VMM restarts (suspend, resume):
//! `<state>/camera/source` and `picture.png`, written by us, checked when
//! read back like anything in the state dir.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use vroom_devices::usb::uvc::CameraFeed;
use vroom_display::{CameraCmd, CameraSource, CameraState, ToViewer};
use vroom_hv::Vm;
use vroom_memory::{GuestAddress, GuestMemory};
use vroom_virtio::devices::media::cam::{FrameSource, CAM_WINDOW};
use vroom_virtio::devices::media::WindowPlacer;

use crate::camera::CameraHelper;
use crate::display::ViewerTx;
use crate::vcam_pic::{self, Picture};
use crate::Result;

/// Biggest `picture.png` we read back.
const PNG_MAX: u64 = 64 << 20;

/// This VMM's virtual camera, for the control and viewer sockets.
static CAMERA: OnceLock<Arc<VirtualCamera>> = OnceLock::new();

/// A command from the control socket or the viewer: what the camera
/// shows now.
pub(crate) fn command(cmd: CameraCmd) -> CameraState {
    match CAMERA.get() {
        Some(c) => c.command(cmd),
        None => CameraState { error: "this VM has no virtual camera ([virtual_camera] in the VM file)".into(), ..CameraState::default() },
    }
}

/// A frame cached for one size of one source.
struct Cached {
    key: (u64, u32, u32),
    nv12: Arc<Vec<u8>>,
}

struct St {
    source: CameraSource,
    picture: Option<Arc<Picture>>,
    /// Bumped when what's shown changes (cache key).
    gen: u64,
    cache: Option<Cached>,
    streaming: Option<(u32, u32, u32)>,
    viewer: Option<ViewerTx>,
}

pub(crate) struct VirtualCamera {
    st: Mutex<St>,
    dir: PathBuf,
    front: bool,
    /// The Mac's camera, when the VM file allows it.
    mac: Option<(Arc<CameraHelper>, Arc<CameraFeed>)>,
    /// The sensor orientation the guest's HAL reports now (Android: 90
    /// back, 270 front, once vroom's config is in place): frames are the
    /// upright picture turned back by it, so apps that turn them by the
    /// orientation (all phone apps) show it upright and unstretched.
    turned: Mutex<Option<Turned>>,
}

type Turned = Arc<dyn Fn() -> Option<u32> + Send + Sync>;

impl VirtualCamera {
    /// The camera, its saved source and picture back (if any). Becomes
    /// what `command` talks to.
    pub fn new(state_dir: &Path, cfg: vroom_config::VirtualCamera, test: bool) -> Result<Arc<VirtualCamera>> {
        let mac = if cfg.mac {
            let feed = Arc::new(CameraFeed::default());
            Some((CameraHelper::spawn(feed.clone(), test)?, feed))
        } else {
            None
        };
        let dir = state_dir.join("camera");
        let (mut source, picture) = load(&dir);
        if source == CameraSource::Mac && mac.is_none() {
            source = CameraSource::Off;
        }
        if source == CameraSource::Image && picture.is_none() {
            source = CameraSource::Off;
        }
        log::info!("camera: virtual, {:?}, source {source:?}{}", cfg.facing, if cfg.mac { ", Mac camera allowed" } else { "" });
        let me = Arc::new(VirtualCamera {
            st: Mutex::new(St { source, picture: picture.map(Arc::new), gen: 1, cache: None, streaming: None, viewer: None }),
            dir,
            front: cfg.facing == vroom_config::Facing::Front,
            mac,
            turned: Mutex::new(None),
        });
        if let Some((h, _)) = &me.mac {
            h.run_with(Arc::new(|| {}))?;
        }
        let _ = CAMERA.set(me.clone());
        Ok(me)
    }

    /// Where the HAL's sensor orientation comes from (Android).
    pub fn set_turned(&self, f: Turned) {
        *self.turned.lock().unwrap_or_else(|e| e.into_inner()) = Some(f);
    }

    /// The Mac camera's helper (its window gate).
    pub fn helper(&self) -> Option<Arc<CameraHelper>> {
        self.mac.as_ref().map(|(h, _)| h.clone())
    }

    pub fn set_viewer(&self, tx: ViewerTx) {
        let st = self.state();
        let mut s = self.lock();
        s.viewer = Some(tx.clone());
        drop(s);
        tx.send(&ToViewer::CameraState(st));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn state(&self) -> CameraState {
        let s = self.lock();
        let (width, height) = match (&s.picture, s.source) {
            (Some(p), CameraSource::Image) => (p.width, p.height),
            _ => (0, 0),
        };
        CameraState { source: s.source, width, height, streaming: s.streaming, mac_allowed: self.mac.is_some(), front: self.front, error: String::new() }
    }

    fn command(&self, cmd: CameraCmd) -> CameraState {
        let mut error = String::new();
        match cmd {
            CameraCmd::Status => {}
            CameraCmd::Image { width, height, rgb } => match Picture::new(width, height, rgb) {
                Ok(p) => {
                    let p = Arc::new(p);
                    self.set(CameraSource::Image, Some(p.clone()));
                    log::info!("camera: picture {width}x{height}");
                    if let Err(e) = save_picture(&self.dir, &p) {
                        log::warn!("camera: picture not kept for the next start: {e}");
                    }
                }
                Err(e) => error = e,
            },
            CameraCmd::Mac if self.mac.is_none() => error = "the VM file doesn't allow the Mac's camera ([virtual_camera] mac = true)".into(),
            CameraCmd::Mac => self.set(CameraSource::Mac, None),
            CameraCmd::Off => self.set(CameraSource::Off, None),
        }
        let mut st = self.state();
        st.error = error;
        let v = self.lock().viewer.clone();
        if let Some(v) = v {
            v.send(&ToViewer::CameraState(st.clone()));
        }
        st
    }

    fn set(&self, source: CameraSource, picture: Option<Arc<Picture>>) {
        let mut s = self.lock();
        let was = s.source;
        s.source = source;
        if picture.is_some() {
            s.picture = picture;
        }
        s.gen += 1;
        s.cache = None;
        drop(s);
        log::info!("camera: source {source:?}");
        if was == CameraSource::Mac && source != CameraSource::Mac {
            if let Some((_, feed)) = &self.mac {
                feed.stop();
            }
        }
        if let Err(e) = save_source(&self.dir, source) {
            log::warn!("camera: source not kept for the next start: {e}");
        }
    }

    /// A placeholder or picture frame, cached per size (`w` may carry a
    /// turn in its top bits).
    fn cached(&self, w: u32, h: u32, make: impl FnOnce() -> Vec<u8>) -> Arc<Vec<u8>> {
        let key = (self.lock().gen, w, h);
        if let Some(c) = self.lock().cache.as_ref().filter(|c| c.key == key) {
            return c.nv12.clone();
        }
        let nv12 = Arc::new(make());
        let mut s = self.lock();
        if s.gen == key.0 {
            s.cache = Some(Cached { key, nv12: nv12.clone() });
        }
        nv12
    }

    fn mac_frame(&self, w: u32, h: u32, fps: u32) -> Arc<Vec<u8>> {
        let Some((helper, feed)) = &self.mac else { return self.cached(w, h, || vcam_pic::placeholder(w, h, &["No image set"])) };
        let (Ok(w16), Ok(h16)) = (u16::try_from(w), u16::try_from(h)) else { return self.cached(w, h, || vcam_pic::placeholder(w, h, &["Mac camera"])) };
        feed.demand(w16, h16, fps);
        if let Some((seq, yuy2)) = feed.latest(w16, h16) {
            // Frame numbers start at 1: offset them away from gen values.
            let key = (u64::MAX - seq, w, h);
            if let Some(c) = self.lock().cache.as_ref().filter(|c| c.key == key) {
                return c.nv12.clone();
            }
            if let Some(nv12) = vcam_pic::yuy2_to_nv12(&yuy2, w, h) {
                let nv12 = Arc::new(nv12);
                self.lock().cache = Some(Cached { key, nv12: nv12.clone() });
                return nv12;
            }
        }
        let why = helper.problem().unwrap_or(if helper.window_open() { "Starting..." } else { "Open the VM's window to use it" });
        // Cached under the reason too: it changes on its own.
        let tag = why.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3));
        let key = (self.lock().gen ^ tag, w, h);
        if let Some(c) = self.lock().cache.as_ref().filter(|c| c.key == key) {
            return c.nv12.clone();
        }
        let nv12 = Arc::new(vcam_pic::placeholder(w, h, &["Mac camera", why]));
        self.lock().cache = Some(Cached { key, nv12: nv12.clone() });
        nv12
    }
}

impl FrameSource for VirtualCamera {
    fn frame(&self, w: u32, h: u32, fps: u32) -> Option<Arc<Vec<u8>>> {
        let (source, picture, was) = {
            let mut s = self.lock();
            let was = s.streaming.replace((w, h, fps));
            (s.source, s.picture.clone(), was)
        };
        if was != Some((w, h, fps)) {
            let st = self.state();
            if let Some(v) = self.lock().viewer.clone() {
                v.send(&ToViewer::CameraState(st));
            }
        }
        if w < 2 || h < 2 || w > vcam_pic::MAX_SIDE || h > vcam_pic::MAX_SIDE {
            return None;
        }
        // Turned: the upright picture made at h x w, then turned back
        // (90: counter-clockwise; 270: clockwise).
        let turn = self.turned.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|f| f()).filter(|t| *t == 90 || *t == 270);
        let (cw, ch, code) = match turn {
            Some(t) => (h, w, if t == 90 { 1u32 } else { 2 }),
            None => (w, h, 0),
        };
        let back = move |f: Vec<u8>| if code == 0 { f } else { vcam_pic::rotate_nv12(&f, cw, ch, code == 1).unwrap_or_default() };
        let frame = match (source, picture) {
            (CameraSource::Image, Some(p)) => self.cached(w | code << 28, h, || back(vcam_pic::fit(&p, cw, ch))),
            (CameraSource::Mac, _) => {
                let f = self.mac_frame(cw, ch, fps);
                if code == 0 {
                    f
                } else {
                    Arc::new(back(f.to_vec()))
                }
            }
            _ => self.cached(w | code << 28, h, || back(vcam_pic::placeholder(cw, ch, &["No image set", "vroom android camera VM image FILE"]))),
        };
        (frame.len() >= vcam_pic::nv12_len(w, h)).then_some(frame)
    }

    fn stopped(&self) {
        self.lock().streaming = None;
        if let Some((_, feed)) = &self.mac {
            feed.stop();
        }
        let st = self.state();
        if let Some(v) = self.lock().viewer.clone() {
            v.send(&ToViewer::CameraState(st));
        }
    }
}

fn save_source(dir: &Path, s: CameraSource) -> std::io::Result<()> {
    vroom_state::hostile::ensure_dir(dir, 0o700)?;
    let word = match s {
        CameraSource::Off => "off",
        CameraSource::Image => "image",
        CameraSource::Mac => "mac",
    };
    vroom_state::hostile::write_atomic(&dir.join("source"), word.as_bytes(), 0o600)
}

fn save_picture(dir: &Path, p: &Picture) -> std::io::Result<()> {
    vroom_state::hostile::ensure_dir(dir, 0o700)?;
    let mut out = Vec::new();
    let mut enc = png::Encoder::new(&mut out, p.width, p.height);
    enc.set_color(png::ColorType::Rgb);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::Fast);
    let mut w = enc.write_header().map_err(std::io::Error::other)?;
    w.write_image_data(&p.rgb).map_err(std::io::Error::other)?;
    w.finish().map_err(std::io::Error::other)?;
    vroom_state::hostile::write_atomic(&dir.join("picture.png"), &out, 0o600)
}

/// The saved source and picture; anything odd counts as none.
fn load(dir: &Path) -> (CameraSource, Option<Picture>) {
    let source = match vroom_state::hostile::read_small(&dir.join("source"), 16).as_deref() {
        Ok(b"image") => CameraSource::Image,
        Ok(b"mac") => CameraSource::Mac,
        _ => CameraSource::Off,
    };
    if source != CameraSource::Image {
        return (source, None);
    }
    let picture = vroom_state::hostile::read_small(&dir.join("picture.png"), PNG_MAX).ok().and_then(|b| match decode_png(&b) {
        Ok(p) => Some(p),
        Err(e) => {
            log::warn!("camera: saved picture: {e}");
            None
        }
    });
    (source, picture)
}

/// Our own PNG back: 8-bit RGB, within the picture limits.
pub(crate) fn decode_png(b: &[u8]) -> std::result::Result<Picture, String> {
    let mut d = png::Decoder::new_with_limits(std::io::Cursor::new(b), png::Limits { bytes: (vcam_pic::MAX_PIXELS * 4) as usize });
    d.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut r = d.read_info().map_err(|e| e.to_string())?;
    let (w, h) = (r.info().width, r.info().height);
    if w == 0 || h == 0 || w > vcam_pic::MAX_SIDE || h > vcam_pic::MAX_SIDE || w as u64 * h as u64 > vcam_pic::MAX_PIXELS {
        return Err(format!("{w}x{h}: too big"));
    }
    let mut buf = vec![0u8; r.output_buffer_size()];
    let f = r.next_frame(&mut buf).map_err(|e| e.to_string())?;
    let px = &buf[..f.buffer_size()];
    let rgb: Vec<u8> = match f.color_type {
        png::ColorType::Rgb => px.to_vec(),
        png::ColorType::Rgba => px.as_chunks::<4>().0.iter().flat_map(|c| [c[0], c[1], c[2]]).collect(),
        png::ColorType::Grayscale => px.iter().flat_map(|&g| [g, g, g]).collect(),
        png::ColorType::GrayscaleAlpha => px.as_chunks::<2>().0.iter().flat_map(|c| [c[0], c[0], c[0]]).collect(),
        png::ColorType::Indexed => return Err("indexed PNG".into()),
    };
    Picture::new(w, h, rgb)
}

/// A new [`VirtualCamera`] and the device it feeds.
pub(crate) fn device(vm: &Arc<dyn Vm>, state_dir: &Path, cfg: vroom_config::VirtualCamera) -> Result<(Arc<VirtualCamera>, Box<dyn vroom_virtio::VirtioDevice>)> {
    use vroom_virtio::devices::media::cam::{Camera, Facing};
    let test = std::env::var_os("VROOM_CAMERA_TEST").is_some_and(|v| v == "1");
    let cam = VirtualCamera::new(state_dir, cfg, test)?;
    let (window, mem) = CamWindow::new(vm.clone())?;
    let facing = if cfg.facing == vroom_config::Facing::Front { Facing::Front } else { Facing::Back };
    Ok((cam.clone(), Box::new(Camera::new(cam, facing, mem, window))))
}

/// The camera's buffers: [`CAM_WINDOW`] bytes of ours, mapped into the
/// guest where it puts the device's shared memory region (as the video
/// decoder's window).
pub(crate) struct CamWindow {
    vm: Arc<dyn Vm>,
    mem: GuestMemory,
    at: Mutex<Option<u64>>,
}

impl CamWindow {
    pub fn new(vm: Arc<dyn Vm>) -> Result<(Arc<CamWindow>, GuestMemory)> {
        let mem = GuestMemory::new_shared(&[(GuestAddress(0), CAM_WINDOW)])?;
        Ok((Arc::new(CamWindow { vm, mem: mem.clone(), at: Mutex::new(None) }), mem))
    }
}

impl WindowPlacer for CamWindow {
    fn place(&self, gpa: u64) {
        // A BAR sits at a multiple of its size, where device windows go.
        if gpa == 0 || !gpa.is_multiple_of(CAM_WINDOW) || gpa.checked_add(CAM_WINDOW).is_none() || !crate::machine::in_pci_window(gpa, CAM_WINDOW) {
            return;
        }
        let mut at = self.at.lock().unwrap_or_else(|e| e.into_inner());
        if *at == Some(gpa) {
            return;
        }
        if let Some(old) = at.take() {
            let _ = self.vm.unmap_host(old, CAM_WINDOW);
        }
        let Some(r) = self.mem.regions().next() else { return };
        // SAFETY: `mem` is ours and kept (in self) as long as the mapping:
        // removed above before a new one, and the VM goes before us.
        #[allow(unsafe_code)]
        match unsafe { self.vm.map_host(gpa, r.host_ptr(), CAM_WINDOW) } {
            Ok(()) => *at = Some(gpa),
            Err(e) => log::warn!("camera: can't map the buffer window at {gpa:#x}: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picture_and_source_survive_a_restart() {
        let tmp = std::env::temp_dir().join(format!("vroom-vcam-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let dir = tmp.join("camera");
        assert_eq!(load(&dir), (CameraSource::Off, None));
        let p = Picture::new(3, 2, (0..18).collect()).unwrap();
        save_picture(&dir, &p).unwrap();
        save_source(&dir, CameraSource::Image).unwrap();
        assert_eq!(load(&dir), (CameraSource::Image, Some(p)));
        save_source(&dir, CameraSource::Mac).unwrap();
        assert_eq!(load(&dir), (CameraSource::Mac, None));
        // Junk in the files: none.
        std::fs::write(dir.join("source"), b"image").unwrap();
        std::fs::write(dir.join("picture.png"), b"not a png").unwrap();
        assert_eq!(load(&dir), (CameraSource::Image, None));
        for f in ["source", "picture.png"] {
            std::fs::remove_file(dir.join(f)).unwrap();
        }
        std::fs::remove_dir(&dir).unwrap();
        std::fs::remove_dir(&tmp).unwrap();
    }

    #[test]
    fn no_camera_says_so() {
        // No VirtualCamera::new in this test binary's process.
        if CAMERA.get().is_none() {
            assert!(!command(CameraCmd::Status).error.is_empty());
        }
    }
}
