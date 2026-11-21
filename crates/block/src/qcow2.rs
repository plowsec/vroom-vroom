//! qcow2 (v2 read, v3 read/write).
//!
//! Supported: standard clusters, zero clusters, compressed clusters (read),
//! backing files, cluster allocation with 16-bit refcounts.
//! Not supported (refused at open): encryption, external data files,
//! extended L2, internal snapshots on writable images, dirty images.
//!
//! The header comes from a file the user may have downloaded: every field
//! is range-checked, and backing files must live in allowed directories.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use crate::{check_range, open_file, segs_len, sub_segs, DiskImage, Error, Format, GuestMemory, GuestSegs, Result, SyncMode};

pub const MAGIC: u32 = 0x5146_49fb; // "QFI\xfb"
const L1_COPIED: u64 = 1 << 63;
const L2_COPIED: u64 = 1 << 63;
const L2_COMPRESSED: u64 = 1 << 62;
const L2_ZERO: u64 = 1;
const OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

const INCOMPAT_DIRTY: u64 = 1;
const INCOMPAT_CORRUPT: u64 = 2;
const INCOMPAT_EXTERNAL_DATA: u64 = 4;
const INCOMPAT_COMPRESSION_TYPE: u64 = 8;
const INCOMPAT_EXTENDED_L2: u64 = 16;

const EXT_END: u32 = 0;
const EXT_BACKING_FORMAT: u32 = 0xe279_2aca;

/// Max virtual size we accept (64 TiB).
const MAX_SIZE: u64 = 64 << 40;
/// Max backing chain depth.
/// Max backing chain depth (each snapshot adds a layer).
const MAX_CHAIN: u32 = 64;
/// Free-cluster runs we track (beyond that, space is just not reused).
const MAX_FREE_RUNS: usize = 1 << 20;

/// Clusters with refcount 0 below the end of the file. A free run that
/// reaches the end is cut off the file instead (`next_free` moves down).
fn scan_free(f: &File, cs: u64, table: &[u64], next_free: &mut u64) -> Result<std::collections::BTreeMap<u64, u64>> {
    let per_block = cs / 2;
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let push = |host: u64, runs: &mut Vec<(u64, u64)>| {
        if let Some((s, n)) = runs.last_mut() {
            if *s + *n * cs == host {
                *n += 1;
                return;
            }
        }
        if runs.len() < MAX_FREE_RUNS {
            runs.push((host, 1));
        }
    };
    let mut block = vec![0u8; cs as usize];
    for (b, &e) in table.iter().enumerate() {
        let first = b as u64 * per_block * cs;
        if first >= *next_free {
            break;
        }
        let rb = e & OFFSET_MASK;
        if rb != 0 {
            f.read_exact_at(&mut block, rb).map_err(|_| bad("refcount block truncated"))?;
        }
        for i in 0..per_block {
            let host = first + i * cs;
            if host >= *next_free {
                break;
            }
            let rc = if rb == 0 { 0 } else { u16::from_be_bytes([block[2 * i as usize], block[2 * i as usize + 1]]) };
            if rc == 0 {
                push(host, &mut runs);
            }
        }
    }
    if let Some(&(s, n)) = runs.last() {
        if s + n * cs == *next_free {
            *next_free = s;
            runs.pop();
            f.set_len(*next_free)?;
        }
    }
    Ok(runs.into_iter().collect())
}

/// Largest L1 table we load (QEMU: 32 MiB).
const MAX_L1_BYTES: u64 = 32 << 20;
/// Largest refcount table we load (QEMU: 8 MiB).
const MAX_REFTABLE_BYTES: u64 = 8 << 20;
/// L2 tables kept in memory.
const L2_CACHE: usize = 128;

/// Where backing files may come from.
#[derive(Debug, Clone, Default)]
pub struct OpenPolicy {
    /// Extra directories backing files may sit in (besides the image's
    /// own): those directories exactly, not below them.
    pub allowed_dirs: Vec<PathBuf>,
    /// Flush behaviour of the opened (writable) image.
    pub sync: SyncMode,
    /// A VM's writable disk: set, only these backing files count.
    pub pinned: Option<Pinned>,
    /// With `pinned`: what a base's own backing file may be.
    pub base_backing: BaseBacking,
}

/// A pinned base that names a backing file of its own.
#[derive(Debug, Clone)]
pub enum BaseBacking {
    /// Only the file the VM file names for that base (base, backing):
    /// exactly that one (canonical, regular, not a link), in the format
    /// the base's header records. Not named: refused.
    Named(Vec<(PathBuf, PathBuf)>),
    /// Whatever the base names, under the read-only rules (own
    /// directory, recorded format). For callers that neither write nor
    /// hand out what's below the base (prune).
    ReadOnlyRules,
}

impl Default for BaseBacking {
    fn default() -> Self {
        BaseBacking::Named(Vec::new())
    }
}

/// The files a VM's writable disk may be made of. The sandboxed VMM can
/// rewrite every header in that chain, so a backing name in it is only
/// believed when it names one of these: a plain file (regular, no link,
/// one name) in `layers`, read as qcow2, or exactly one of `bases`. A
/// base has no backing file of its own. The own-directory rule and
/// `allowed_dirs` don't apply.
#[derive(Debug, Clone)]
pub struct Pinned {
    /// `<state>/disks`.
    pub layers: PathBuf,
    /// The configured images, with the format the VM file gives (None: as
    /// the overlay records it).
    pub bases: Vec<(PathBuf, Option<Format>)>,
}

impl Pinned {
    fn base(&self, real: &Path) -> Option<Option<Format>> {
        self.bases.iter().find(|(b, _)| b.canonicalize().is_ok_and(|b| b == real)).map(|(_, f)| *f)
    }
}

impl OpenPolicy {
    /// `image` is a pinned base: the policy for what's below it (its own
    /// backing chain, which the VMM only reads).
    fn below_base(&self, image: &Path) -> Option<OpenPolicy> {
        let pin = self.pinned.as_ref()?;
        image.canonicalize().ok().filter(|me| pin.base(me).is_some())?;
        Some(OpenPolicy { allowed_dirs: self.allowed_dirs.clone(), sync: self.sync, pinned: None, base_backing: BaseBacking::default() })
    }
}

/// A pinned chain's base may name a backing file only as `base_backing`
/// allows.
fn check_base(path: &Path, hdr: &Header, policy: &OpenPolicy) -> Result<()> {
    let (Some(pin), Some(name)) = (&policy.pinned, &hdr.backing_file) else { return Ok(()) };
    let Some(me) = path.canonicalize().ok().filter(|me| pin.base(me).is_some()) else { return Ok(()) };
    match &policy.base_backing {
        BaseBacking::ReadOnlyRules => Ok(()),
        BaseBacking::Named(named) if named.iter().any(|(b, _)| b.canonicalize().is_ok_and(|b| b == me)) => Ok(()),
        BaseBacking::Named(_) => Err(bad(format!(
            "{} names a backing file ({name:?}); vroom writes this image, so it trusts that name only if the VM file names it too: add backing = {name:?} to this [[disk]], flatten it (qemu-img convert) or make the disk read-only",
            path.display()
        ))),
    }
}

/// `image` is a pinned base whose own backing the VM file names: check
/// `p` (the header's name, joined to the image's dir; `real`: resolved)
/// is exactly that file.
fn named_backing(image: &Path, want: &Path, p: &Path, real: &Path, recorded: Option<Format>) -> Result<(PathBuf, Format)> {
    let link = std::fs::symlink_metadata(p).map_or(true, |m| !m.is_file());
    if link || want.canonicalize().ok().as_deref() != Some(real) {
        return Err(bad(format!("{} names backing file {}, the VM file says {}", image.display(), p.display(), want.display())));
    }
    recorded.map(|f| (real.to_path_buf(), f)).ok_or_else(|| {
        bad(format!(
            "{}: no backing format recorded for {}; set it: qemu-img rebase -u -F raw|qcow2 -b {} {}",
            image.display(),
            real.display(),
            real.display(),
            image.display()
        ))
    })
}

#[derive(Debug, Clone)]
struct Header {
    version: u32,
    backing_file: Option<String>,
    backing_format: Option<String>,
    cluster_bits: u32,
    size: u64,
    l1_size: u32,
    l1_offset: u64,
    refcount_table_offset: u64,
    refcount_table_clusters: u32,
    nb_snapshots: u32,
    zstd: bool,
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn be64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_be_bytes(a)
}

fn bad(m: impl Into<String>) -> Error {
    Error::Format(m.into())
}

fn parse_header(f: &File, file_len: u64) -> Result<Header> {
    // Room for the full v3 header even when the file is shorter: reads
    // fail cleanly instead of slicing past the buffer.
    let mut b = vec![0u8; 4096.min(file_len as usize).max(104)];
    f.read_exact_at(&mut b[..72], 0).map_err(|_| bad("file too small for qcow2 header"))?;
    if be32(&b, 0) != MAGIC {
        return Err(bad("not qcow2"));
    }
    let version = be32(&b, 4);
    if version != 2 && version != 3 {
        return Err(bad(format!("qcow2 version {version} not supported")));
    }
    let cluster_bits = be32(&b, 20);
    if !(9..=21).contains(&cluster_bits) {
        return Err(bad("cluster_bits out of range"));
    }
    let cs = 1u64 << cluster_bits;
    if be32(&b, 32) != 0 {
        return Err(bad("encrypted qcow2 not supported"));
    }
    let size = be64(&b, 24);
    if size > MAX_SIZE {
        return Err(bad("virtual size too large"));
    }
    let l1_size = be32(&b, 36);
    let l2_entries = cs / 8;
    let needed_l1 = size.div_ceil(cs * l2_entries);
    if (l1_size as u64) < needed_l1 || l1_size as u64 > needed_l1 + 1024 {
        return Err(bad("l1_size inconsistent with virtual size"));
    }
    let l1_offset = be64(&b, 40);
    let refcount_table_offset = be64(&b, 48);
    let refcount_table_clusters = be32(&b, 56);
    let nb_snapshots = be32(&b, 60);
    for (name, off) in [("l1", l1_offset), ("refcount table", refcount_table_offset)] {
        if off % cs != 0 || off >= file_len {
            return Err(bad(format!("{name} offset invalid")));
        }
    }
    if refcount_table_clusters == 0 || refcount_table_clusters > 1 << 16 {
        return Err(bad("refcount table size invalid"));
    }
    // Both tables are read into memory: cap them (QEMU's limits) and make
    // sure they are really in the file before allocating anything.
    let (l1_bytes, rt_bytes) = (l1_size as u64 * 8, refcount_table_clusters as u64 * cs);
    if l1_bytes > MAX_L1_BYTES || rt_bytes > MAX_REFTABLE_BYTES {
        return Err(bad("metadata tables too large"));
    }
    if l1_offset + l1_bytes > file_len || refcount_table_offset + rt_bytes > file_len {
        return Err(bad("metadata tables run past the end of the file"));
    }

    let mut zstd = false;
    let mut header_len = 72u64;
    if version == 3 {
        f.read_exact_at(&mut b[..104], 0).map_err(|_| bad("v3 header truncated"))?;
        let incompat = be64(&b, 72);
        let known = INCOMPAT_DIRTY | INCOMPAT_CORRUPT | INCOMPAT_EXTERNAL_DATA | INCOMPAT_COMPRESSION_TYPE | INCOMPAT_EXTENDED_L2;
        if incompat & !known != 0 {
            return Err(bad(format!("unknown incompatible features {incompat:#x}")));
        }
        if incompat & INCOMPAT_DIRTY != 0 {
            return Err(bad("image is dirty (unclean shutdown); run `qemu-img check -r all`"));
        }
        if incompat & INCOMPAT_CORRUPT != 0 {
            return Err(bad("image is marked corrupt"));
        }
        if incompat & (INCOMPAT_EXTERNAL_DATA | INCOMPAT_EXTENDED_L2) != 0 {
            return Err(bad("external data files / extended L2 not supported"));
        }
        if be32(&b, 96) != 4 {
            return Err(bad("only 16-bit refcounts supported"));
        }
        header_len = be32(&b, 100) as u64;
        if !(104..=4096).contains(&header_len) || !header_len.is_multiple_of(8) {
            return Err(bad("header_length invalid"));
        }
        if incompat & INCOMPAT_COMPRESSION_TYPE != 0 {
            let mut t = [0u8; 1];
            f.read_exact_at(&mut t, 104)?;
            zstd = match t[0] {
                0 => false,
                1 => true,
                _ => return Err(bad("unknown compression type")),
            };
        }
    }

    // Header extensions.
    let mut backing_format = None;
    let mut off = header_len;
    for _ in 0..64 {
        let mut e = [0u8; 8];
        if f.read_exact_at(&mut e, off).is_err() {
            break;
        }
        let (ty, len) = (be32(&e, 0), be32(&e, 4) as u64);
        if ty == EXT_END {
            break;
        }
        if len > 4096 || off + 8 + len > cs {
            return Err(bad("header extension too large"));
        }
        if ty == EXT_BACKING_FORMAT {
            let mut v = vec![0u8; len as usize];
            f.read_exact_at(&mut v, off + 8)?;
            backing_format = Some(String::from_utf8(v).map_err(|_| bad("backing format not utf-8"))?);
        }
        off += 8 + len.div_ceil(8) * 8;
    }

    let bf_off = be64(&b, 8);
    let bf_len = be32(&b, 16) as u64;
    let backing_file = if bf_off != 0 && bf_len != 0 {
        if bf_len > 1023 || bf_off + bf_len > cs {
            return Err(bad("backing file name invalid"));
        }
        let mut v = vec![0u8; bf_len as usize];
        f.read_exact_at(&mut v, bf_off)?;
        Some(String::from_utf8(v).map_err(|_| bad("backing file name not utf-8"))?)
    } else {
        None
    };

    Ok(Header {
        version,
        backing_file,
        backing_format,
        cluster_bits,
        size,
        l1_size,
        l1_offset,
        refcount_table_offset,
        refcount_table_clusters,
        nb_snapshots,
        zstd,
    })
}

/// Directory containing `p` ("." for bare file names).
fn dir_of(p: &Path) -> &Path {
    p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

/// Resolve and vet `image`'s backing file reference `name`, and say its
/// format: the one `recorded` (the header's backing-format extension), or
/// what `policy.pinned` gives. Never sniffed: the guest may have written
/// a qcow2 header into a raw image.
fn resolve_backing(image: &Path, name: &str, recorded: Option<&str>, policy: &OpenPolicy) -> Result<(PathBuf, Format)> {
    if name.contains('\0') || name.contains(':') && !name.starts_with('/') && name.split(':').next().is_some_and(|p| !p.contains('/')) {
        // "nbd:...", "http:..." style protocol strings: never.
        return Err(bad(format!("backing file {name:?} uses a protocol prefix")));
    }
    let recorded = match recorded {
        Some("qcow2") => Some(Format::Qcow2),
        Some("raw") => Some(Format::Raw),
        Some(other) => return Err(bad(format!("backing format {other} not supported"))),
        None => None,
    };
    let dir = dir_of(image);
    let p = Path::new(name);
    let p = if p.is_absolute() { p.to_path_buf() } else { dir.join(p) };
    let real = p.canonicalize().map_err(|e| bad(format!("backing file {}: {e}", p.display())))?;
    if !real.is_file() {
        return Err(bad(format!("backing file {} is not a regular file", real.display())));
    }
    let base = policy.pinned.as_ref().and_then(|pin| image.canonicalize().ok().filter(|me| pin.base(me).is_some()));
    if let Some(me) = &base {
        // A base's own backing: the one the VM file names, or (prune)
        // the read-only rules below.
        if let BaseBacking::Named(named) = &policy.base_backing {
            let want = named.iter().find(|(b, _)| b.canonicalize().is_ok_and(|b| &b == me)).map(|(_, w)| w);
            let want = want.ok_or_else(|| bad(format!("{}: the VM file names no backing file for it", image.display())))?;
            return named_backing(image, want, &p, &real, recorded);
        }
    } else if let Some(pin) = &policy.pinned {
        if let Some(f) = pin.base(&real) {
            let f = f.or(recorded).ok_or_else(|| bad(format!("{}: no backing format recorded for {}", image.display(), real.display())))?;
            return Ok((real, f));
        }
        let plain = std::fs::symlink_metadata(&p).is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            m.is_file() && m.nlink() == 1
        });
        if plain && pin.layers.canonicalize().is_ok_and(|l| real.parent() == Some(l.as_path())) {
            return Ok((real, Format::Qcow2));
        }
        return Err(bad(format!("backing file {} is neither one of the VM's layers nor its disk image", real.display())));
    }
    let own = dir.canonicalize()?;
    let ok = real.parent().is_some_and(|parent| {
        parent == own || policy.allowed_dirs.iter().any(|a| a.canonicalize().is_ok_and(|a| parent == a))
    });
    if !ok {
        return Err(bad(format!(
            "backing file {} is outside the allowed directories",
            real.display()
        )));
    }
    // Images vroom and current qemu-img make record it.
    let f = recorded.ok_or_else(|| {
        bad(format!(
            "{}: no backing format recorded for {}; set it: qemu-img rebase -u -F raw|qcow2 -b {name} {}",
            image.display(),
            real.display(),
            image.display()
        ))
    })?;
    Ok((real, f))
}

/// The files `path` (a qcow2 image) reads from: itself, then its backing
/// files down to the base, vetted as `open_with` does.
pub fn chain(path: &Path, policy: &OpenPolicy) -> Result<Vec<PathBuf>> {
    let mut out = vec![path.to_path_buf()];
    let mut fmt = Format::Qcow2;
    let mut policy = policy.clone();
    while fmt == Format::Qcow2 && out.len() <= MAX_CHAIN as usize {
        let cur = out[out.len() - 1].clone();
        let f = File::open(&cur)?;
        let len = f.metadata()?.len();
        let hdr = parse_header(&f, len)?;
        check_base(&cur, &hdr, &policy)?;
        let Some(name) = &hdr.backing_file else { break };
        let (bp, bf) = resolve_backing(&cur, name, hdr.backing_format.as_deref(), &policy)?;
        if let Some(below) = policy.below_base(&cur) {
            policy = below;
        }
        out.push(bp);
        fmt = bf;
    }
    Ok(out)
}

struct State {
    l1: Vec<u64>,
    l2_cache: HashMap<u64, Vec<u64>>,
    refcount_table: Vec<u64>,
    /// Next free host offset (end of file, cluster aligned).
    next_free: u64,
    /// Clusters below `next_free` with refcount 0 (discarded), as runs
    /// start -> count. Reused lowest first, so free space gathers at the
    /// end of the file, where the next open cuts it off.
    free: std::collections::BTreeMap<u64, u64>,
    /// Last decompressed cluster (host offset, data).
    zcache: Option<(u64, Vec<u8>)>,
}

pub struct Qcow2Image {
    file: File,
    path: PathBuf,
    hdr: Header,
    cluster_size: u64,
    read_only: bool,
    sync: SyncMode,
    backing: Option<Arc<dyn DiskImage>>,
    /// Resolved backing file (None for in-process overlays and bases).
    backing_path: Option<PathBuf>,
    /// Its format.
    backing_fmt: Option<Format>,
    state: Mutex<State>,
    /// Guest data I/O runs outside `state`, holding this for reading:
    /// whatever frees clusters (discard, write zeroes) takes it for
    /// writing, so a cluster can't be freed and reused (say, as an L2
    /// table) while a read or write that looked it up is still going.
    /// Lock order: `io_gate`, then `state`.
    io_gate: RwLock<()>,
}

impl std::fmt::Debug for Qcow2Image {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Qcow2Image")
            .field("path", &self.path)
            .field("size", &self.hdr.size)
            .field("backing", &self.hdr.backing_file)
            .finish()
    }
}

impl Qcow2Image {
    pub fn open(path: &Path, read_only: bool) -> Result<Self> {
        Self::open_with(path, read_only, &OpenPolicy::default(), 0)
    }

    pub fn open_with(path: &Path, read_only: bool, policy: &OpenPolicy, depth: u32) -> Result<Self> {
        Self::open_inner(path, read_only, policy, depth, None)
    }

    /// New writable overlay at `path` on top of an image that is already
    /// open (the running VM's disk). The header records `backing_name`
    /// for future opens; in-process we reuse `backing` directly.
    pub fn with_sync(mut self, sync: SyncMode) -> Self {
        self.sync = sync;
        self
    }

    pub fn create_overlay(path: &Path, backing_name: &Path, backing_fmt: Format, backing: Arc<dyn DiskImage>) -> Result<Self> {
        Self::create(path, backing.size(), Some((backing_name, backing_fmt)))?;
        Self::open_inner(path, false, &OpenPolicy::default(), 0, Some(backing))
    }

    fn open_inner(
        path: &Path,
        read_only: bool,
        policy: &OpenPolicy,
        depth: u32,
        backing_override: Option<Arc<dyn DiskImage>>,
    ) -> Result<Self> {
        if depth > MAX_CHAIN {
            return Err(bad("backing chain too deep"));
        }
        let file = open_file(path, read_only)?;
        let file_len = file.metadata()?.len();
        let hdr = parse_header(&file, file_len)?;
        if !read_only && hdr.nb_snapshots != 0 {
            return Err(bad("writable images with internal snapshots not supported"));
        }
        if !read_only && hdr.version != 3 {
            return Err(bad("writable qcow2 must be version 3"));
        }
        let cs = 1u64 << hdr.cluster_bits;

        let mut l1 = vec![0u64; hdr.l1_size as usize];
        read_be64s(&file, hdr.l1_offset, &mut l1)?;
        let rt_entries = (hdr.refcount_table_clusters as u64 * cs / 8) as usize;
        let mut refcount_table = vec![0u64; rt_entries];
        read_be64s(&file, hdr.refcount_table_offset, &mut refcount_table)?;
        for e in l1.iter().chain(refcount_table.iter()) {
            let off = e & OFFSET_MASK;
            if !off.is_multiple_of(cs) {
                return Err(bad("metadata offset not cluster aligned"));
            }
        }

        let mut backing_path = None;
        let mut backing_fmt = None;
        let backing = match (&hdr.backing_file, backing_override) {
            (_, Some(b)) => Some(b),
            (None, None) => None,
            (Some(name), None) => {
                check_base(path, &hdr, policy)?;
                let (bp, fmt) = resolve_backing(path, name, hdr.backing_format.as_deref(), policy)?;
                backing_path = Some(bp.clone());
                backing_fmt = Some(fmt);
                let below = policy.below_base(path);
                let b: Arc<dyn DiskImage> = match fmt {
                    Format::Raw => Arc::new(crate::raw::RawImage::open(&bp, true)?),
                    Format::Qcow2 => Arc::new(Qcow2Image::open_with(&bp, true, below.as_ref().unwrap_or(policy), depth + 1)?),
                };
                Some(b)
            }
        };

        let mut next_free = file_len.div_ceil(cs) * cs;
        let free = if read_only { Default::default() } else { scan_free(&file, cs, &refcount_table, &mut next_free)? };
        Ok(Qcow2Image {
            file,
            path: path.to_path_buf(),
            cluster_size: cs,
            read_only,
            sync: policy.sync,
            backing,
            backing_path,
            backing_fmt,
            state: Mutex::new(State { l1, l2_cache: HashMap::new(), refcount_table, next_free, free, zcache: None }),
            io_gate: RwLock::new(()),
            hdr,
        })
    }

    /// Create a new empty v3 image, optionally on top of a backing file.
    /// `backing` is stored relative if it sits in the same directory.
    pub fn create(path: &Path, size: u64, backing: Option<(&Path, Format)>) -> Result<()> {
        // Backing names resolve against the overlay's own directory: a path
        // relative to our cwd would break the chain. Store it absolute.
        let abs = backing.map(|(b, f)| std::path::absolute(b).map(|a| (a, f))).transpose()?;
        let backing = abs.as_ref().map(|(b, f)| (b.as_path(), *f));
        if size == 0 || size > MAX_SIZE {
            return Err(bad("bad virtual size"));
        }
        let cb = 16u32;
        let cs = 1u64 << cb;
        let l2_entries = cs / 8;
        let l1_size = size.div_ceil(cs * l2_entries);
        let l1_clusters = (l1_size * 8).div_ceil(cs).max(1);
        // cluster 0 header, 1 refcount table, 2 refcount block 0, 3.. L1
        let rt_off = cs;
        let rb_off = 2 * cs;
        let l1_off = 3 * cs;
        let used = 3 + l1_clusters;

        let mut hdr = vec![0u8; cs as usize];
        let put32 = |b: &mut Vec<u8>, o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_be_bytes());
        let put64 = |b: &mut Vec<u8>, o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_be_bytes());
        put32(&mut hdr, 0, MAGIC);
        put32(&mut hdr, 4, 3);
        put32(&mut hdr, 20, cb);
        put64(&mut hdr, 24, size);
        put32(&mut hdr, 36, l1_size as u32);
        put64(&mut hdr, 40, l1_off);
        put64(&mut hdr, 48, rt_off);
        put32(&mut hdr, 56, 1);
        put32(&mut hdr, 96, 4);
        put32(&mut hdr, 100, 104);
        write_backing_area(&mut hdr, path, backing)?;

        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let f = o.open(path)?;
        f.write_all_at(&hdr, 0)?;
        let mut rt = vec![0u8; cs as usize];
        rt[..8].copy_from_slice(&rb_off.to_be_bytes());
        f.write_all_at(&rt, rt_off)?;
        let mut rb = vec![0u8; cs as usize];
        for i in 0..used as usize {
            rb[2 * i..2 * i + 2].copy_from_slice(&1u16.to_be_bytes());
        }
        f.write_all_at(&rb, rb_off)?;
        f.set_len((used) * cs)?;
        f.sync_all()?;
        Ok(())
    }

    pub fn backing(&self) -> Option<&Arc<dyn DiskImage>> {
        self.backing.as_ref()
    }

    pub fn backing_path(&self) -> Option<&Path> {
        self.backing_path.as_deref()
    }

    fn l2_entries(&self) -> u64 {
        self.cluster_size / 8
    }

    fn load_l2<'a>(&self, st: &'a mut State, l2_off: u64) -> Result<&'a mut Vec<u64>> {
        if !st.l2_cache.contains_key(&l2_off) {
            if st.l2_cache.len() >= L2_CACHE {
                // Cheap eviction: drop an arbitrary entry. Tables are write-through.
                if let Some(&k) = st.l2_cache.keys().next() {
                    st.l2_cache.remove(&k);
                }
            }
            let mut t = vec![0u64; self.l2_entries() as usize];
            read_be64s(&self.file, l2_off, &mut t)?;
            st.l2_cache.insert(l2_off, t);
        }
        st.l2_cache.get_mut(&l2_off).ok_or_else(|| bad("l2 cache"))
    }

    /// L2 entry for a guest offset (0 if unallocated).
    fn l2_entry(&self, st: &mut State, guest: u64) -> Result<u64> {
        let cs = self.cluster_size;
        let l1_idx = (guest / cs / self.l2_entries()) as usize;
        let l2_idx = (guest / cs % self.l2_entries()) as usize;
        let l1e = *st.l1.get(l1_idx).ok_or(Error::OutOfRange)?;
        let l2_off = l1e & OFFSET_MASK;
        if l2_off == 0 {
            return Ok(0);
        }
        Ok(self.load_l2(st, l2_off)?[l2_idx])
    }

    fn read_compressed(&self, st: &mut State, entry: u64, out: &mut [u8], in_cluster: usize) -> Result<()> {
        let cb = self.hdr.cluster_bits;
        let x = 62 - (cb - 8);
        let host = entry & ((1u64 << x) - 1);
        let sectors = ((entry >> x) & ((1u64 << (62 - x)) - 1)) + 1;
        let len = sectors * 512 - (host & 511);
        if st.zcache.as_ref().map(|(h, _)| *h) != Some(host) {
            if len > 2 * self.cluster_size + 512 {
                return Err(bad("compressed cluster too large"));
            }
            let mut comp = vec![0u8; len as usize];
            // The last compressed cluster may end before `len`.
            let n = read_up_to(&self.file, &mut comp, host)?;
            comp.truncate(n);
            let mut data = Vec::with_capacity(self.cluster_size as usize);
            let lim = self.cluster_size + 1;
            if self.hdr.zstd {
                let d = ruzstd_decoder(&comp)?;
                d.take(lim).read_to_end(&mut data)?;
            } else {
                flate2::read::DeflateDecoder::new(&comp[..]).take(lim).read_to_end(&mut data)?;
            }
            if data.len() as u64 != self.cluster_size {
                return Err(bad("compressed cluster has wrong size"));
            }
            st.zcache = Some((host, data));
        }
        let (_, data) = st.zcache.as_ref().ok_or_else(|| bad("zcache"))?;
        out.copy_from_slice(&data[in_cluster..in_cluster + out.len()]);
        Ok(())
    }

    fn read_from_backing(&self, out: &mut [u8], guest: u64) -> Result<()> {
        match &self.backing {
            None => out.fill(0),
            Some(b) => {
                let bsize = b.size();
                if guest >= bsize {
                    out.fill(0);
                } else {
                    let n = ((bsize - guest) as usize).min(out.len());
                    b.read_at(&mut out[..n], guest)?;
                    out[n..].fill(0);
                }
            }
        }
        Ok(())
    }

    fn read_chunk(&self, st: &mut State, out: &mut [u8], guest: u64) -> Result<()> {
        let in_cluster = (guest % self.cluster_size) as usize;
        let e = self.l2_entry(st, guest)?;
        if e & L2_COMPRESSED != 0 {
            return self.read_compressed(st, e, out, in_cluster);
        }
        if e & L2_ZERO != 0 {
            out.fill(0);
            return Ok(());
        }
        let host = e & OFFSET_MASK;
        if host == 0 {
            return self.read_from_backing(out, guest);
        }
        self.file.read_exact_at(out, host + in_cluster as u64)?;
        Ok(())
    }

    fn alloc_cluster(&self, st: &mut State) -> Result<u64> {
        let cs = self.cluster_size;
        let off = match st.free.first_key_value().map(|(&s, &n)| (s, n)) {
            Some((s, n)) => {
                st.free.remove(&s);
                if n > 1 {
                    st.free.insert(s + cs, n - 1);
                }
                s
            }
            None => {
                let o = st.next_free;
                st.next_free += cs;
                o
            }
        };
        self.set_refcount(st, off, 1)?;
        Ok(off)
    }

    fn set_refcount(&self, st: &mut State, host: u64, val: u16) -> Result<()> {
        let cs = self.cluster_size;
        let per_block = cs / 2;
        let idx = host / cs;
        let blk = (idx / per_block) as usize;
        let i = idx % per_block;
        if blk >= st.refcount_table.len() {
            return Err(bad("image needs a bigger refcount table (not supported)"));
        }
        if st.refcount_table[blk] & OFFSET_MASK == 0 {
            let new = st.next_free;
            st.next_free += cs;
            self.file.write_all_at(&vec![0u8; cs as usize], new)?;
            st.refcount_table[blk] = new;
            self.file.write_all_at(&new.to_be_bytes(), self.hdr.refcount_table_offset + 8 * blk as u64)?;
            self.set_refcount(st, new, 1)?;
        }
        let rb = st.refcount_table[blk] & OFFSET_MASK;
        self.file.write_all_at(&val.to_be_bytes(), rb + 2 * i)?;
        Ok(())
    }

    /// Host offset of the cluster for `guest`, allocating (with COW from the
    /// backing image / old cluster) if needed.
    /// An L2 table we may modify for `guest` (allocated or copied).
    fn l2_for_write(&self, st: &mut State, guest: u64) -> Result<u64> {
        let l1_idx = (guest / self.cluster_size / self.l2_entries()) as usize;
        let l1e = *st.l1.get(l1_idx).ok_or(Error::OutOfRange)?;
        let l2_off = l1e & OFFSET_MASK;
        if l2_off != 0 && l1e & L1_COPIED != 0 {
            return Ok(l2_off);
        }
        let new = self.alloc_cluster(st)?;
        let table = if l2_off == 0 { vec![0u64; self.l2_entries() as usize] } else { self.load_l2(st, l2_off)?.clone() };
        write_be64s(&self.file, new, &table)?;
        st.l2_cache.insert(new, table);
        st.l1[l1_idx] = new | L1_COPIED;
        self.file.write_all_at(&(new | L1_COPIED).to_be_bytes(), self.hdr.l1_offset + 8 * l1_idx as u64)?;
        Ok(new)
    }

    fn set_l2(&self, st: &mut State, l2_off: u64, idx: usize, e: u64) -> Result<()> {
        self.load_l2(st, l2_off)?[idx] = e;
        self.file.write_all_at(&e.to_be_bytes(), l2_off + 8 * idx as u64)?;
        Ok(())
    }

    /// Make the whole clusters in `[start, end)` read as zeros and give
    /// their space back. L2 entries change first, then the old clusters
    /// are freed: a crash in between leaks clusters, never exposes data.
    /// Batched: one write per L2 table, one hole per run of host clusters
    /// (a guest may trim its whole disk at once).
    fn zero_clusters(&self, start: u64, end: u64) -> Result<()> {
        let cs = self.cluster_size;
        let _gate = self.io_gate.write().unwrap_or_else(|e| e.into_inner());
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut freed = Vec::new();
        // The one L2 table with unwritten changes, as (L1 index, offset).
        // Written before the walk touches another table, so loading that
        // one can't evict it from the cache first.
        let mut dirty: Option<(u64, u64)> = None;
        let mut g = start;
        while g < end {
            let l1_idx = g / cs / self.l2_entries();
            let l2_idx = (g / cs % self.l2_entries()) as usize;
            if let Some((i, off)) = dirty {
                if i != l1_idx {
                    self.write_l2(&mut st, off)?;
                    dirty = None;
                }
            }
            let old = self.l2_entry(&mut st, g)?;
            if old == L2_ZERO || (old == 0 && self.backing.is_none()) {
                g += cs;
                continue;
            }
            let l2_off = self.l2_for_write(&mut st, g)?;
            self.load_l2(&mut st, l2_off)?[l2_idx] = L2_ZERO;
            dirty = Some((l1_idx, l2_off));
            let host = old & OFFSET_MASK;
            if old & L2_COMPRESSED == 0 && old & L2_COPIED != 0 && host != 0 {
                freed.push(host);
            }
            g += cs;
        }
        if let Some((_, off)) = dirty {
            self.write_l2(&mut st, off)?;
        }
        freed.sort_unstable();
        for &h in &freed {
            self.set_refcount(&mut st, h, 0)?;
        }
        // Advisory: without hole support the space stays used.
        let mut i = 0;
        while i < freed.len() {
            let mut j = i + 1;
            while j < freed.len() && freed[j] == freed[j - 1] + cs {
                j += 1;
            }
            let _ = crate::punch_hole(&self.file, freed[i], (j - i) as u64 * cs);
            if st.free.len() < MAX_FREE_RUNS {
                st.free.insert(freed[i], (j - i) as u64);
            }
            i = j;
        }
        Ok(())
    }

    fn write_l2(&self, st: &mut State, l2_off: u64) -> Result<()> {
        let t = self.load_l2(st, l2_off)?.clone();
        write_be64s(&self.file, l2_off, &t)
    }

    fn cluster_for_write(&self, st: &mut State, guest: u64) -> Result<u64> {
        self.cluster_for_write_with(st, guest, None).map(|(h, _)| h)
    }

    /// Like `cluster_for_write`; if the cluster has to be allocated and
    /// `fill` is given (`fill.1` lands at the guest offset), it goes into
    /// the same write as the copied-up old contents, and the old contents
    /// aren't read at all when `fill` covers the whole cluster. Returns
    /// (host offset of the cluster, whether `fill` was written).
    fn cluster_for_write_with(&self, st: &mut State, guest: u64, fill: Option<&[u8]>) -> Result<(u64, bool)> {
        let cs = self.cluster_size;
        let l2_idx = (guest / cs % self.l2_entries()) as usize;
        let l2_off = self.l2_for_write(st, guest)?;
        let e = self.load_l2(st, l2_off)?[l2_idx];
        if e & L2_COPIED != 0 && e & L2_COMPRESSED == 0 && e & OFFSET_MASK != 0 {
            return Ok((e & OFFSET_MASK, false));
        }
        // Copy-on-write: fill a fresh cluster with the current contents.
        let base = guest - guest % cs;
        let in_cluster = (guest - base) as usize;
        let mut buf = vec![0u8; cs as usize];
        let covered = fill.is_some_and(|f| f.len() as u64 == cs);
        if e & L2_ZERO == 0 && !covered {
            self.read_chunk(st, &mut buf, base)?;
        }
        if let Some(f) = fill {
            buf.get_mut(in_cluster..in_cluster + f.len()).ok_or(Error::OutOfRange)?.copy_from_slice(f);
        }
        let new = self.alloc_cluster(st)?;
        self.file.write_all_at(&buf, new)?;
        self.set_l2(st, l2_off, l2_idx, new | L2_COPIED)?;
        Ok((new, fill.is_some()))
    }

    /// Plain data cluster for `guest`: host offset of that byte.
    fn plain_host(entry: u64, guest: u64, cs: u64) -> Option<u64> {
        let host = entry & OFFSET_MASK;
        (entry & (L2_COMPRESSED | L2_ZERO) == 0 && host != 0).then(|| host + guest % cs)
    }
}

/// Runs of guest bytes that sit back to back in the image file: one
/// preadv/pwritev each. (start in the request, length, host offset)
#[derive(Default)]
struct Runs(Vec<(usize, usize, u64)>);

impl Runs {
    fn push(&mut self, start: usize, len: usize, host: u64) {
        if let Some(r) = self.0.last_mut() {
            if r.0 + r.1 == start && r.2 + r.1 as u64 == host {
                r.1 += len;
                return;
            }
        }
        self.0.push((start, len, host));
    }
}

/// Fill the part of a v3 header (first 4 KiB of cluster 0) that names
/// the backing file: bytes 8..20 and everything from 104 on. Layout as
/// we create it: backing-format extension, end marker, then the name.
/// How an overlay names its backing file: relative to the overlay's own
/// directory when the backing sits at most two directories up (a VM's
/// state dir overlays on the VM folder's base image), so the VM folder can
/// move; absolute otherwise (a base on another disk, which doesn't move
/// with it).
fn backing_name(image: &Path, backing: &Path) -> String {
    let (Ok(from), Ok(to)) = (dir_of(image).canonicalize(), dir_of(backing).canonicalize()) else {
        return backing.to_string_lossy().into_owned();
    };
    let file = backing.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    for (ups, up) in from.ancestors().take(3).enumerate() {
        if let Ok(rest) = to.strip_prefix(up) {
            let mut p = PathBuf::new();
            for _ in 0..ups {
                p.push("..");
            }
            return p.join(rest).join(file).to_string_lossy().into_owned();
        }
    }
    backing.to_string_lossy().into_owned()
}

fn write_backing_area(hdr: &mut [u8], image: &Path, backing: Option<(&Path, Format)>) -> Result<()> {
    let put32 = |b: &mut [u8], o: usize, v: u32| b[o..o + 4].copy_from_slice(&v.to_be_bytes());
    let put64 = |b: &mut [u8], o: usize, v: u64| b[o..o + 8].copy_from_slice(&v.to_be_bytes());
    hdr[104..HEADER_AREA].fill(0);
    put64(hdr, 8, 0);
    put32(hdr, 16, 0);
    let mut off = 104usize;
    let Some((bp, fmt)) = backing else { return Ok(()) };
    let fmt_name: &[u8] = if fmt == Format::Qcow2 { b"qcow2" } else { b"raw" };
    put32(hdr, off, EXT_BACKING_FORMAT);
    put32(hdr, off + 4, fmt_name.len() as u32);
    hdr[off + 8..off + 8 + fmt_name.len()].copy_from_slice(fmt_name);
    off += 8 + fmt_name.len().div_ceil(8) * 8;
    put32(hdr, off, EXT_END);
    put32(hdr, off + 4, 0);
    off += 8;
    let name = backing_name(image, bp);
    if name.len() > 1023 || off + name.len() > HEADER_AREA {
        return Err(bad("backing path too long"));
    }
    hdr[off..off + name.len()].copy_from_slice(name.as_bytes());
    put64(hdr, 8, off as u64);
    put32(hdr, 16, name.len() as u32);
    Ok(())
}

/// The backing file name `image`'s header records, as written (not
/// resolved or vetted), and its recorded format.
pub fn backing_name_of(image: &Path) -> Result<Option<(String, Option<Format>)>> {
    let f = open_file(image, true)?;
    let h = parse_header(&f, f.metadata()?.len())?;
    let fmt = match h.backing_format.as_deref() {
        Some("qcow2") => Some(Format::Qcow2),
        Some("raw") => Some(Format::Raw),
        _ => None,
    };
    Ok(h.backing_file.map(|n| (n, fmt)))
}

/// Bytes of cluster 0 we rewrite when changing the backing file.
const HEADER_AREA: usize = 4096;

/// Point `image` at a different backing file (or none), without touching
/// data. Only for images laid out like ours (v3, 104-byte header, at most
/// the backing-format extension): anything else is refused. The caller
/// guarantees the new backing shows the same data where `image` has holes.
pub fn set_backing(image: &Path, backing: Option<(&Path, Format)>) -> Result<()> {
    let f = open_file(image, false)?;
    let len = f.metadata()?.len();
    let h = parse_header(&f, len)?;
    let mut hdr = vec![0u8; HEADER_AREA];
    f.read_exact_at(&mut hdr, 0)?;
    let mut ext = Vec::new();
    let mut off = 104usize;
    while off + 8 <= HEADER_AREA {
        let (ty, l) = (be32(&hdr, off), be32(&hdr, off + 4) as usize);
        if ty == EXT_END {
            break;
        }
        ext.push(ty);
        off += 8 + l.div_ceil(8) * 8;
    }
    if h.version != 3 || be32(&hdr, 100) != 104 || h.nb_snapshots != 0 || ext.iter().any(|&t| t != EXT_BACKING_FORMAT) || be64(&hdr, 72) != 0 {
        return Err(bad("can only re-point images vroom created"));
    }
    let abs = backing.map(|(b, fm)| std::path::absolute(b).map(|a| (a, fm))).transpose()?;
    write_backing_area(&mut hdr, image, abs.as_ref().map(|(b, fm)| (b.as_path(), *fm)))?;
    f.write_all_at(&hdr, 0)?;
    f.sync_all()?;
    Ok(())
}

/// Fold `child`'s backing layer into it: every cluster the backing layer
/// defines and the child doesn't is copied up, then the child is pointed
/// at the backing layer's own backing. Guest-visible data never changes,
/// at any step, so a crash halfway leaves a valid chain. Returns the
/// folded layer, which the child no longer needs (the caller deletes it if
/// nothing else uses it).
pub fn fold_backing(child: &Path, policy: &OpenPolicy) -> Result<PathBuf> {
    let c = Qcow2Image::open_with(child, false, policy, 0)?.with_sync(SyncMode::Fsync);
    let (Some(parent), Some(pfmt)) = (c.backing_path.clone(), c.backing_fmt) else { return Err(bad("image has no backing file")) };
    if pfmt != Format::Qcow2 {
        return Err(bad("backing layer is not qcow2"));
    }
    let p = Qcow2Image::open_with(&parent, true, policy, 0)?;
    if p.hdr.size != c.hdr.size {
        return Err(bad("layers differ in size"));
    }
    let (pcs, ccs) = (p.cluster_size, c.cluster_size);
    let size = c.hdr.size;
    let mut buf = vec![0u8; ccs as usize];
    let mut last_done = u64::MAX;
    {
        let mut pst = p.state.lock().unwrap_or_else(|e| e.into_inner());
        let span = pcs * p.l2_entries();
        for l1i in 0..pst.l1.len() as u64 {
            if pst.l1[l1i as usize] & OFFSET_MASK == 0 {
                continue;
            }
            let mut g = l1i * span;
            while g < size.min((l1i + 1) * span) {
                if p.l2_entry(&mut pst, g)? != 0 {
                    // Child clusters overlapping this parent cluster.
                    let mut cg = g - g % ccs;
                    while cg < (g + pcs).min(size) {
                        if cg != last_done && c.l2_entry(&mut c.state.lock().unwrap_or_else(|e| e.into_inner()), cg)? == 0 {
                            let n = ccs.min(size - cg) as usize;
                            drop(pst);
                            p.read_at(&mut buf[..n], cg)?;
                            // Zero markers (and zero-filled data) stay markers, not 64 KiB of zeroes.
                            if buf[..n].iter().all(|&b| b == 0) {
                                c.write_zeroes(cg, n as u64)?;
                            } else {
                                c.write_at(&buf[..n], cg)?;
                            }
                            pst = p.state.lock().unwrap_or_else(|e| e.into_inner());
                        }
                        last_done = cg;
                        cg += ccs;
                    }
                }
                g += pcs;
            }
        }
    }
    c.flush()?;
    drop(c);
    let up = p.backing_path.clone().zip(p.backing_fmt);
    set_backing(child, up.as_ref().map(|(b, f)| (b.as_path(), *f)))?;
    Ok(parent)
}

/// Rewrite `path` into a fresh file holding only its own clusters (data
/// and zero markers; the backing file stays as it is), then swap it in.
/// Undoes the apparent-size growth discard leaves behind. Takes the
/// image's exclusive lock: refuses while a VM uses it. Returns the file
/// length before and after.
pub fn compact(path: &Path, policy: &OpenPolicy) -> Result<(u64, u64)> {
    let src = Qcow2Image::open_with(path, false, policy, 0)?;
    let before = src.file.metadata()?.len();
    let up = src.backing_path.clone().zip(src.backing_fmt);
    let tmp = path.with_extension("compacting");
    let _ = std::fs::remove_file(&tmp);
    Qcow2Image::create(&tmp, src.hdr.size, up.as_ref().map(|(p, f)| (p.as_path(), *f)))?;
    let result = (|| -> Result<()> {
        let dst = Qcow2Image::open_inner(&tmp, false, policy, 0, src.backing.clone())?.with_sync(SyncMode::Fsync);
        let cs = src.cluster_size;
        let mut st = src.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut buf = vec![0u8; cs as usize];
        let mut g = 0;
        while g < src.hdr.size {
            let e = src.l2_entry(&mut st, g)?;
            let n = cs.min(src.hdr.size - g);
            if e == L2_ZERO || (e & L2_ZERO != 0 && e & L2_COMPRESSED == 0) {
                dst.write_zeroes(g, n)?;
            } else if e != 0 {
                // Our own data (plain or compressed), not the backing's.
                src.read_chunk(&mut st, &mut buf[..n as usize], g)?;
                if buf[..n as usize].iter().all(|&b| b == 0) {
                    dst.write_zeroes(g, n)?;
                } else {
                    dst.write_at(&buf[..n as usize], g)?;
                }
            }
            g += cs;
        }
        dst.flush()
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, path)?;
    let after = std::fs::metadata(path)?.len();
    Ok((before, after))
}

fn ruzstd_decoder(b: &[u8]) -> Result<impl Read + '_> {
    ruzstd::decoding::StreamingDecoder::new(b).map_err(|e| bad(format!("zstd: {e}")))
}

fn read_up_to(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<usize> {
    let mut done = 0;
    while done < buf.len() {
        match f.read_at(&mut buf[done..], off + done as u64)? {
            0 => break,
            n => done += n,
        }
    }
    Ok(done)
}

fn read_be64s(f: &File, off: u64, out: &mut [u64]) -> Result<()> {
    let mut b = vec![0u8; out.len() * 8];
    f.read_exact_at(&mut b, off).map_err(|_| bad("metadata table truncated"))?;
    for (i, v) in out.iter_mut().enumerate() {
        *v = be64(&b, i * 8);
    }
    Ok(())
}

fn write_be64s(f: &File, off: u64, v: &[u64]) -> Result<()> {
    let mut b = Vec::with_capacity(v.len() * 8);
    for x in v {
        b.extend_from_slice(&x.to_be_bytes());
    }
    f.write_all_at(&b, off)?;
    Ok(())
}

impl DiskImage for Qcow2Image {
    fn size(&self) -> u64 {
        self.hdr.size
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<()> {
        check_range(self.hdr.size, offset, buf.len() as u64)?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cs = self.cluster_size;
        let mut done = 0usize;
        while done < buf.len() {
            let g = offset + done as u64;
            let n = ((cs - g % cs) as usize).min(buf.len() - done);
            self.read_chunk(&mut st, &mut buf[done..done + n], g)?;
            done += n;
        }
        Ok(())
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_range(self.hdr.size, offset, buf.len() as u64)?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cs = self.cluster_size;
        let mut done = 0usize;
        while done < buf.len() {
            let g = offset + done as u64;
            let n = ((cs - g % cs) as usize).min(buf.len() - done);
            let host = self.cluster_for_write(&mut st, g)?;
            self.file.write_all_at(&buf[done..done + n], host + g % cs)?;
            done += n;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        if !self.read_only {
            crate::sync_file(&self.file, self.sync)?;
        }
        Ok(())
    }

    /// Mapping lookups under the lock; plain clusters are then read with
    /// one preadv per run of back-to-back clusters, straight into guest
    /// RAM and without the lock, so requests run in parallel.
    fn read_to_guest(&self, mem: &GuestMemory, offset: u64, segs: &GuestSegs) -> Result<()> {
        let total = segs_len(segs)?;
        check_range(self.hdr.size, offset, total as u64)?;
        let _gate = self.io_gate.read().unwrap_or_else(|e| e.into_inner());
        let cs = self.cluster_size;
        let mut runs = Runs::default();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut done = 0usize;
            while done < total {
                let g = offset + done as u64;
                let n = ((cs - g % cs) as usize).min(total - done);
                let e = self.l2_entry(&mut st, g)?;
                match Self::plain_host(e, g, cs) {
                    Some(host) => runs.push(done, n, host),
                    None => {
                        // Zero, compressed or backing: small, rare, bounced.
                        let mut buf = vec![0u8; n];
                        self.read_chunk(&mut st, &mut buf, g)?;
                        crate::scatter(mem, &sub_segs(segs, done, n), &buf)?;
                    }
                }
                done += n;
            }
        }
        for (start, len, host) in runs.0 {
            mem.read_file(&self.file, host, &sub_segs(segs, start, len))?;
        }
        Ok(())
    }

    /// Allocation (with its copy-up) under the lock; data to clusters
    /// that already exist goes straight from guest RAM, without the lock.
    fn write_from_guest(&self, mem: &GuestMemory, offset: u64, segs: &GuestSegs) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let total = segs_len(segs)?;
        check_range(self.hdr.size, offset, total as u64)?;
        let _gate = self.io_gate.read().unwrap_or_else(|e| e.into_inner());
        let cs = self.cluster_size;
        let mut runs = Runs::default();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut done = 0usize;
            while done < total {
                let g = offset + done as u64;
                let n = ((cs - g % cs) as usize).min(total - done);
                let e = self.l2_entry(&mut st, g)?;
                let l1_idx = (g / cs / self.l2_entries()) as usize;
                let l2_ours = st.l1.get(l1_idx).is_some_and(|l1e| l1e & L1_COPIED != 0);
                let ready = l2_ours && e & L2_COPIED != 0 && Self::plain_host(e, g, cs).is_some();
                if ready {
                    runs.push(done, n, (e & OFFSET_MASK) + g % cs);
                } else {
                    let data = crate::gather(mem, &sub_segs(segs, done, n))?;
                    let (host, wrote) = self.cluster_for_write_with(&mut st, g, Some(&data))?;
                    if !wrote {
                        self.file.write_all_at(&data, host + g % cs)?;
                    }
                }
                done += n;
            }
        }
        for (start, len, host) in runs.0 {
            mem.write_file(&self.file, host, &sub_segs(segs, start, len))?;
        }
        Ok(())
    }

    fn freeze(&self) {
        let _ = crate::lock_file(&self.file, false);
    }

    /// Whole clusters become zero clusters (space returned to the host);
    /// partial ones are left alone (discard is advisory).
    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_range(self.hdr.size, offset, len)?;
        let cs = self.cluster_size;
        let (s, e) = (offset.div_ceil(cs) * cs, (offset + len) / cs * cs);
        if e > s {
            self.zero_clusters(s, e)?;
        }
        Ok(())
    }

    fn write_zeroes(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_range(self.hdr.size, offset, len)?;
        let cs = self.cluster_size;
        let (s, e) = (offset.div_ceil(cs) * cs, (offset + len) / cs * cs);
        if e <= s {
            return self.write_zero_bytes(offset, len);
        }
        self.write_zero_bytes(offset, s - offset)?;
        self.zero_clusters(s, e)?;
        self.write_zero_bytes(e, offset + len - e)
    }
}

impl Qcow2Image {
    fn write_zero_bytes(&self, off: u64, len: u64) -> Result<()> {
        if len > 0 {
            self.write_at(&vec![0u8; len as usize], off)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backing_names_are_relative_up_to_two_levels() {
        let td = tempfile::tempdir().unwrap();
        let vm = td.path().join("other/vm");
        std::fs::create_dir_all(vm.join("vm.state/disks")).unwrap();
        let base = vm.join("vm.qcow2");
        let far = td.path().join("far.qcow2");
        for f in [&base, &far] {
            std::fs::write(f, b"").unwrap();
        }
        let top = vm.join("vm.state/disks/top.qcow2");
        assert_eq!(backing_name(&top, &vm.join("vm.state/disks/x.qcow2")), "x.qcow2");
        assert_eq!(backing_name(&top, &base), "../../vm.qcow2");
        assert_eq!(backing_name(&top, &far), far.to_string_lossy(), "outside the VM folder: absolute");
    }
    use crate::raw::RawImage;

    #[test]
    fn create_write_read_reopen() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("a.qcow2");
        Qcow2Image::create(&p, 1 << 30, None).unwrap();
        {
            let q = Qcow2Image::open(&p, false).unwrap();
            let mut b = vec![1u8; 100];
            q.read_at(&mut b, 0).unwrap();
            assert!(b.iter().all(|&x| x == 0));
            q.write_at(b"hello qcow2", 65530).unwrap(); // spans 2 clusters
            q.write_at(b"far away", (1 << 30) - 8).unwrap();
            q.flush().unwrap();
        }
        let q = Qcow2Image::open(&p, true).unwrap();
        let mut b = [0u8; 11];
        q.read_at(&mut b, 65530).unwrap();
        assert_eq!(&b, b"hello qcow2");
        let mut b = [0u8; 8];
        q.read_at(&mut b, (1 << 30) - 8).unwrap();
        assert_eq!(&b, b"far away");
        assert!(q.read_at(&mut b, 1 << 30).is_err());
    }

    #[test]
    fn fold_keeps_data_and_shortens_chain() {
        const C: u64 = 64 << 10;
        let td = tempfile::tempdir().unwrap();
        let (base, mid, top) = (td.path().join("base.raw"), td.path().join("mid.qcow2"), td.path().join("top.qcow2"));
        std::fs::write(&base, vec![1u8; 8 * C as usize]).unwrap();
        Qcow2Image::create(&mid, 8 * C, Some((&base, Format::Raw))).unwrap();
        {
            let m = Qcow2Image::open(&mid, false).unwrap();
            m.write_at(&[2; 100], C + 10).unwrap(); // cluster 1: only in mid
            m.write_at(&[2; 100], 3 * C).unwrap(); // cluster 3: mid, then top
            m.write_at(&vec![0; C as usize], 5 * C).unwrap(); // cluster 5: zeros hide base
        }
        Qcow2Image::create(&top, 8 * C, Some((&mid, Format::Qcow2))).unwrap();
        {
            let t = Qcow2Image::open(&top, false).unwrap();
            t.write_at(&[3; 100], 3 * C).unwrap();
            t.write_at(&[3; 100], 6 * C).unwrap();
        }
        let read_all = |p: &Path| {
            let q = Qcow2Image::open(p, true).unwrap();
            let mut v = vec![0u8; 8 * C as usize];
            q.read_at(&mut v, 0).unwrap();
            v
        };
        let before = read_all(&top);
        assert_eq!(before[(C + 10) as usize], 2);
        assert_eq!(before[(5 * C) as usize], 0);

        let folded = fold_backing(&top, &OpenPolicy::default()).unwrap();
        assert_eq!(folded.canonicalize().unwrap(), mid.canonicalize().unwrap());
        std::fs::remove_file(&mid).unwrap();
        assert_eq!(read_all(&top), before);
        let t = Qcow2Image::open(&top, true).unwrap();
        assert_eq!(t.hdr.backing_file.as_deref(), Some("base.raw"));
        assert_eq!(t.hdr.backing_format.as_deref(), Some("raw"));
        let e = t.l2_entry(&mut t.state.lock().unwrap(), 5 * C).unwrap();
        assert_eq!(e & OFFSET_MASK, 0, "mid's zeroes folded up as a marker, not data");

        drop(t);
        // And once more down to no backing at all.
        set_backing(&top, None).unwrap();
        let t = Qcow2Image::open(&top, true).unwrap();
        assert!(t.hdr.backing_file.is_none());
    }

    #[test]
    fn discard_zeroes_and_frees_even_over_a_backing_file() {
        use std::os::unix::fs::MetadataExt;
        const C: u64 = 64 << 10;
        let td = tempfile::tempdir().unwrap();
        let (base, top) = (td.path().join("base.raw"), td.path().join("top.qcow2"));
        std::fs::write(&base, vec![7u8; 8 * C as usize]).unwrap();
        Qcow2Image::create(&top, 8 * C, Some((&base, Format::Raw))).unwrap();
        let q = Qcow2Image::open(&top, false).unwrap();
        q.write_at(&vec![1u8; 4 * C as usize], 0).unwrap();
        q.flush().unwrap();
        let before = std::fs::metadata(&top).unwrap().blocks();
        // Clusters 1 and 2 entirely, plus half of 0 and 3 (left alone).
        q.discard(C / 2, 3 * C).unwrap();
        let mut b = vec![0u8; 8 * C as usize];
        q.read_at(&mut b, 0).unwrap();
        assert!(b[..C as usize].iter().all(|&x| x == 1));
        assert!(b[C as usize..3 * C as usize].iter().all(|&x| x == 0), "not the backing file's 7s");
        assert!(b[3 * C as usize..4 * C as usize].iter().all(|&x| x == 1));
        assert!(b[4 * C as usize..].iter().all(|&x| x == 7));
        // Holes over never-written clusters hide the backing file too.
        q.discard(5 * C, C).unwrap();
        q.read_at(&mut b[..C as usize], 5 * C).unwrap();
        assert!(b[..C as usize].iter().all(|&x| x == 0));
        let after = std::fs::metadata(&top).unwrap().blocks();
        assert!(after < before, "host blocks {before} -> {after}");
        // Writing into a zero cluster: rest of it stays zero.
        q.write_at(&[9, 9], C + 100).unwrap();
        let mut c = vec![0u8; C as usize];
        q.read_at(&mut c, C).unwrap();
        assert_eq!((c[99], c[100], c[101], c[102]), (0, 9, 9, 0));
        // Reopen: same picture.
        drop(q);
        let q = Qcow2Image::open(&top, true).unwrap();
        q.read_at(&mut c, 2 * C).unwrap();
        assert!(c.iter().all(|&x| x == 0));
        drop(q); // our lock keeps qemu-img out, even with -U, on macOS
        // Metadata consistent for other tools too, when one is around.
        if let Ok(out) = std::process::Command::new("qemu-img").args(["check", "-U"]).arg(&top).output() {
            assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        }
    }

    #[test]
    fn discard_across_many_l2_tables() {
        // 512-byte clusters: an L2 table covers 32 KiB, so this walks far
        // more tables than the cache holds.
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("small.qcow2");
        let size = 16u64 << 20;
        {
            let f = std::process::Command::new("qemu-img")
                .args(["create", "-q", "-f", "qcow2", "-o", "cluster_size=512"])
                .arg(&p)
                .arg(size.to_string())
                .status();
            if !f.is_ok_and(|s| s.success()) {
                return; // no qemu-img here
            }
        }
        let q = Qcow2Image::open(&p, false).unwrap();
        let step = 32 << 10;
        for off in (0..size).step_by(step) {
            q.write_at(&[1u8; 512], off).unwrap();
        }
        q.discard(0, size).unwrap();
        drop(q);
        let q = Qcow2Image::open(&p, true).unwrap();
        let mut b = [0u8; 512];
        for off in (0..size).step_by(step) {
            q.read_at(&mut b, off).unwrap();
            assert!(b.iter().all(|&x| x == 0), "stale data at {off}");
        }
        drop(q); // our lock keeps qemu-img out, even with -U, on macOS
        let out = std::process::Command::new("qemu-img").args(["check", "-U"]).arg(&p).output().unwrap();
        assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn discarded_space_is_reused_and_tail_trimmed() {
        const C: u64 = 64 << 10;
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("r.qcow2");
        Qcow2Image::create(&p, 64 * C, None).unwrap();
        let len = || std::fs::metadata(&p).unwrap().len();
        let q = Qcow2Image::open(&p, false).unwrap();
        q.write_at(&vec![1u8; 16 * C as usize], 0).unwrap();
        let full = len();
        // Guest deletes most of it, then writes elsewhere: no growth.
        q.discard(4 * C, 12 * C).unwrap();
        q.write_at(&vec![2u8; 8 * C as usize], 32 * C).unwrap();
        assert_eq!(len(), full, "freed clusters reused");
        q.discard(32 * C, 8 * C).unwrap();
        drop(q);
        // Reopen: free clusters at the end are cut off the file.
        let q = Qcow2Image::open(&p, false).unwrap();
        assert!(len() < full, "{} !< {full}", len());
        let mut b = vec![0u8; 16 * C as usize];
        q.read_at(&mut b, 0).unwrap();
        assert!(b[..4 * C as usize].iter().all(|&x| x == 1));
        assert!(b[4 * C as usize..].iter().all(|&x| x == 0));
        q.write_at(&vec![3u8; 4 * C as usize], 50 * C).unwrap();
        drop(q);
        let q = Qcow2Image::open(&p, true).unwrap();
        q.read_at(&mut b[..4 * C as usize], 50 * C).unwrap();
        assert!(b[..4 * C as usize].iter().all(|&x| x == 3));
        drop(q);
        if let Ok(out) = std::process::Command::new("qemu-img").args(["check"]).arg(&p).output() {
            assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        }
    }

    #[test]
    fn compact_keeps_data_and_shrinks() {
        const C: u64 = 64 << 10;
        let td = tempfile::tempdir().unwrap();
        let (base, p) = (td.path().join("b.raw"), td.path().join("c.qcow2"));
        std::fs::write(&base, vec![7u8; 64 * C as usize]).unwrap();
        Qcow2Image::create(&p, 64 * C, Some((&base, Format::Raw))).unwrap();
        {
            let q = Qcow2Image::open(&p, false).unwrap();
            for round in 0..8u8 {
                q.write_at(&vec![round + 1; 8 * C as usize], 8 * C).unwrap();
                q.discard(8 * C, 8 * C).unwrap();
            }
            q.write_at(&vec![9u8; 4 * C as usize], 20 * C).unwrap();
            q.discard(30 * C, 2 * C).unwrap(); // zeros over the base's 7s
            q.write_at(&vec![0u8; 2 * C as usize], 40 * C).unwrap(); // zero-filled data
        }
        let read_all = |p: &Path| {
            let q = Qcow2Image::open(p, true).unwrap();
            let mut v = vec![0u8; 64 * C as usize];
            q.read_at(&mut v, 0).unwrap();
            v
        };
        let want = read_all(&p);
        // Someone using it: refused.
        let busy = Qcow2Image::open(&p, true).unwrap();
        assert!(compact(&p, &OpenPolicy::default()).is_err());
        drop(busy);
        let (before, after) = compact(&p, &OpenPolicy::default()).unwrap();
        assert!(after <= before, "{after} > {before}");
        assert_eq!(read_all(&p), want);
        let q = Qcow2Image::open(&p, true).unwrap();
        assert_eq!(q.l2_entry(&mut q.state.lock().unwrap(), 40 * C).unwrap() & OFFSET_MASK, 0, "zero-filled data became a marker");
        drop(q);
        if let Ok(out) = std::process::Command::new("qemu-img").args(["check"]).arg(&p).output() {
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        }
    }

    #[test]
    fn write_zeroes_handles_partial_clusters() {
        const C: u64 = 64 << 10;
        let td = tempfile::tempdir().unwrap();
        let top = td.path().join("z.qcow2");
        Qcow2Image::create(&top, 4 * C, None).unwrap();
        let q = Qcow2Image::open(&top, false).unwrap();
        q.write_at(&vec![5u8; 4 * C as usize], 0).unwrap();
        q.write_zeroes(C / 2, 2 * C).unwrap();
        let mut b = vec![0u8; 4 * C as usize];
        q.read_at(&mut b, 0).unwrap();
        let z = |r: std::ops::Range<u64>| b[r.start as usize..r.end as usize].iter().all(|&x| x == 0);
        let f = |r: std::ops::Range<u64>| b[r.start as usize..r.end as usize].iter().all(|&x| x == 5);
        assert!(f(0..C / 2) && z(C / 2..C / 2 + 2 * C) && f(C / 2 + 2 * C..4 * C));
    }

    #[test]
    fn images_are_locked_against_other_writers() {
        let td = tempfile::tempdir().unwrap();
        let (base, top) = (td.path().join("base.qcow2"), td.path().join("top.qcow2"));
        Qcow2Image::create(&base, 1 << 20, None).unwrap();
        let w = Qcow2Image::open(&base, false).unwrap();
        let e = Qcow2Image::open(&base, false).unwrap_err().to_string();
        assert!(e.contains("in use by another VM"), "{e}");
        assert!(Qcow2Image::open(&base, true).is_err(), "readers wait for the writer");
        // Snapshot: the writer becomes a layer, others may read it.
        w.freeze();
        let r1 = Qcow2Image::open(&base, true).unwrap();
        Qcow2Image::create(&top, 1 << 20, Some((&base, Format::Qcow2))).unwrap();
        let _t = Qcow2Image::open(&top, false).unwrap();
        // Nobody may write a layer others are reading.
        drop(w);
        assert!(Qcow2Image::open(&base, false).is_err());
        drop(r1);
        drop(_t);
        assert!(Qcow2Image::open(&base, false).is_ok());
    }

    #[test]
    fn short_v3_header_is_an_error_not_a_panic() {
        // Found by fuzzing: v3 magic in a file shorter than the v3 header.
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("short.qcow2");
        let mut b = vec![0u8; 80];
        b[..4].copy_from_slice(&MAGIC.to_be_bytes());
        b[4..8].copy_from_slice(&3u32.to_be_bytes());
        b[20..24].copy_from_slice(&16u32.to_be_bytes());
        b[56..60].copy_from_slice(&1u32.to_be_bytes());
        std::fs::write(&p, b).unwrap();
        assert!(Qcow2Image::open(&p, true).is_err());
    }

    #[test]
    fn set_backing_refuses_foreign_layouts() {
        let td = tempfile::tempdir().unwrap();
        let img = td.path().join("x.qcow2");
        Qcow2Image::create(&img, 1 << 20, None).unwrap();
        // Pretend another tool wrote a longer header.
        let f = std::fs::OpenOptions::new().write(true).open(&img).unwrap();
        f.write_all_at(&112u32.to_be_bytes(), 100).unwrap();
        assert!(set_backing(&img, None).is_err());
    }

    /// Guest RAM in two regions, so buffers can straddle a boundary.
    fn guest_mem() -> GuestMemory {
        let ps = vroom_memory::page_size() as u64;
        let a = 64 * ps;
        GuestMemory::new(&[(crate::GuestAddress(0), a), (crate::GuestAddress(a), a)]).unwrap()
    }

    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }

    /// Random list of non-overlapping guest buffers, `len` bytes in all.
    fn segs(rng: &mut Lcg, mem: &GuestMemory, len: usize) -> Vec<(crate::GuestAddress, usize)> {
        let mut out = Vec::new();
        let mut left = len;
        let mut at = rng.next(mem.total_size() - len as u64 - 8 * 4096);
        while left > 0 {
            let n = if left > 512 && rng.next(3) == 0 { 1 + rng.next(left as u64 - 1) as usize } else { left };
            out.push((crate::GuestAddress(at), n));
            at += n as u64 + rng.next(4096);
            left -= n;
        }
        out
    }

    #[test]
    fn guest_io_matches_a_model() {
        const C: u64 = 64 << 10;
        const SIZE: u64 = 32 * C;
        let td = tempfile::tempdir().unwrap();
        let base = td.path().join("base.raw");
        let base_data: Vec<u8> = (0..SIZE).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&base, &base_data).unwrap();
        let ov = td.path().join("ov.qcow2");
        Qcow2Image::create(&ov, SIZE, Some((&base, Format::Raw))).unwrap();
        let q = Qcow2Image::open(&ov, false).unwrap();
        let mem = guest_mem();
        let mut model = base_data;
        let mut rng = Lcg(42);
        for step in 0..600u32 {
            let len = 1 + rng.next(3 * C) as usize;
            let off = rng.next(SIZE - len as u64);
            let (o, l) = (off as usize, len);
            match rng.next(5) {
                0 | 1 => {
                    let sg = segs(&mut rng, &mem, len);
                    let fill: Vec<u8> = (0..len).map(|i| (i as u32 ^ step) as u8).collect();
                    crate::scatter(&mem, &sg, &fill).unwrap();
                    q.write_from_guest(&mem, off, &sg).unwrap();
                    model[o..o + l].copy_from_slice(&fill);
                }
                2 => {
                    q.discard(off, len as u64).unwrap();
                    let (s, e) = (off.div_ceil(C) * C, (off + len as u64) / C * C);
                    if e > s {
                        model[s as usize..e as usize].fill(0);
                    }
                }
                3 => {
                    let sg = segs(&mut rng, &mem, len);
                    q.read_to_guest(&mem, off, &sg).unwrap();
                    assert_eq!(crate::gather(&mem, &sg).unwrap(), model[o..o + l], "step {step}");
                }
                _ => {
                    let mut b = vec![0u8; len];
                    q.read_at(&mut b, off).unwrap();
                    assert_eq!(b, model[o..o + l], "step {step}");
                }
            }
        }
        // Out of range and outside RAM: errors.
        let sg = vec![(crate::GuestAddress(0), 512)];
        assert!(q.read_to_guest(&mem, SIZE, &sg).is_err());
        assert!(q.write_from_guest(&mem, 0, &[(mem.end_addr(), 512)]).is_err());
    }

    #[test]
    fn parallel_guest_io_and_discards() {
        const C: u64 = 64 << 10;
        const SIZE: u64 = 64 * C;
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("p.qcow2");
        Qcow2Image::create(&p, SIZE, None).unwrap();
        let q = Arc::new(Qcow2Image::open(&p, false).unwrap());
        let mem = guest_mem();
        // Thread t owns clusters t, t+4, ...: writes, reads back, discards.
        let threads: Vec<_> = (0..4u64)
            .map(|t| {
                let (q, mem) = (q.clone(), mem.clone());
                std::thread::spawn(move || {
                    let buf = crate::GuestAddress(t * 2 * C);
                    for round in 0..40u64 {
                        let cl = (t + 4 * (round % 16)) * C;
                        let v = (t * 50 + round) as u8;
                        mem.fill(buf, C, v).unwrap();
                        q.write_from_guest(&mem, cl, &[(buf, C as usize)]).unwrap();
                        let back = crate::GuestAddress(buf.0 + C);
                        q.read_to_guest(&mem, cl, &[(back, C as usize)]).unwrap();
                        let mut b = vec![0u8; C as usize];
                        mem.read(back, &mut b).unwrap();
                        assert!(b.iter().all(|&x| x == v));
                        if round % 3 == 0 {
                            q.discard(cl, C).unwrap();
                            q.read_at(&mut b, cl).unwrap();
                            assert!(b.iter().all(|&x| x == 0));
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
    }

    #[test]
    fn overlay_cow_leaves_base_untouched() {
        let td = tempfile::tempdir().unwrap();
        let base = td.path().join("base.raw");
        std::fs::write(&base, vec![7u8; 1 << 20]).unwrap();
        let ov = td.path().join("ov.qcow2");
        Qcow2Image::create(&ov, 1 << 20, Some((&base, Format::Raw))).unwrap();
        let q = Qcow2Image::open(&ov, false).unwrap();
        let mut b = [0u8; 4];
        q.read_at(&mut b, 1000).unwrap();
        assert_eq!(b, [7; 4]);
        q.write_at(&[9, 9], 1001).unwrap();
        q.read_at(&mut b, 1000).unwrap();
        assert_eq!(b, [7, 9, 9, 7]);
        let r = RawImage::open(&base, true).unwrap();
        r.read_at(&mut b, 1000).unwrap();
        assert_eq!(b, [7; 4]);
    }

    #[test]
    fn overlay_on_open_image_freezes_lower_layer() {
        let td = tempfile::tempdir().unwrap();
        let base = td.path().join("base.qcow2");
        Qcow2Image::create(&base, 1 << 20, None).unwrap();
        let lower: Arc<dyn DiskImage> = Arc::new(Qcow2Image::open(&base, false).unwrap());
        lower.write_at(b"before", 0).unwrap();
        let top_path = td.path().join("top.qcow2");
        lower.freeze(); // as a snapshot does
        let top = Qcow2Image::create_overlay(&top_path, &base, Format::Qcow2, lower.clone()).unwrap();
        top.write_at(b"after!", 0).unwrap();
        let mut b = [0u8; 6];
        lower.read_at(&mut b, 0).unwrap();
        assert_eq!(&b, b"before"); // snapshot layer unchanged
        top.read_at(&mut b, 0).unwrap();
        assert_eq!(&b, b"after!");
        drop(top);
        // Reopen from disk: chain resolves through the header.
        let again = Qcow2Image::open(&top_path, true).unwrap();
        again.read_at(&mut b, 0).unwrap();
        assert_eq!(&b, b"after!");
        again.read_at(&mut b[..1], 100).unwrap();
    }

    #[test]
    fn backing_outside_allowed_dir_refused() {
        let td = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let secret = other.path().join("secret");
        std::fs::write(&secret, b"ssh key").unwrap();
        let ov = td.path().join("evil.qcow2");
        Qcow2Image::create(&ov, 1 << 20, Some((&secret, Format::Raw))).unwrap();
        let e = Qcow2Image::open(&ov, true).unwrap_err().to_string();
        assert!(e.contains("outside the allowed"), "{e}");
        let pol = OpenPolicy { allowed_dirs: vec![other.path().to_path_buf()], ..Default::default() };
        assert!(Qcow2Image::open_with(&ov, true, &pol, 0).is_ok());
    }

    #[test]
    fn garbage_headers_rejected() {
        let td = tempfile::tempdir().unwrap();
        let p = td.path().join("x.qcow2");
        Qcow2Image::create(&p, 1 << 20, None).unwrap();
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        // cluster_bits = 40
        f.write_all_at(&40u32.to_be_bytes(), 20).unwrap();
        assert!(Qcow2Image::open(&p, true).is_err());
        f.write_all_at(&16u32.to_be_bytes(), 20).unwrap();
        // l1 size way too small for virtual size
        f.write_all_at(&(1u64 << 40).to_be_bytes(), 24).unwrap();
        assert!(Qcow2Image::open(&p, true).is_err());
        f.write_all_at(&(1u64 << 20).to_be_bytes(), 24).unwrap();
        // protocol-style backing name
        assert!(resolve_backing(&p, "nbd:evil:1234", Some("raw"), &OpenPolicy::default()).is_err());
        assert!(Qcow2Image::open(&p, true).is_ok());
    }

    #[test]
    fn allowed_dirs_are_exact_not_below() {
        let td = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir(other.path().join("sub")).unwrap();
        let deep = other.path().join("sub/secret");
        std::fs::write(&deep, b"ssh key").unwrap();
        let ov = td.path().join("ov.qcow2");
        Qcow2Image::create(&ov, 1 << 20, Some((&deep, Format::Raw))).unwrap();
        let pol = OpenPolicy { allowed_dirs: vec![other.path().to_path_buf()], ..Default::default() };
        let e = Qcow2Image::open_with(&ov, true, &pol, 0).unwrap_err().to_string();
        assert!(e.contains("outside the allowed"), "{e}");
        assert!(chain(&ov, &pol).is_err());
        // A link in the allowed dir to a file below it: resolved, then refused.
        std::os::unix::fs::symlink(&deep, other.path().join("link")).unwrap();
        let ov2 = td.path().join("ov2.qcow2");
        Qcow2Image::create(&ov2, 1 << 20, Some((&other.path().join("link"), Format::Raw))).unwrap();
        set_backing(&ov2, Some((&other.path().join("link"), Format::Raw))).unwrap();
        assert!(Qcow2Image::open_with(&ov2, true, &pol, 0).is_err());
    }

    /// Drop the backing-format extension (as old qemu-img left it).
    fn forget_backing_format(p: &Path) {
        let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
        f.write_all_at(&[0u8; 8], 104).unwrap();
    }

    #[test]
    fn a_backing_format_is_never_guessed() {
        let td = tempfile::tempdir().unwrap();
        // A raw base the guest wrote a qcow2 header into.
        let base = td.path().join("base.img");
        let fake = td.path().join("fake.qcow2");
        Qcow2Image::create(&fake, 1 << 20, None).unwrap();
        std::fs::copy(&fake, &base).unwrap();
        let ov = td.path().join("ov.qcow2");
        Qcow2Image::create(&ov, 1 << 20, Some((&base, Format::Raw))).unwrap();
        let q = Qcow2Image::open(&ov, true).unwrap();
        assert_eq!(q.backing_fmt, Some(Format::Raw));
        let mut b = [0u8; 4];
        q.read_at(&mut b, 0).unwrap();
        assert_eq!(b, MAGIC.to_be_bytes(), "read as raw bytes");
        assert_eq!(chain(&ov, &OpenPolicy::default()).unwrap().len(), 2, "raw ends the chain");
        forget_backing_format(&ov);
        let e = Qcow2Image::open(&ov, true).unwrap_err().to_string();
        assert!(e.contains("no backing format"), "{e}");
        assert!(chain(&ov, &OpenPolicy::default()).is_err());
        assert!(compact(&ov, &OpenPolicy::default()).is_err());
    }

    #[test]
    fn a_pinned_chain_has_only_its_layers_and_base() {
        let td = tempfile::tempdir().unwrap();
        let layers = td.path().join("vm.state/disks");
        std::fs::create_dir_all(&layers).unwrap();
        let base = td.path().join("disk.img");
        let fake = td.path().join("other-vm.qcow2");
        Qcow2Image::create(&fake, 1 << 20, None).unwrap();
        std::fs::copy(&fake, &base).unwrap();
        let pol = OpenPolicy { pinned: Some(Pinned { layers: layers.clone(), bases: vec![(base.clone(), Some(Format::Raw))] }), ..Default::default() };
        // Base: as the VM file says (raw), whatever the overlay recorded.
        let l1 = layers.join("disk0-1-000000001.qcow2");
        Qcow2Image::create(&l1, 1 << 20, Some((&base, Format::Qcow2))).unwrap();
        let q = Qcow2Image::open_with(&l1, true, &pol, 0).unwrap();
        assert_eq!(q.backing_fmt, Some(Format::Raw));
        drop(q);
        let l2 = layers.join("disk0-1-000000002.qcow2");
        Qcow2Image::create(&l2, 1 << 20, Some((&l1, Format::Qcow2))).unwrap();
        assert_eq!(chain(&l2, &pol).unwrap(), [l2.clone(), l1.canonicalize().unwrap(), base.canonicalize().unwrap()]);
        // Another file next to the base (another VM's disk): refused.
        set_backing(&l1, Some((&fake, Format::Qcow2))).unwrap();
        assert!(Qcow2Image::open_with(&l2, true, &pol, 0).is_err());
        assert!(chain(&l2, &pol).is_err());
        assert!(Qcow2Image::open_with(&l1, true, &OpenPolicy::default(), 0).is_err(), "not in its own dir either");
        // A link in the layers dir to it.
        std::os::unix::fs::symlink(&fake, layers.join("disk0-1-000000003.qcow2")).unwrap();
        set_backing(&l1, Some((&layers.join("disk0-1-000000003.qcow2"), Format::Qcow2))).unwrap();
        assert!(Qcow2Image::open_with(&l2, true, &pol, 0).is_err());
        // A hard link in the layers dir.
        let hard = layers.join("disk0-1-000000004.qcow2");
        std::fs::hard_link(&fake, &hard).unwrap();
        set_backing(&l1, Some((&hard, Format::Qcow2))).unwrap();
        assert!(Qcow2Image::open_with(&l2, true, &pol, 0).is_err());
        // A base that names a backing file of its own.
        let qbase = td.path().join("disk.qcow2");
        Qcow2Image::create(&qbase, 1 << 20, Some((&fake, Format::Qcow2))).unwrap();
        let pol = OpenPolicy { pinned: Some(Pinned { layers: layers.clone(), bases: vec![(qbase.clone(), Some(Format::Qcow2))] }), ..Default::default() };
        let e = Qcow2Image::open_with(&qbase, false, &pol, 0).unwrap_err().to_string();
        assert!(e.contains("add backing"), "{e}");
        set_backing(&l1, Some((&qbase, Format::Qcow2))).unwrap();
        assert!(Qcow2Image::open_with(&l1, true, &pol, 0).is_err());
        assert!(chain(&l1, &pol).is_err());
    }

    #[test]
    fn a_pinned_base_names_only_the_backing_the_vm_file_names() {
        let td = tempfile::tempdir().unwrap();
        let layers = td.path().join("vm.state/disks");
        std::fs::create_dir_all(&layers).unwrap();
        let backing = td.path().join("base.qcow2");
        Qcow2Image::create(&backing, 1 << 20, None).unwrap();
        let other = td.path().join("other-vm.qcow2");
        Qcow2Image::create(&other, 1 << 20, None).unwrap();
        let disk = td.path().join("disk.qcow2");
        Qcow2Image::create(&disk, 1 << 20, Some((&backing, Format::Qcow2))).unwrap();
        let pinned = Some(Pinned { layers: layers.clone(), bases: vec![(disk.clone(), Some(Format::Qcow2))] });
        let named = OpenPolicy { pinned: pinned.clone(), base_backing: BaseBacking::Named(vec![(disk.clone(), backing.clone())]), ..Default::default() };
        // Named: accepted, and so is a layer on it.
        let q = Qcow2Image::open_with(&disk, false, &named, 0).unwrap();
        assert_eq!(q.backing_path(), Some(backing.canonicalize().unwrap().as_path()));
        drop(q);
        let l1 = layers.join("disk0-1-000000001.qcow2");
        Qcow2Image::create(&l1, 1 << 20, Some((&disk, Format::Qcow2))).unwrap();
        assert!(Qcow2Image::open_with(&l1, false, &named, 0).is_ok());
        assert_eq!(chain(&l1, &named).unwrap(), [l1.clone(), disk.canonicalize().unwrap(), backing.canonicalize().unwrap()]);
        // Unnamed: refused, and the error says what to add.
        let unnamed = OpenPolicy { pinned: pinned.clone(), ..Default::default() };
        let e = Qcow2Image::open_with(&disk, false, &unnamed, 0).unwrap_err().to_string();
        assert!(e.contains("add backing = "), "{e}");
        assert!(chain(&l1, &unnamed).is_err());
        // The header names another file: refused.
        set_backing(&disk, Some((&other, Format::Qcow2))).unwrap();
        let e = Qcow2Image::open_with(&disk, false, &named, 0).unwrap_err().to_string();
        assert!(e.contains("the VM file says"), "{e}");
        assert!(chain(&l1, &named).is_err());
        // A link to the named file: refused.
        std::os::unix::fs::symlink(&backing, td.path().join("link.qcow2")).unwrap();
        set_backing(&disk, Some((&td.path().join("link.qcow2"), Format::Qcow2))).unwrap();
        assert!(Qcow2Image::open_with(&disk, false, &named, 0).is_err());
        // No recorded format: refused.
        set_backing(&disk, Some((&backing, Format::Qcow2))).unwrap();
        forget_backing_format(&disk);
        assert!(Qcow2Image::open_with(&disk, false, &named, 0).is_err());
        set_backing(&disk, Some((&backing, Format::Qcow2))).unwrap();
        // Below the named file, the read-only rules: its own dir only.
        let far = tempfile::tempdir().unwrap();
        let secret = far.path().join("secret");
        std::fs::write(&secret, b"key").unwrap();
        set_backing(&backing, Some((&secret, Format::Raw))).unwrap();
        let e = Qcow2Image::open_with(&disk, false, &named, 0).unwrap_err().to_string();
        assert!(e.contains("outside the allowed"), "{e}");
        assert!(chain(&disk, &named).is_err());
        set_backing(&backing, Some((&other, Format::Qcow2))).unwrap();
        assert_eq!(chain(&disk, &named).unwrap().len(), 3, "next to it: fine");
        // Prune's rules: read-only rules below the base.
        let prune = OpenPolicy { pinned, base_backing: BaseBacking::ReadOnlyRules, ..Default::default() };
        assert!(Qcow2Image::open_with(&l1, true, &prune, 0).is_ok());
    }
}
