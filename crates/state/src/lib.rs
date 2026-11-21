//! State directory housekeeping: one VMM per state dir, listing and
//! deleting snapshots, and pruning disk layers nothing needs any more.
//!
//! Layers form a tree (`<state>/disks/*.qcow2`, each backed by its parent,
//! the configured image at the root). A layer is needed if a disk pointer,
//! a snapshot or the suspend image names it, or if a needed layer is built
//! on it. Unneeded layers are deleted; a layer only kept alive by a single
//! child is folded into that child, so chains don't grow without bound.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use vroom_block::qcow2::{fold_backing, BaseBacking, OpenPolicy, Pinned};
use vroom_snapshot::SnapshotDir;

pub mod hostile;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Another vroom process (a running VM) holds the state dir.
    #[error("{0} is in use by another vroom process")]
    Busy(String),
    #[error("{0}")]
    Setup(String),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Held for as long as a VMM (or a housekeeping command) uses a state dir.
#[derive(Debug)]
pub struct StateLock(File);

impl StateLock {
    pub fn acquire(dir: &Path) -> Result<StateLock> {
        std::fs::create_dir_all(dir)?;
        let mut o = std::fs::OpenOptions::new();
        o.read(true).write(true).create(true).truncate(false);
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        // The VMM can write this dir: a link or FIFO planted as `lock` must
        // not make us create files elsewhere or hang.
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let f = o.open(dir.join("lock"))?;
        // A probe (`in_use`) or a forked child that hasn't exec'd yet can
        // hold it for a moment: retry briefly.
        for _ in 0..20 {
            // SAFETY: valid fd we own; flock has no memory effects.
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                // Who holds it, for `holder` (the app stops a VMM that
                // hangs or lost its window).
                let _ = f.set_len(0);
                let _ = std::io::Write::write_all(&mut &f, format!("{}\n", std::process::id()).as_bytes());
                return Ok(StateLock(f));
            }
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EWOULDBLOCK) {
                return Err(Error::Io(e));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Err(Error::Busy(dir.display().to_string()))
    }

    /// Is a VMM running on this state dir? Takes a shared lock for an
    /// instant; never creates anything.
    pub fn in_use(dir: &Path) -> bool {
        let mut o = std::fs::OpenOptions::new();
        o.read(true);
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let Ok(f) = o.open(dir.join("lock")) else { return false };
        // SAFETY: valid fd we own; the lock goes away with `f`.
        let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
        r != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK)
    }

    /// The process holding the lock (it wrote its pid there), if any.
    pub fn holder(dir: &Path) -> Option<u32> {
        if !Self::in_use(dir) {
            return None;
        }
        let mut o = std::fs::OpenOptions::new();
        o.read(true);
        std::os::unix::fs::OpenOptionsExt::custom_flags(&mut o, libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut s = String::new();
        let f = o.open(dir.join("lock")).ok()?;
        std::io::Read::read_to_string(&mut std::io::Read::take(f, 32), &mut s).ok()?;
        s.trim().parse().ok().filter(|&p| p > 1)
    }

    /// Bytes free for us on the state dir's filesystem (disk layers grow
    /// there). Works under the sandbox: no path lookup.
    pub fn free_bytes(&self) -> std::io::Result<u64> {
        free_bytes(&self.0)
    }
}

/// Bytes free for us on the file system holding `f`.
pub fn free_bytes(f: &File) -> std::io::Result<u64> {
    // SAFETY: zeroed statfs is valid plain data.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and out pointer.
    if unsafe { libc::fstatfs(f.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st.f_bavail as u64 * st.f_bsize as u64)
}

#[derive(Debug, Clone)]
pub struct SnapshotInfo {
    pub name: String,
    pub path: PathBuf,
    pub created_unix: u64,
    pub description: String,
    /// Bytes on disk for the snapshot itself (not its disk layers).
    pub bytes: u64,
}

fn snapshots_dir(state: &Path) -> PathBuf {
    state.join("snapshots")
}

fn dir_bytes(d: &Path) -> u64 {
    std::fs::read_dir(d)
        .map(|it| it.flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum())
        .unwrap_or(0)
}

/// Snapshots, oldest first.
pub fn list(state: &Path) -> Result<Vec<SnapshotInfo>> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(snapshots_dir(state)) else { return Ok(out) };
    for e in rd.flatten() {
        let Ok(s) = SnapshotDir::open(&e.path()) else { continue };
        out.push(SnapshotInfo {
            name: e.file_name().to_string_lossy().into_owned(),
            path: e.path(),
            created_unix: s.manifest.created_unix,
            description: s.manifest.description.clone(),
            bytes: dir_bytes(&e.path()),
        });
    }
    out.sort_by_key(|s| s.created_unix);
    Ok(out)
}

#[derive(Debug, Default)]
pub struct PruneReport {
    pub deleted: Vec<PathBuf>,
    pub folded: Vec<PathBuf>,
}

/// Delete snapshot `name`, then prune layers. The caller holds the lock.
/// `bases`: the VM's disk images (see [`prune`]).
pub fn delete(state: &Path, name: &str, bases: &[PathBuf]) -> Result<PruneReport> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return Err(Error::Setup(format!("bad snapshot name {name:?}")));
    }
    real_dir(&snapshots_dir(state))?;
    let dir = snapshots_dir(state).join(name);
    SnapshotDir::open(&dir).map_err(|e| Error::Setup(format!("snapshot {name}: {e}")))?;
    std::fs::remove_dir_all(&dir)?;
    prune(state, bases)
}

/// Layer paths something points at directly.
fn roots(state: &Path) -> Result<(BTreeSet<PathBuf>, BTreeSet<PathBuf>)> {
    let mut roots = BTreeSet::new();
    // Layers whose bytes a save pins (it checks size + mtime).
    let mut pinned = BTreeSet::new();
    let disks = state.join("disks");
    for e in std::fs::read_dir(&disks)?.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "json") {
            let v: serde_json::Value = serde_json::from_slice(&read_small(&p)?).map_err(|e| Error::Setup(e.to_string()))?;
            if let Some(a) = v.get("active").and_then(|a| a.as_str()) {
                roots.insert(present(&p, recorded(&disks, a))?);
            }
        }
    }
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(snapshots_dir(state)).map(|it| it.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    dirs.push(state.join("suspend"));
    for d in dirs {
        if !d.join("manifest.json").exists() {
            continue;
        }
        // One we can't read (damaged, or a newer vroom's) would make the
        // layers it uses look unused, and get them deleted.
        let s = SnapshotDir::open(&d).map_err(|e| Error::Setup(format!("{}: {e}; nothing pruned", d.display())))?;
        for (k, v) in &s.manifest.meta {
            if k.starts_with("disk.") {
                roots.insert(present(&d, recorded(&d, v))?);
            } else if k.starts_with("chain.") {
                // "stamp|path" per file, the save's top layer first.
                for (n, line) in v.lines().enumerate() {
                    let p = present(&d, recorded(&d, line.split_once('|').map(|(_, p)| p).unwrap_or(line)))?;
                    if n == 0 {
                        roots.insert(p.clone());
                    }
                    pinned.insert(p);
                }
            }
        }
    }
    Ok((roots, pinned))
}

/// Disk pointers are a line of JSON. Refuses links, FIFOs and big files:
/// a VMM writes these.
fn read_small(p: &Path) -> Result<Vec<u8>> {
    hostile::read_small(p, 1 << 20).map_err(|e| Error::Setup(e.to_string()))
}

/// A directory in the state dir, not a link to one somewhere else (we
/// delete files in there).
fn real_dir(p: &Path) -> Result<()> {
    hostile::real_dir(p).map_err(|e| Error::Setup(e.to_string()))
}

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

/// What `record` names must be there: one gone missing (a VM moved
/// while its records named files by their old place) would make the
/// layers it uses look unused, and get them deleted.
fn present(record: &Path, p: PathBuf) -> Result<PathBuf> {
    if p.exists() {
        Ok(p)
    } else {
        Err(Error::Setup(format!("{} names {}, which is missing: nothing pruned", record.display(), p.display())))
    }
}

/// A path a record in directory `dir` names (a disk pointer, a save):
/// relative ones are relative to `dir`.
fn recorded(dir: &Path, p: &str) -> PathBuf {
    let p = Path::new(p);
    if p.is_relative() {
        canon(&dir.join(p))
    } else {
        canon(p)
    }
}

/// Backing file of a layer. A layer we can't open stops everything: guessing
/// would make its parent look unused and get it deleted.
fn parent_of(layer: &Path, policy: &OpenPolicy) -> Result<Option<PathBuf>> {
    let q = vroom_block::qcow2::Qcow2Image::open_with(layer, true, policy, 0)
        .map_err(|e| Error::Setup(format!("layer {}: {e}; not pruning", layer.display())))?;
    Ok(q.backing_path().map(canon))
}

/// Delete unneeded layers and fold single-child intermediates. `bases`:
/// the VM's disk images. The sandboxed VMM writes the layers, so their
/// backing names count only when they name another layer (a plain file in
/// `disks/`) or one of these exactly.
pub fn prune(state: &Path, bases: &[PathBuf]) -> Result<PruneReport> {
    real_dir(&state.join("disks"))?;
    let disks = canon(&state.join("disks"));
    let pinned = Pinned { layers: disks.clone(), bases: bases.iter().map(|b| (b.clone(), None)).collect() };
    // Below a base, nothing is deleted or written: the read-only rules.
    let policy = OpenPolicy { pinned: Some(pinned), base_backing: BaseBacking::ReadOnlyRules, ..Default::default() };
    let mut report = PruneReport::default();
    loop {
        let (roots, pinned) = roots(state)?;
        // Regular files only: following a link the VMM planted would make
        // its target (anywhere) a layer we may delete.
        let layers: Vec<PathBuf> = std::fs::read_dir(&disks)?
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "qcow2"))
            .collect();
        let parent: BTreeMap<PathBuf, Option<PathBuf>> =
            layers.iter().map(|l| Ok((l.clone(), parent_of(l, &policy)?))).collect::<Result<_>>()?;
        // Needed: roots and everything under them.
        let mut needed = BTreeSet::new();
        for r in &roots {
            let mut cur = Some(r.clone());
            while let Some(c) = cur {
                if !needed.insert(c.clone()) {
                    break;
                }
                cur = parent.get(&c).cloned().flatten();
            }
        }
        let mut changed = false;
        for l in &layers {
            if !needed.contains(l) {
                std::fs::remove_file(l)?;
                report.deleted.push(l.clone());
                changed = true;
            }
        }
        if changed {
            continue;
        }
        // A needed layer no one names directly, with one needed child: fold.
        let mut children: BTreeMap<&PathBuf, Vec<&PathBuf>> = BTreeMap::new();
        for (c, p) in &parent {
            if let Some(p) = p {
                if needed.contains(c) {
                    children.entry(p).or_default().push(c);
                }
            }
        }
        let fold = layers.iter().find_map(|l| match children.get(l).map(Vec::as_slice) {
            Some([only]) if !roots.contains(l) && !pinned.contains(*only) && l.starts_with(&disks) => Some((*only).clone()),
            _ => None,
        });
        let Some(child) = fold else { break };
        // Snapshots froze it (read-only); nothing names it now.
        hostile::set_mode(&child, |_| 0o600)?;
        let gone = fold_backing(&child, &policy).map_err(|e| Error::Setup(format!("fold into {}: {e}", child.display())))?;
        std::fs::remove_file(&gone)?;
        report.folded.push(gone);
    }
    Ok(report)
}

/// Layers made before vroom named backing files relative (October 2026
/// builds) name the file below them by full path, in the VM folder
/// `from`. Re-point each to the same file under `root` (`from` itself, or
/// a copy of it), named relative so the folder can be moved, renamed or
/// cloned. Data, length and modification time stay, so saves that stamp
/// the layer still match. Returns how many it re-pointed.
pub fn relink_layers(state: &Path, from: &Path, root: &Path) -> Result<usize> {
    let disks = state.join("disks");
    if std::fs::symlink_metadata(&disks).is_err() {
        return Ok(0);
    }
    real_dir(&disks)?;
    let mut n = 0;
    for layer in std::fs::read_dir(&disks)?.flatten().map(|e| e.path()) {
        // Regular files only, as prune: never write through a link.
        if !layer.extension().is_some_and(|x| x == "qcow2") || !hostile::plain_file(&layer) {
            continue;
        }
        let bad = |e: String| Error::Setup(format!("layer {}: {e}", layer.display()));
        let Some((name, Some(fmt))) = vroom_block::qcow2::backing_name_of(&layer).map_err(|e| bad(e.to_string()))? else { continue };
        let p = Path::new(&name);
        let Ok(rest) = p.strip_prefix(from) else { continue };
        // No `..` climbing out of the folder again.
        if !p.is_absolute() || !rest.components().all(|c| matches!(c, std::path::Component::Normal(_))) {
            continue;
        }
        let target = root.join(rest);
        if std::fs::symlink_metadata(&target).is_err() {
            continue;
        }
        let meta = std::fs::metadata(&layer)?;
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777;
        // Snapshots froze it read-only.
        hostile::set_mode(&layer, |m| m | 0o200)?;
        let r = vroom_block::qcow2::set_backing(&layer, Some((&target, fmt))).map_err(|e| bad(e.to_string()));
        let kept = hostile::open_rw(&layer).and_then(|f| f.set_modified(meta.modified()?));
        hostile::set_mode(&layer, |_| mode)?;
        r?;
        kept?;
        n += 1;
    }
    Ok(n)
}

/// A suspend image is waiting: the next start resumes it.
pub fn is_suspended(state: &Path) -> bool {
    state.join("suspend").join("manifest.json").is_file()
}

/// The VM file the waiting suspend image was saved with (JSON), if any.
/// The VMM writes it: the caller checks what it reads.
pub fn suspended_config(state: &Path) -> Option<serde_json::Value> {
    SnapshotDir::open(&state.join("suspend")).ok().map(|s| s.manifest.config)
}

/// Throw the suspend image away: the next start boots fresh. The caller
/// holds the lock. Its disk layers go with the next prune.
pub fn discard_suspend(state: &Path, bases: &[PathBuf]) -> Result<PruneReport> {
    let d = state.join("suspend");
    if d.exists() {
        std::fs::remove_dir_all(&d)?;
    }
    prune(state, bases)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_and_probe() {
        let t = tempfile::tempdir().unwrap();
        assert!(!StateLock::in_use(t.path()));
        let l = StateLock::acquire(t.path()).unwrap();
        assert!(StateLock::in_use(t.path()));
        assert_eq!(StateLock::holder(t.path()), Some(std::process::id()));
        assert!(matches!(StateLock::acquire(t.path()), Err(Error::Busy(_))));
        drop(l);
        assert!(!StateLock::in_use(t.path()));
        assert_eq!(StateLock::holder(t.path()), None);
        // The probe itself doesn't block a VMM from starting.
        let _l = StateLock::acquire(t.path()).unwrap();
    }

    fn mkfifo(p: &Path) {
        let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    #[test]
    fn planted_lock_files() {
        let t = tempfile::tempdir().unwrap();
        let (state, victim) = (t.path().join("vm.state"), t.path().join("victim"));
        std::fs::create_dir(&state).unwrap();
        std::os::unix::fs::symlink(&victim, state.join("lock")).unwrap();
        assert!(StateLock::acquire(&state).is_err());
        assert!(!victim.exists(), "followed the link");
        std::fs::remove_file(state.join("lock")).unwrap();
        mkfifo(&state.join("lock"));
        assert!(!StateLock::in_use(&state));
    }

    #[test]
    fn prune_stays_in_the_state_dir() {
        let t = tempfile::tempdir().unwrap();
        let state = t.path().join("vm.state");
        let disks = state.join("disks");
        std::fs::create_dir_all(&disks).unwrap();
        let outside = t.path().join("other");
        std::fs::create_dir(&outside).unwrap();
        let victim = outside.join("victim.qcow2");
        vroom_block::qcow2::Qcow2Image::create(&victim, 1 << 20, None).unwrap();
        vroom_block::qcow2::Qcow2Image::create(&disks.join("old.qcow2"), 1 << 20, None).unwrap();
        std::os::unix::fs::symlink(&victim, disks.join("evil.qcow2")).unwrap();
        let r = prune(&state, &[]).unwrap();
        assert_eq!(r.deleted, vec![disks.canonicalize().unwrap().join("old.qcow2")]);
        assert!(victim.exists(), "deleted a file outside the state dir");

        // The whole disks dir swapped for a link.
        std::fs::remove_dir_all(&disks).unwrap();
        std::os::unix::fs::symlink(&outside, &disks).unwrap();
        assert!(prune(&state, &[]).is_err());
        assert!(victim.exists());

        // A pointer file that never ends.
        std::fs::remove_file(&disks).unwrap();
        std::fs::create_dir(&disks).unwrap();
        mkfifo(&disks.join("vda.json"));
        assert!(prune(&state, &[]).is_err());

        // A snapshot this vroom can't read: its layers stay.
        std::fs::remove_file(disks.join("vda.json")).unwrap();
        let kept = disks.join("kept.qcow2");
        vroom_block::qcow2::Qcow2Image::create(&kept, 1 << 20, None).unwrap();
        let snap = state.join("snapshots").join("future");
        std::fs::create_dir_all(&snap).unwrap();
        std::fs::write(snap.join("manifest.json"), r#"{"format": 99}"#).unwrap();
        assert!(prune(&state, &[]).is_err());
        assert!(kept.exists(), "deleted a layer an unreadable snapshot may use");
    }

    #[test]
    fn prune_follows_only_layers_and_bases() {
        use vroom_block::qcow2::{set_backing, Qcow2Image};
        use vroom_block::Format;
        let t = tempfile::tempdir().unwrap();
        let state = t.path().join("vm.state");
        let disks = state.join("disks");
        std::fs::create_dir_all(&disks).unwrap();
        let base = t.path().join("disk.qcow2");
        let other = t.path().join("other-vm.qcow2");
        Qcow2Image::create(&other, 1 << 20, None).unwrap();
        // The base has a backing file of its own (`backing` in the VM file).
        let below = t.path().join("below.qcow2");
        Qcow2Image::create(&below, 1 << 20, None).unwrap();
        Qcow2Image::create(&base, 1 << 20, Some((&below, Format::Qcow2))).unwrap();
        let (l1, l2) = (disks.join("disk0-1-000000001.qcow2"), disks.join("disk0-1-000000002.qcow2"));
        Qcow2Image::create(&l1, 1 << 20, Some((&base, Format::Qcow2))).unwrap();
        Qcow2Image::create(&l2, 1 << 20, Some((&l1, Format::Qcow2))).unwrap();
        std::fs::write(disks.join("disk0.json"), r#"{"active":"disk0-1-000000002.qcow2"}"#).unwrap();
        // l1 is folded into l2.
        let r = prune(&state, std::slice::from_ref(&base)).unwrap();
        assert_eq!(r.folded.len(), 1);
        // A layer pointed at another VM's disk next to the base: nothing pruned.
        set_backing(&l2, Some((&other, Format::Qcow2))).unwrap();
        let e = prune(&state, std::slice::from_ref(&base)).unwrap_err().to_string();
        assert!(e.contains("neither"), "{e}");
        assert!(other.exists());
    }

    /// What builds before relative backing names wrote: `target` by full
    /// path, in place of the name `layer` has.
    fn full_path_backing(layer: &Path, target: &Path) {
        use std::os::unix::fs::FileExt;
        let f = std::fs::OpenOptions::new().read(true).write(true).open(layer).unwrap();
        let mut h = [0u8; 8];
        f.read_exact_at(&mut h, 8).unwrap();
        let name = target.to_str().unwrap().as_bytes();
        f.write_all_at(name, u64::from_be_bytes(h)).unwrap();
        f.write_all_at(&(name.len() as u32).to_be_bytes(), 16).unwrap();
    }

    #[test]
    fn relink_names_full_paths_relative_in_the_copy() {
        use std::os::unix::fs::PermissionsExt;
        use vroom_block::qcow2::{backing_name_of, Qcow2Image};
        use vroom_block::Format;
        let t = tempfile::tempdir().unwrap();
        let root = t.path().canonicalize().unwrap();
        let vm = root.join("vm");
        let disks = vm.join("vm.state/disks");
        std::fs::create_dir_all(&disks).unwrap();
        let (base, other) = (vm.join("vm.qcow2"), root.join("other.qcow2"));
        Qcow2Image::create(&base, 1 << 20, None).unwrap();
        Qcow2Image::create(&other, 1 << 20, None).unwrap();
        let (l1, l2, l3) = (disks.join("disk0-1-000000001.qcow2"), disks.join("disk0-1-000000002.qcow2"), disks.join("disk0-1-000000003.qcow2"));
        Qcow2Image::create(&l1, 1 << 20, Some((&base, Format::Qcow2))).unwrap();
        Qcow2Image::create(&l2, 1 << 20, Some((&l1, Format::Qcow2))).unwrap();
        Qcow2Image::create(&l3, 1 << 20, Some((&base, Format::Qcow2))).unwrap();
        full_path_backing(&l1, &base);
        full_path_backing(&l2, &l1);
        // Outside the folder, and climbing out of it: left alone.
        full_path_backing(&l3, &vm.join("x/../../other.qcow2"));
        // Frozen by a snapshot, a while ago.
        let then = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        File::options().write(true).open(&l1).unwrap().set_modified(then).unwrap();
        std::fs::set_permissions(&l1, std::fs::Permissions::from_mode(0o400)).unwrap();
        // A link the VMM left: never written through.
        std::os::unix::fs::symlink(&other, disks.join("disk0-1-000000004.qcow2")).unwrap();
        let copy = root.join("copy");
        assert!(std::process::Command::new("cp").arg("-Rp").arg(&vm).arg(&copy).status().unwrap().success());

        let name = |l: &Path| backing_name_of(l).unwrap().unwrap().0;
        let cd = copy.join("vm.state/disks");
        assert_eq!(relink_layers(&copy.join("vm.state"), &vm, &copy).unwrap(), 2);
        assert_eq!(name(&cd.join("disk0-1-000000001.qcow2")), "../../vm.qcow2");
        assert_eq!(name(&cd.join("disk0-1-000000002.qcow2")), "disk0-1-000000001.qcow2");
        assert!(name(&cd.join("disk0-1-000000003.qcow2")).ends_with("x/../../other.qcow2"));
        let m = std::fs::metadata(cd.join("disk0-1-000000001.qcow2")).unwrap();
        assert_eq!((m.permissions().mode() & 0o777, m.modified().unwrap()), (0o400, then), "stamp and mode kept");
        assert_eq!(backing_name_of(&other).unwrap(), None);
        // The original still names its own files.
        assert_eq!(name(&l1), base.to_str().unwrap());
        // In place: the same files, named relative.
        assert_eq!(relink_layers(&vm.join("vm.state"), &vm, &vm).unwrap(), 2);
        assert_eq!(name(&l1), "../../vm.qcow2");
        assert_eq!(relink_layers(&vm.join("vm.state"), &vm, &vm).unwrap(), 0, "nothing left to do");
    }
}
