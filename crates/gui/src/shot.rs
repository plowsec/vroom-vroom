//! `VROOM_SHOT=out.png vroom-gui`: render the library window to a PNG and
//! quit. `VROOM_SHOT_DO="act;act"` runs UI actions first ("newvm",
//! "palette", "search:net", "select:1", "set:cpus=2", "wait:30" seconds,
//! "until:/path" until that file is there,
//! "follow:/path" the actions appended to that file, a line each, until "quit",
//! "clone;name:web-2;rename.ok" a clone under that name ("rename;…" a new name),
//! "console:suspend" to a VM window, "wheel:1200,600,-800" the mouse
//! wheel at a point, "monshot:2:out.png" a picture of a
//! VM's second monitor window, "vmkey:57" a key to the guest (evdev
//! code; "vmkey:125+19" a combination), "vmtype:notepad" text,
//! "cohclick:X,Y[,title]" a click on a Coherence window, "tip:Text" the
//! tooltip with that exact text shown, "vmmove:X,Y"
//! the mouse to a VM window's point, "vmclick:X,Y" a left click there,
//! "vmdrag:X1,Y1,X2,Y2" a drag (Android: tap, swipe), "shot:out.png" a
//! picture now, "libshot:out.png" one of the library window, "barshot:out.png"
//! one of the Coherence bar, "cohstart:Calculator" a name in its app field
//! and Enter, "cohtype:calc" a name there without Enter (suggestions);
//! "console:net-menu", "console:net.toggle.N" and "console:net.mode.N.M" work
//! the network menu). `VROOM_SHOT_VM=1`: picture the VM window instead. Used
//! for the README pictures and
//! to check the UI without a person at the screen.

use std::path::PathBuf;
use std::time::Duration;

use slint::ComponentHandle;

use crate::msg::{self, Msg};

thread_local! {
    pub static TARGET: std::cell::RefCell<Option<crate::AppWindow>> = const { std::cell::RefCell::new(None) };
    /// Lines of a "follow:" file already run.
    static FOLLOWED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn schedule(out: PathBuf) {
    let acts = std::env::var("VROOM_SHOT_DO").unwrap_or_default();
    // Seconds to wait before the picture (a VM window needs its guest up).
    let delay = std::env::var("VROOM_SHOT_DELAY").ok().and_then(|d| d.parse::<f64>().ok()).unwrap_or(1.4);
    let acts: Vec<String> = acts.split(';').map(str::trim).filter(|a| !a.is_empty()).map(String::from).collect();
    slint::Timer::single_shot(Duration::from_millis(600), move || run(acts, 0, out, delay));
}

/// "X,Y,DY": the mouse wheel at the library window's point (logical
/// pixels); DY < 0 scrolls down.
fn wheel(w: &str) {
    let v: Vec<f32> = w.split(',').filter_map(|n| n.trim().parse().ok()).collect();
    let [x, y, dy] = v[..] else { return };
    TARGET.with(|t| {
        if let Some(ui) = t.borrow().as_ref() {
            let position = slint::LogicalPosition::new(x, y);
            ui.window().dispatch_event(slint::platform::WindowEvent::PointerMoved { position });
            ui.window().dispatch_event(slint::platform::WindowEvent::PointerScrolled { position, delta_x: 0.0, delta_y: dy });
        }
    });
}

fn picture(out: &std::path::Path) {
    let library = || TARGET.with(|t| t.borrow().as_ref().map(|ui| ui.window().take_snapshot()));
    let r = if std::env::var_os("VROOM_SHOT_VM").is_some() {
        crate::console::snapshot_any().or_else(library)
    } else {
        library().or_else(crate::console::snapshot_any)
    };
    match r {
        Some(Ok(buf)) => {
            let (w, h) = (buf.width(), buf.height());
            if let Err(e) = crate::console::write_png(out, &buf, w, h) {
                eprintln!("shot: {e}");
            }
        }
        Some(Err(e)) => eprintln!("shot: {e}"),
        None => eprintln!("shot: no window"),
    }
}

/// Actions from `i` on, then the picture; `wait:N` pauses the list.
fn run(acts: Vec<String>, i: usize, out: PathBuf, delay: f64) {
    for (n, a) in acts.iter().enumerate().skip(i) {
        let a = a.as_str();
        if let Some(secs) = a.strip_prefix("wait:").and_then(|s| s.parse::<f64>().ok()) {
            slint::Timer::single_shot(Duration::from_secs_f64(secs.max(0.0)), move || run(acts, n + 1, out, delay));
            return;
        } else if let Some(name) = a.strip_prefix("name:") {
            // The name in the Rename / Clone dialog ("rename" or "clone" first, "rename.ok" after).
            TARGET.with(|t| {
                if let Some(ui) = t.borrow().as_ref() {
                    ui.set_rename_name(name.into());
                }
            });
        } else if let Some(p) = a.strip_prefix("follow:") {
            // Actions as something outside appends them to this file, one
            // a line, for as long as we run ("quit" ends it).
            let lines: Vec<String> = std::fs::read_to_string(p).unwrap_or_default().lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
            let seen = FOLLOWED.with(|f| f.replace(lines.len().max(f.get())));
            if let Some(new) = lines.get(seen..).filter(|n| !n.is_empty()) {
                if new[0] == "quit" {
                    continue;
                }
                let mut acts = acts.clone();
                acts.splice(n..n, [new[0].clone()]);
                FOLLOWED.with(|f| f.set(seen + 1));
                return run(acts, n, out, delay);
            }
            slint::Timer::single_shot(Duration::from_millis(300), move || run(acts, n, out, delay));
            return;
        } else if let Some(p) = a.strip_prefix("until:") {
            // Something outside sets the pace: on when this file is there.
            if !std::path::Path::new(p).exists() {
                slint::Timer::single_shot(Duration::from_millis(300), move || run(acts, n, out, delay));
                return;
            }
        } else if let Some(c) = a.strip_prefix("console:") {
            crate::console::command_any(c);
        } else if let Some(k) = a.strip_prefix("vmkey:") {
            let codes: Vec<u16> = k.split('+').filter_map(|c| c.parse().ok()).collect();
            crate::console::keys_any(&codes);
        } else if let Some(p) = a.strip_prefix("cohclick:") {
            // cohclick:X,Y[,title]
            let v: Vec<&str> = p.splitn(3, ',').collect();
            let n = |i: usize| v.get(i).and_then(|s| s.parse().ok()).unwrap_or(0.0);
            crate::console::coh_click_any(n(0), n(1), v.get(2).copied().unwrap_or(""));
        } else if let Some(t) = a.strip_prefix("vmtype:") {
            crate::console::type_any(t);
        } else if let Some((x, y)) = a.strip_prefix("vmmove:").and_then(|p| p.split_once(',')) {
            crate::console::move_any(x.parse().unwrap_or(0.0), y.parse().unwrap_or(0.0));
        } else if let Some(p) = a.strip_prefix("vmclick:").or_else(|| a.strip_prefix("vmdrag:")) {
            let v: Vec<f32> = p.split(',').filter_map(|n| n.trim().parse().ok()).collect();
            match v[..] {
                [x, y] => crate::console::drag_any((x, y), (x, y), 0),
                [x1, y1, x2, y2] => crate::console::drag_any((x1, y1), (x2, y2), 12),
                _ => eprintln!("shot: {a}: X,Y or X1,Y1,X2,Y2"),
            }
        } else if let Some(k) = a.strip_prefix("phonekey:") {
            crate::console::phone_key_any(k);
        } else if let Some(p) = a.strip_prefix("vmwheel:") {
            // vmwheel:X,Y,DX,DY,N
            let v: Vec<f32> = p.split(',').filter_map(|n| n.trim().parse().ok()).collect();
            if let [x, y, dx, dy, n] = v[..] {
                crate::console::wheel_any(x, y, dx, dy, n as u32);
            }
        } else if let Some(p) = a.strip_prefix("vmpinch:") {
            let v: Vec<f32> = p.split(',').filter_map(|n| n.trim().parse().ok()).collect();
            if let [x1, y1, x2, y2] = v[..] {
                crate::console::drag_mods_any((x1, y1), (x2, y2), 20, true);
            }
        } else if let Some((x, y)) = a.strip_prefix("vmrclick:").and_then(|p| p.split_once(',')) {
            crate::console::right_click_any(x.parse().unwrap_or(0.0), y.parse().unwrap_or(0.0));
        } else if let Some(p) = a.strip_prefix("vmhover:").or_else(|| a.strip_prefix("vmdrop:")) {
            let paths: Vec<PathBuf> = p.split('|').map(PathBuf::from).collect();
            crate::console::drop_any(&paths, a.starts_with("vmdrop:"));
        } else if let Some(p) = a.strip_prefix("shot:") {
            picture(&PathBuf::from(p));
        } else if let Some(p) = a.strip_prefix("libshot:") {
            // The library window, whatever VROOM_SHOT_VM says.
            if let Some(Ok(buf)) = TARGET.with(|t| t.borrow().as_ref().map(|ui| ui.window().take_snapshot())) {
                let _ = crate::console::write_png(std::path::Path::new(p), &buf, buf.width(), buf.height());
            }
        } else if let Some((n, p)) = a.strip_prefix("monshot:").and_then(|s| s.split_once(':')) {
            // Another monitor's window (2, 3...).
            match crate::console::snapshot_monitor(n.parse().unwrap_or(0)) {
                Some(Ok(buf)) => {
                    if let Err(e) = crate::console::write_png(std::path::Path::new(p), &buf, buf.width(), buf.height()) {
                        eprintln!("shot: {e}");
                    }
                }
                _ => eprintln!("shot: no window for monitor {n}"),
            }
        } else if let Some(t) = a.strip_prefix("tip:") {
            // The tooltip with exactly this text, as keyboard focus shows it.
            TARGET.with(|w| {
                if let Some(ui) = w.borrow().as_ref() {
                    ui.global::<crate::Tips>().set_demo(t.into());
                }
            });
            crate::console::tip_any(t);
        } else if let Some(t) = a.strip_prefix("cohtype:") {
            crate::console::coh_type_any(t);
        } else if let Some(n) = a.strip_prefix("cohstart:") {
            crate::console::coh_start_any(n);
        } else if let Some(p) = a.strip_prefix("barshot:") {
            if let Some(Ok(buf)) = crate::console::snapshot_bar() {
                let _ = crate::console::write_png(std::path::Path::new(p), &buf, buf.width(), buf.height());
            }
        } else if let Some(i) = a.strip_prefix("select:") {
            msg::send(Msg::Select(i.parse().unwrap_or(0)));
        } else if let Some((k, v)) = a.strip_prefix("set:").and_then(|kv| kv.split_once('=')) {
            msg::send(Msg::Set(k.to_string(), v.to_string()));
        } else if let Some(p) = a.strip_prefix("drop:") {
            msg::send(Msg::Drop(PathBuf::from(p)));
        } else if let Some(q) = a.strip_prefix("type:") {
            msg::send(Msg::Search(format!("palette:{q}")));
        } else if let Some(q) = a.strip_prefix("search:") {
            msg::send(Msg::Search(q.to_string()));
        } else if let Some(w) = a.strip_prefix("wheel:") {
            wheel(w);
        } else {
            msg::send(Msg::Act(a.to_string()));
        }
    }
    slint::Timer::single_shot(Duration::from_secs_f64(delay), move || {
        picture(&out);
        if std::env::var_os("VROOM_SHOT_KEEP").is_none() {
            crate::console::suspend_all();
            let _ = slint::quit_event_loop();
        }
    });
}
