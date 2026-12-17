# Android guests

Google's prebuilt Cuttlefish phone (`aosp_cf_arm64_only_phone-userdebug`, branch `aosp-android-latest-release`), booted directly: no u-boot, no host tools.

## Make one

```bash
vroom new phone --os android                       # latest build, ~1.3 GB download, cached
vroom new phone --os android --build 17174557      # a given build
vroom new phone --os android --image aosp_cf_arm64_only_phone-img-17174557.zip   # or a folder of its .img files
vroom android latest                               # latest build id
```

| Flag | Default | |
|---|---|---|
| `--disk` | `16G` | userdata (sparse file; formatted at first boot) |
| `--memory-mib` | `4096` | 2048 boots (some lmkd kills) |
| `--cpus` | `4` | |
| `--screen` | `720x1280` | virtio-gpu scanout |
| `--dpi` | `320` | `androidboot.lcd_density` |
| `--dir` | `.` | VM goes in `<dir>/<name>/` |
| `--cache` (hidden) | `~/Library/Caches/vroom` | downloads: `android/<build>/` (zip, `img/`) |
| `--selinux-permissive` (hidden) | off | bring-up only; enforcing works |

Download checked: size and CRC32C from Google Cloud Storage's headers. Only the needed files come out of the zip.

## Run it

```bash
vroom run phone/phone.toml        # headless; booted in ~7 s (first boot too)
vroom-gui phone/phone.toml        # phone-shaped window: click = tap, drag = swipe, keyboard types
adb connect localhost:5555        # the port: [[net]] #3 in the VM file (vroom new picks a free one)
adb root                          # uid 0 (userdebug)
```

| Want | Do |
|---|---|
| shut down | in Android, `adb shell reboot -p`, or the window's Shut down: opens Android's power menu (Power + Volume Up), tap Power off. `Ctrl-A d` can't: no agent |
| reboot | `adb reboot`, power menu → Restart: the VM restarts |
| hard reset / power off | window menu, `Ctrl-A r` / `Ctrl-A x` |
| snapshot, suspend | as other VMs (`Ctrl-A s` / `z`, window); adb reconnects after resume or restore; NAT connections don't survive |
| screenshot | `Ctrl-A g` (`<state>/screen-*.png`), or `adb exec-out screencap -p` |
| logs | `<state>/android/kernel.log` (hvc0), `logcat.log` (hvc2); appended, capped at 64 MiB |
| sound | `[audio] output = true`: virtio-snd; the VMM tells the audio HAL (bootconfig) |
| internet | eth2 (NAT): ping, DNS, HTTPS (NetworkMonitor validates; F-Droid loads its index) |

`vroom guest` doesn't work: Android has no vroom agent (no resize to the window). Use `vroom android` (below): adb, the CA store, the clipboard.

## What works (build 17174557, M-series Mac)

| | |
|---|---|
| boot | to `sys.boot_completed=1`, SELinux enforcing, sandbox on |
| adb | real adb 34 (Ubuntu VM) and `qemu-ref/adb.py`: `connect`, `shell`, `root`, `install`/`uninstall` an APK, `am start`, `push`/`pull` (50 MB, ~700 MB/s), `logcat`, `reboot` (back in 9 s) |
| window | tap, swipe, typing into a text field, Shut down (power menu), Reset, Power off |
| lifecycle | `reboot`, `reboot -p` (VMM exits), snapshot + restore, suspend + resume |
| sound | output (ringtone preview reaches the Mac); microphone untested |

Numbers (vs the QEMU reference, same artifacts, same Mac):

| | vroom | QEMU+HVF |
|---|---|---|
| `vroom run` to `VIRTUAL_DEVICE_BOOT_COMPLETED`, fresh VM | 6.6 s | 8.0 s |
| VMM CPU, Android idle (launcher, 60 s) | 4.6% of a core | 6.0% |
| integer loop, same C code, ms (Mac native: 2296-2335) | 2305-2323 | |
| Settings scrolled 20 times (`dumpsys gfxinfo`) | 401 frames, 0 janky, p50 5 ms, p99 14 ms | |

## The window

`vroom-gui VM.toml`: phone-shaped, buttons in a rail on the right. Android windows only; other guests' windows are unchanged.

| Button / input | Does | Mac shortcut |
|---|---|---|
| Power | screen off/on (`KEY_POWER`) | ⌘P |
| Vol+ / Vol− | `KEY_VOLUMEUP` / `KEY_VOLUMEDOWN` | ⌘= / ⌘- (⌘↑ / ⌘↓) |
| Screenshot | PNG of the screen to `~/Desktop/VM-YYYYMMDD-HHMMSS.png` (`VROOM_SCREENSHOTS=DIR`: elsewhere) | ⌘S |
| Back | `KEY_BACK` | Esc, ⌘⌫, right click |
| Home | `KEY_HOMEPAGE` | ⌘⇧H |
| Recents | `KEY_APPSELECT` | ⌘O |
| Menu | `KEY_MENU` | ⌘M |
| copy / paste / cut / all / undo | Ctrl+key in Android | ⌘C ⌘V ⌘X ⌘A ⌘Z |
| Shut down (bar) | Android's power menu (Power + Vol+) | |
| click / drag | finger 0: tap / swipe | |
| wheel, two-finger scroll | a finger drag: the list moves exactly as far as the fingers (8 dp slop skipped), no fling of its own, no tap | |
| ⌘ + drag | pinch: two fingers, the pointer and its mirror through the screen's centre (away: zoom in) | |

⌘ itself never reaches Android. The ⌘K palette lists the same actions ("Back: VM", "Proxy: VM"...).

Drops on the window:

| Dropped | Becomes |
|---|---|
| one PNG/JPEG | the camera's picture (`vroom android camera VM image`); toast with a thumbnail |
| `.apk` (one, or one app's split APKs) | `vroom android install`; adb's `Failure [...]` on error |
| `.cer .crt .der .pem` | asks, then `vroom android ca install` (system CA) |
| anything else, several pictures | `vroom android push` to `/sdcard/Download/` |

Jobs run one at a time, off the UI thread, with a timeout; the pill shows what runs. The CLI is the `vroom` next to `vroom-gui` (`VROOM_CLI`: another).

Bar:

| Button | |
|---|---|
| Proxy | dim: off; amber dot: on, nothing yet; green dot: intercepting; red with a word: failing (`unreachable`, `refused`, `cert rejected`, `upstream`, `TLS failed`, `restart VM`). Popover: address, on/off, ports (80+443 / all / custom), Check (proxy doctor from the Mac), Trust the proxy's CA in Android (`vroom android pentest VM --json`), recent trouble by cause with a hint. Writes every NAT adapter's `proxy` in the VM file, applies it live |
| Camera | source (off / picture + thumbnail / Mac camera), whether an app reads it (red dot); Choose picture..., Paste picture, This Mac's camera (if `[virtual_camera] mac`), Off |

The settings page has the same proxy fields per NAT adapter (Network).

Limits:

- A proxy on this Mac's 127.0.0.1 needs its port in the VM file at start (the VMM's sandbox); another port says "restart VM".
- No rotation (see Known issues). No hover/mouse cursor in Android: the pointer is a finger.
- Scroll over a list that is already at its end can show Android's overscroll glow.

## Google Play services

MindTheGapps (Play services, Play Store, GSF) put into a userdebug VM's overlayfs over adb. `adb root` and SELinux enforcing stay.

```bash
# MindTheGapps 17.0.0 arm64 zip + its .sha256sum: github.com/MindTheGapps/17.0.0-arm64/releases
sha256sum -c MindTheGapps-17.0.0-arm64-*.zip.sha256sum
vroom new phone --os android                       # fresh VM; boot it once
scripts/android-gapps.sh MindTheGapps-17.0.0-arm64-*.zip localhost:5555
```

Needs `adb` and `unzip` (Mac or Linux). ~50 s; two reboots the first time. Run again: harmless (nothing copied, no reboot).

| Step | What |
|---|---|
| check | fingerprint `*/aosp_cf_*:userdebug/*`, `ro.debuggable=1`, device `vsoc_*`, zip's SDK and arch |
| `adb root`, `adb remount` | first time: verity off, reboot, remount. Overlay upper dirs on `/mnt/scratch`: an 8 GiB image in userdata (`/data/gsi/remount`); survives reboots |
| copy | zip's `system/product` → `/product`, `system/system_ext` → `/system_ext` (~700 MB); root:root, 0755/0644, `restorecon` |
| skipped | `VelvetTitan` (tablet; the zip's installer drops it too), `addon.d` (recovery OTA hook), 32-bit libs (none in 17.0.0) |
| removed | `/system_ext/priv-app/Provision` (Google's SetupWizard replaces it, as the installer does) |
| reboot, check | GMS (from the `com.google.android.gmssystem` APEX), GSF, Play Store; prints the GSF Android ID |

Setup wizard: stays off (`androidboot.setupwizard_mode=DISABLED`): boots to the launcher.

By hand, in order:

1. Play Store → Sign in (or Settings → Google → Sign in).
2. On any browser, signed in to the same account: https://www.google.com/android/uncertified/ → the GSF Android ID the script printed. Can take minutes to hours to apply; then reboot the VM. Still blocked: clear Play Store's and Play services' data, reboot.

GSF ID later: `adb shell su 0 sqlite3 /data/data/com.google.android.gms/databases/gservices.db "select value from main where name='android_id'"`.

| | |
|---|---|
| RAM, 4 GiB VM | idle with GMS: ~1.75 GB used, ~2.5 GB available (stock: ~1.4 GB used). 4 GiB is enough; `--memory-mib 6144` for heavy apps |
| Play Store, GMS | update themselves after the first boot (into `/data`); Play Store → Settings → About says "Device is not certified" until step 2 |
| state | survives reboot and suspend/resume; `adb install` still works |
| userdata | the scratch image takes 8 GiB of `--disk 16G`: ~6 GB left for apps. Want more: `vroom new ... --disk 32G` |

Doesn't work:

- Play Integrity (device/strong verdicts), so apps that need a certified device (banking, Netflix, Wallet, some games). The build is test-keys, unlocked, `userdebug`.
- Hardware-backed key attestation: KeyMint is the non-secure software one.
- 32-bit apps: arm64-only image (no 32-bit zygote).

Undo: a fresh VM.

Licence: Google's apps are proprietary; MindTheGapps is a third-party package. Not shipped with vroom: the user downloads it.

## Camera and QR codes

Apps see one back camera. It shows a picture you pick, the Mac's camera, or a gray "No image set" frame.

```sh
scripts/android-camera-fix.sh localhost:5555      # once per VM (see below); needs adb
vroom android camera NAME image qr.png             # PNG or JPEG; live, no app restart
vroom android camera NAME mac                      # the Mac's camera (window open)
vroom android camera NAME off                      # placeholder
vroom android camera NAME status
# source: image 370x370; guest reads 1920x1080 at 5 fps; back facing; Mac camera allowed
```

`NAME`: a VM name or its `.toml`. VM file (`vroom new --os android` writes it):

```toml
[virtual_camera]
facing = "back"   # or "front"
mac = true        # `mac` source allowed; never on unless picked
```

| | |
|---|---|
| picture | whole, aspect kept, on a light gray border (≥ 1/12 of the short side: QR quiet zone). Upscaled sharp (no blur), downscaled averaged. Not mirrored. Transparent → white. EXIF rotation applied. ≤64 MiB file; shrunk to 2048 px a side |
| kept | `<state>/camera/source` + `picture.png`: survives VMM restart, suspend/resume, reboot |
| `mac` | the Mac camera helper, same gates as `camera = true`: VM window open, macOS permission. Headless: placeholder says "Open the VM's window". `VROOM_CAMERA_TEST=1`: color bars, no camera, no window needed |
| sizes | 1920x1080, 1280x720, 640x480; NV12; 30/15/5 fps. The HAL caps 1080p at 5 fps, 720p at 7.5 (its webcam defaults) |
| reported | `LENS_FACING` back, orientation 0, FULL level, no autofocus (AF modes OFF/AUTO accepted, no-op), "flash" listed but does nothing |
| guest | virtio-media device; Cuttlefish's V4L2 camera HAL (`com.google.emulated.camera.provider.hal.v4l2`, picked by bootconfig). No image change |

Proof (build 17174557): Camera app preview shows the QR; its photo (1920x1080 JPEG) decodes with `zbarimg` to the exact payload; `image` while the app runs changes the preview; works after suspend/resume and reboot; SELinux enforcing.

### Why the fix script

The V4L2 HAL hangs for good if it finds a camera after cameraserver connected to it: it calls cameraserver back under its own lock, cameraserver calls in again. At boot the race is often lost (`dumpsys media.camera` hangs, apps wait forever). The script (adb root + remount, like the GMS one) adds `/system/etc/init/vroom-camera.rc`: whenever the HAL starts (boot, crash), stop cameraserver, restart the HAL, start cameraserver 2 s later. Killing cameraserver alone doesn't free a hung HAL. Lives in the overlay: a new VM needs it again.

| Symptom | Fix |
|---|---|
| no camera, `dumpsys media.camera` hangs | run the fix script; or by hand: `adb shell 'su 0 sh -c "stop cameraserver; stop vendor.camera.provider-virtio-media; start vendor.camera.provider-virtio-media; sleep 2; start cameraserver"'` |
| HAL killed, camera gone | `dumpsys media.camera \| head` (SIGPIPE kills the HAL). Write to a file: `dumpsys media.camera > /data/local/tmp/c.txt` |
| VM made before `[virtual_camera]` | add the table above and set the bootconfig key to `com.google.emulated.camera.provider.hal.v4l2` (in the VM folder's `bootconfig`) |

Limits:

- Camera app (AOSP Camera2) preview is stretched: sensor orientation 0 on a portrait screen. Photos and the frames scanners read are right (16:9, square QR).
- One camera; back or front, not both.
- Apps that refuse non-certified devices (Play Integrity) or check for a real camera model may still refuse.
- No torch, no autofocus, fixed exposure.

## The VM folder

| File | What |
|---|---|
| `kernel` | raw arm64 `Image` from `boot.img` (GKI 6.18, 4K pages) |
| `initrd.img` | vendor_boot ramdisks (normal boot ones) + init_boot's generic ramdisk, LZ4 as stored, concatenated |
| `bootconfig` | `key = value` lines; the VMM appends it to the initrd at start |
| `os.img` | raw GPT, sparse (~26 GB, ~2 GB used) |
| `<name>.toml` | the VM (`os = "android"`, `[boot] bootconfig`) |

Partitions (all "Linux filesystem" GUID), Cuttlefish's order: `boot_a/_b`, `init_boot_a/_b`, `metadata` (64 MiB, blank), `misc` (1 MiB), `pvmfw_a/_b`, `super` (8 GiB, unsparsed), `userdata` (blank), `vbmeta*_a/_b`, `vendor_boot_a/_b`, `frp` (1 MiB). Blank `metadata` and `userdata` are formatted by the guest (`formattable` in `fstab.cf.f2fs.hctr2`).

## Boot

```text
kernel=kernel  initrd=initrd.img + bootconfig trailer
cmdline=console=hvc0 earlycon=pl011,mmio32,0x9000000 <vendor_boot cmdline, ends in "bootconfig">
```

Bootconfig trailer (kernel `Documentation/admin-guide/bootconfig.rst`), after the initrd:

```text
text | NUL | zero pad (to 4) | u32 LE size (text+NUL+pad) | u32 LE byte sum | "#BOOTCONFIG\n"
```

`vroom_arch::bootconfig::append` makes it (VMM and tools share it); `vroom android initrd INITRD BOOTCONFIG -o OUT` writes the result (QEMU).

### Bootconfig keys

Required (the minimal set that boots; the AVB, camera and lights rows tested by removal):

| Key | Value | Without |
|---|---|---|
| `androidboot.boot_devices` | `3f000000.pcie` (ECAM base) | no `/dev/block/by-name` |
| `androidboot.slot_suffix` | `_a` | |
| `androidboot.force_normal_boot` | `1` | recovery |
| `androidboot.vbmeta.device_state` + `androidboot.verifiedbootstate` | `unlocked`, `orange` | first-stage init: "vbmeta digest error isn't allowed", reboot |
| `androidboot.vendor.apex.com.google.emulated.camera.provider.hal` | `com.google.emulated.camera.provider.hal.v4l2` (the V4L2 HAL: `[virtual_camera]`; VMs made before: `com.google.emulated.camera.provider.hal`, a fake scene) | apexd aborts (two APEXes), reboot loop |
| `androidboot.vendor.apex.com.android.hardware.keymint` | `com.android.hardware.keymint.rust_nonsecure` | default talks to the host over hvc |
| `androidboot.vendor.apex.com.android.hardware.gatekeeper` | `com.android.hardware.gatekeeper.nonsecure` | same |
| `androidboot.vendor.apex.com.android.hardware.graphics.composer` | `com.android.hardware.graphics.composer.ranchu` | |
| `androidboot.vsock_lights_port` | `6900` | lights HAL binds vsock port 0 (EACCES), aborts in a loop; system_server waits for it forever |
| `androidboot.fstab_suffix` | `cf.f2fs.hctr2` | |
| `androidboot.hardware.{gralloc,hwcomposer,egl,vulkan}` | `minigbm`, `ranchu`, `angle`, `pastel` | not tested one by one |

Set by the VMM at each start, after the file's (`:=`): `androidboot.audio.tinyalsa.ignore_output` / `simulate_input`, from `[audio] output` / `input` (no sound card: drop output, fake input).

Nice to have (vroom sets them): `openthread_node_id=1` (Thread HAL aborts in a loop), `lcd_density`, `serialno`, `ddr_size`, `setupwizard_mode=DISABLED`, `enable_bootanimation`, `serialconsole=0`, `wifi_impl=virt_wifi`, `hw_timeout_multiplier=3`, the audio, strongbox/weaver/secure_element keys, `cuttlefish_service_bluetooth_checker=false`. `vendor_boot`'s own (`androidboot.hardware=cutf_cvm`, ...) come first.

## Devices (PCI, the guest's order)

| Device | Notes |
|---|---|
| virtio-gpu (2D) | 720x1280; guest renders with SwiftShader/ANGLE (pastel) |
| virtio-console, 32 console ports | hvcN = port N (`/sys/class/tty/hvc31` is there), in order: a non-console port shifts the numbers |
| virtio-blk | `os.img` |
| virtio-rng | |
| virtio-input keyboard | |
| virtio-input multitouch | `vroom Touchscreen`, `INPUT_PROP_DIRECT` + `ABS_MT_*`: Android sees an internal TOUCH_SCREEN. Not Cuttlefish's name: its idc pins `touch.displayId` to crosvm's display (EDID), ours differs, every touch is dropped (mapper mode DISABLED). A tablet (`ABS_X/Y`) or mouse is a POINTER (cursor) |
| virtio-balloon | |
| virtio-media camera | `[virtual_camera]` only: `/dev/video1` "vroom camera", 64 MiB BAR. `/dev/video0` is the guest's own v4l2loopback |
| virtio-net x3 | see below |

### hvc ports

| Port | Use | Host side needed |
|---|---|---|
| 0 | kernel log (`console=hvc0`) | file |
| 1 | serial console (`androidboot.console=hvc1`) | null |
| 2 | logcat | file |
| 3, 4, 11 | keymaster, gatekeeper, keymint | null (guest APEXes) |
| 5 | Bluetooth HCI | null: com.android.bluetooth crashes now and then |
| 6, 7, 8, 9, 12, 13-17 | gnss, location, confirmationui, uwb, nfc, weaver, MCU, Ti50, jcardsim | null |
| 10 | oemlock | answered by the VMM (`android::Responder`; state in memory): else OemLockService calls hang (boot doesn't) |
| 18 | sensors control | answered by the VMM: else system_server waits for ISensors forever, no boot |
| 19 | sensors data | null (with mask 0) |
| 20+ | | null |

Framing on 10 and 18 (Cuttlefish `transport::RawMessage`, LE): `u32 command | is_response << 31`, `u32 size`, payload.

- Sensors (18): guest sends `"list-sensors\0"`, then `"time:<n>"`, `"set-delay:<ms>"`. Answer `"<mask>\n"` with the response bit set (command ignored). Mask `0`: no sensors, boots.
- oemlock (10): command 0 allowed-by-carrier, 1 allowed-by-device, 2 allowed, 3 locked; empty payload = get, 1 byte = set. Answer: same command, response bit, 1 byte bool.

### Network

| NIC | Guest | |
|---|---|---|
| net0 | eth0 → `buried_eth0` | the RIL's; unused |
| net1 | eth1 | restricted Ethernet: not brought up, no DHCP |
| net2 | eth2 | DHCP, internet, adbd (TCP 5555): forward here |

`setup_wifi` can't move eth2 under virt_wifi on this build (SELinux denies `nlmsg` RTM_SETLINK), so eth2 is plain Ethernet.

## adb

`adb` works as usual (`adb connect localhost:PORT`, PORT: the forward to guest 5555 in the VM file). Or, without adb installed:

```bash
vroom android shell VM [-t SECS] [-- CMD...]   # no CMD: interactive; exit = CMD's status, 124 on timeout
vroom android root VM [--off]                  # adbd as root / back to shell
vroom android install VM A.apk [SPLIT.apk...] [--grant] [--downgrade]   # always -r; several = split APKs
vroom android push VM LOCAL REMOTE
vroom android pull VM REMOTE LOCAL             # LOCAL may be a folder
vroom android screenshot VM OUT.png
vroom android key VM back|home|recents|menu|power|volup|voldown
vroom android wait VM [-t SECS]                # until sys.boot_completed=1
```

| | |
|---|---|
| VM | name or path to the toml; must be running |
| address | the VM file's NAT forward to guest TCP 5555 (`0.0.0.0` → `127.0.0.1`) |
| auth | none: the image runs adbd insecure. A device asking for AUTH: error |
| features | shell v2 (exit status, stderr), sync v2 stat, streamed install |
| limits | 60 s idle timeout per read; shell output capped at 16 MiB |
| Rust API | `vroom_tools::android::adb` (`Device`, `adb_addr`, `wait_booted`, `rooted`) |

## CA certificates (system store)

```bash
vroom android ca install VM ca.pem|ca.der    # adds HASH.0 (subject_hash_old, same as openssl -subject_hash_old)
vroom android ca list VM
vroom android ca remove VM HASH.0|all
```

Trusted like a stock CA by every app (Java/Conscrypt, OkHttp, WebView), running ones included. SELinux stays enforcing, verity stays on, stock CAs stay. Shown in Settings → Security → Trusted credentials → System.

How:

| Piece | Where |
|---|---|
| certs | `/metadata/vroom/cacerts/HASH.0` (PEM), labelled `system_security_cacerts_file` |
| overlay | read-only overlayfs `lowerdir=/metadata/vroom/cacerts:STORE` on `/apex/com.android.conscrypt/cacerts` and `/system/etc/security/cacerts` |
| running apps | `ca.sh all` mounts it in every mount namespace (`nsenter`): init, zygotes, each app |
| reboot | VM bootconfig `androidboot.init_rc=/metadata/vroom/init.rc`: init reads it instead of `/system/etc/init/hw/init.rc`; it imports the stock scripts and, `on zygote-start`, runs `ca.sh` as `u:r:su:s0` (init itself may not mount there) |
| remove | deletes the cert, re-applies; `remove all` also drops the bootconfig key |

Limits:

- userdebug only (`ro.debuggable=1`, `adb root`, `su`). Up to 64 certs.
- The bootconfig is the VM's: `vroom android ca` edits `<vm>/bootconfig`; the VMM re-reads it at each boot. Editing it by hand works the same.
- Wiping `/metadata` with the key set: no init.rc, no boot. Fix: drop `androidboot.init_rc` from the bootconfig.
- WebView/Chrome treat system CAs as public roots: a cert for an IP or an internal name (`.local`, private IPs) fails with `net_error -210` (`ERR_CERT_NON_UNIQUE_NAME`), not `-202`. Use a public-looking DNS name. Java/Conscrypt clients don't care.
- An app that already validated a host may reuse its session: restart it to see a change.

## Clipboard

Automatic in `vroom run` / the window, both ways, like other guests: `[clipboard]` `host_to_guest`, `guest_to_host`, `max_bytes` apply; the Mac's text goes in when the window has focus. Guest → Mac: ~0.1 s after the copy. Reconnects after reboots.

```bash
vroom android clip get VM
vroom android clip set VM TEXT
```

How: a helper dex (`vroom-android.dex`) runs over adb with `app_process` as uid shell (package `com.android.shell`, which holds `READ_CLIPBOARD_IN_BACKGROUND`), listens for clipboard changes and talks frames on stdin/stdout. The VMM drives it as a guest agent offering only clipboard text.

Build the helper (Debian/Ubuntu: `apt-get install --no-install-recommends openjdk-17-jdk-headless dalvik-exchange android-sdk-platform-23`):

```bash
sh scripts/guest/android-helper/build.sh OUT_DIR       # OUT_DIR/vroom-android.dex
cp OUT_DIR/vroom-android.dex <guest-tools>/android/    # target/guest-tools/android/ or vroom.app/Contents/Resources/guest-tools/android/
```

Or `VROOM_ANDROID_HELPER=/path/vroom-android.dex`. Pushed to `/data/local/tmp/vroom-android.dex` when missing or changed.

Limits:

- Text only. No helper, no adb forward or both directions off: no clipboard (logged once).
- Android shows "Shell pasted from your clipboard" when an app reads text that came from the Mac.
- An emptied Android clipboard doesn't empty the Mac's.
- Needs adbd up (any boot after `sys.boot_completed`); a locked screen doesn't matter.

## QEMU reference

Scripts: `~/VMs-lab/android/qemu-ref/` (`boot.sh`, `stop.sh`, `hvc_responder.py`, `adb.py`). Shape:

```bash
qemu-system-aarch64 -machine virt,gic-version=3,usb=off,highmem-ecam=off -accel hvf -cpu host -m 4096 -smp 4 \
  -nodefaults -display none -serial file:serial.log \
  -kernel kernel -initrd initrd+bootconfig.img -append "$(cmdline)" \
  -device virtio-gpu-pci,xres=720,yres=1280 \
  -device virtio-serial-pci-non-transitional,max_ports=31 \
  -chardev file,id=hvc0,path=kernel.log -device virtconsole,chardev=hvc0 ... (31 ports) \
  -drive file=os.img,if=none,id=d0,format=raw -device virtio-blk-pci-non-transitional,drive=d0 \
  -device virtio-rng-pci-non-transitional -device virtio-keyboard-pci -device virtio-multitouch-pci \
  -device virtio-balloon-pci-non-transitional \
  -netdev user,id=n0 -device virtio-net-pci-non-transitional,netdev=n0 \
  -netdev user,id=n1 -device virtio-net-pci-non-transitional,netdev=n1 \
  -netdev user,id=n2,hostfwd=tcp:127.0.0.1:5555-:5555 -device virtio-net-pci-non-transitional,netdev=n2
```

Boot to `VIRTUAL_DEVICE_BOOT_COMPLETED` (logcat): ~8 s, first boot included. ~1.4 GB used at idle.

## Known issues

- No vroom agent: no `vroom guest`, the screen stays `[display]` size. No rotation: it needs Android's `user_rotation`, the picture turned in both the window and its GPU layer, and the touch axes remapped; not done. Clipboard: through adb, see [Clipboard](#clipboard).
- The window's Shut down opens the power menu; a scripted shutdown needs adb (`reboot -p`).
- Lock screen after boot: swipe up (no PIN). `adb shell locksettings set-disabled true` drops it.
- Microphone (`[audio] input`) untested.
- GPU: software rendering only (SwiftShader).
- No Play services out of the box: see [Google Play services](#google-play-services).
- Bluetooth app crashes about every 25 s ("Can't start HAL": nothing on hvc5) and `com.android.phone` ANRs at startup in a loop, with or without GMS. Thread/BT/UWB/NFC HALs log errors: harmless.
- `console=ttyAMA0` instead of `hvc0` works; hvc numbers don't change.
- vbmeta digest isn't passed: AVB runs in the permissive (unlocked) mode.
