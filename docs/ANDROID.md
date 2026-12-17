# Android guests

Google's prebuilt Cuttlefish phone (`aosp_cf_arm64_only_phone-userdebug`, branch `aosp-android-latest-release`), booted directly: no u-boot, no host tools.

## Pentest quick start

```bash
vroom new phone --os android                 # ~1.3 GB download once, then ~1 s
vroom-gui phone/phone.toml                   # or vroom run phone/phone.toml (another terminal); boots in ~7 s
# Burp: Proxy > Proxy settings > listener 127.0.0.1:8080, auth off
vroom android pentest phone                  # proxy on, doctor, Burp's CA in the system store, TLS check
vroom android install phone app.apk          # then use the app; traffic shows in Burp
```

Camera, clipboard and the CA hook need no command ([vroom's files on the device](#vroms-files-on-the-device)). Another proxy port: [pentest](#pentest-one-command). Limits: [Known issues](#known-issues).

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
| reported | `LENS_FACING` back, FULL level, no autofocus (AF modes OFF/AUTO accepted, no-op), "flash" listed but does nothing |
| orientation | 90 (back) / 270 (front), as on phones: frames are the picture turned a quarter, apps turn it back, so previews are upright and not stretched. Set once vroom's files are on the device (bootconfig `androidboot.vroom.camera_orientation`, `camera.sh cfg` lays `external_camera_config.xml` over `/vendor/etc`); before that (first seconds of a new VM's first boot): 0, unturned |
| guest | virtio-media device; Cuttlefish's V4L2 camera HAL (`com.google.emulated.camera.provider.hal.v4l2`, picked by bootconfig). No image change |

Proof (build 17174557, SELinux enforcing): Camera app preview square and upright; its photo decodes with `zbarimg`; Binary Eye 1.77.0 (F-Droid) decodes a 200 px QR (17 bytes) and a dense one (300 bytes) from the live preview in < 10 s; 5 cold boots, 3 HAL kills, reboot, power off/on, suspend/resume, snapshot/restore.

### The HAL's boot race (vroom handles it)

The V4L2 HAL hangs for good if it finds its camera after cameraserver connected to it: it calls cameraserver back under its own lock, cameraserver calls in again. At boot the race is often lost (2 of 4 boots): `dumpsys media.camera` hangs, apps wait forever. Killing cameraserver alone doesn't free a hung HAL.

A hung camera also holds the boot up: system_server's BiometricService asks cameraserver and waits until its watchdog kills system_server (~3.5 min, then a second try boots).

vroom's init script ([below](#vroms-files-on-the-device)) runs `/metadata/vroom/camera.sh` whenever the HAL starts (boot, crash; not waiting for the boot to end): stop cameraserver, restart the HAL, start cameraserver 2 s later. No remount, verity on.

A new VM's first boot has no init script yet: ~1 in 3 first boots stall ~3.5 min (watchdog, then boots by itself; the VMM then fixes the camera and writes the files). adb can't help earlier: adbd's TCP port waits for system_server. The console shell (`androidboot.console`) can't either: SELinux gives the `console` service `/dev/null` for an hvc port. Every later boot: no stall (measured: 15 cold boots, 0 stalls).

Healed, not avoided: the module (`virtio-media.ko`, `dlkm_loader`) is loaded ~0.8 s before the HAL starts and `/dev/video1` is there, so device order or a wait on the node changes nothing; the HAL finds the camera late by itself. Holding cameraserver back until then would mean overriding its stock service definition (not tried).

| Symptom | Fix |
|---|---|
| no camera, `dumpsys media.camera` hangs | `vroom android shell NAME -- su 0 sh -c 'stop vendor.camera.provider-virtio-media; start vendor.camera.provider-virtio-media'` (init's trigger does the rest; first boot of a new VM: `su 0 sh /metadata/vroom/camera.sh now`) |
| HAL killed, camera gone | `dumpsys media.camera \| head` (SIGPIPE kills the HAL; init restarts it, camera.sh fixes it). Write to a file: `dumpsys media.camera > /data/local/tmp/c.txt` |
| VM made before `[virtual_camera]` | add the table above and set the bootconfig key to `com.google.emulated.camera.provider.hal.v4l2` (in the VM folder's `bootconfig`) |

Limits:

- One camera; back or front, not both.
- Apps that refuse non-certified devices (Play Integrity) or check for a real camera model may still refuse.
- No torch, no autofocus, fixed exposure.

## vroom's files on the device

The VMM keeps a few files in `/metadata/vroom` over its own adb connection, once per guest boot after `sys.boot_completed` (first boot with a camera: as soon as the camera services run) (as root through `su 0`: adbd isn't restarted). Idempotent, versioned (`version`; rewritten only when vroom's fragments change). No remount, verity on, SELinux enforcing. userdebug builds only.

| File | What |
|---|---|
| `init.rc` | the stock init scripts (imports), then vroom's fragments: `ca` (`on zygote-start`: `ca.sh`), `camera` (`on post-fs-data`: `camera.sh cfg`; HAL started: `camera.sh`) |
| `ca.sh`, `cacerts/` | the CA overlay ([CA certificates](#ca-certificates-system-store)) |
| `camera.sh` | [the HAL's boot race](#the-hals-boot-race-vroom-handles-it); `cfg`: the sensor orientation |
| `vendor-etc/` | `external_camera_config.xml` (orientation), laid over `/vendor/etc` (read-only overlayfs, init's namespace) |
| `no-ct/` | empty dir laid over the CT log list while vroom has CAs ([CA certificates](#ca-certificates-system-store)) |
| `version` | `4` |

| | |
|---|---|
| bootconfig | the VMM adds `androidboot.init_rc = /metadata/vroom/init.rc` at each (re)boot once the files are there (`<state>/android/provisioned`); the VM file's own `androidboot.init_rc` lines are dropped |
| first boot | files written, camera fixed and turned live; `init.rc` is read from the next boot on |
| older files | rewritten at the next boot; the camera's config mounted and the HAL restarted live |
| `/metadata` wiped (or `init.rc` gone) | init logs `Unable to read config file '/metadata/vroom/init.rc'` (hvc0): the VMM drops the key, resets the VM (one extra boot), writes the files again |
| log | `vroom run`: warnings only (`RUST_LOG=info` for each step) |

Blank `/metadata` alone still doesn't boot, with or without vroom: userdata's encryption key lives there (`vold: No key found in /metadata/vold/metadata_encryption/key`), init asks for recovery (`init_user0_failed`), vroom has none and boots normally again: a loop. The VMM says so once. Blank `metadata` and `userdata` together (a factory reset) boot.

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

Certificate Transparency (Android 16+): a proxy's certificates have no SCTs.

| Client | Wants CT for | vroom |
|---|---|---|
| Conscrypt (apps targeting new SDKs, system services: `NOT_ENOUGH_SCTS`) | CAs in its store | hides the CT log list (`/data/misc/keychain/ct`) with an empty dir while vroom has CAs: no log list, no CT check |
| Chromium (WebView, browsers) | "known roots": CAs in `/system/etc/security/cacerts` | adds to Conscrypt's dir only, `/system/etc/security/cacerts` stays stock |

How:

| Piece | Where |
|---|---|
| certs | `/metadata/vroom/cacerts/HASH.0` (PEM), labelled `system_security_cacerts_file` |
| overlay | read-only overlayfs `lowerdir=/metadata/vroom/cacerts:STORE` on `/apex/com.android.conscrypt/cacerts` (Android 14+ reads only that) |
| CT | bind mount of `/metadata/vroom/no-ct` (empty, root 0555) on `/data/misc/keychain/ct`, same namespaces; the stock list is back once no vroom CA is left |
| running apps | `ca.sh all` mounts it in every mount namespace (`nsenter`): init, zygotes, each app |
| reboot | vroom's `init.rc` ([files on the device](#vroms-files-on-the-device)): `on zygote-start`, runs `ca.sh` as `u:r:su:s0` (init itself may not mount there) |
| root | `su 0` from adb's shell: adbd isn't restarted |
| remove | deletes the cert, re-applies (unmounted when none are left) |

Limits:

- userdebug only (`ro.debuggable=1`, `su`). Up to 64 certs.
- Installed on a VM's first boot: in every app now; after reboots from the next boot on (`init.rc` isn't read yet).
- Wiping `/metadata`: the CAs go with it; the VMM recovers the boot ([above](#vroms-files-on-the-device)).
- Certificate pinning isn't touched: F-Droid pins `f-droid.org` (`cert_rejected`), its mirrors go through.
- An app that already validated a host may reuse its session: restart it to see a change.

## Clipboard

Automatic in `vroom run` / the window, both ways, like other guests: `[clipboard]` `host_to_guest`, `guest_to_host`, `max_bytes` apply; the Mac's text goes in when the window has focus. Guest → Mac: ~0.1 s after the copy. Reconnects after reboots.

```bash
vroom android clip get VM
vroom android clip set VM TEXT
```

How: a helper dex (`vroom-android.dex`) runs over adb with `app_process` as uid shell (package `com.android.shell`, which holds `READ_CLIPBOARD_IN_BACKGROUND`), listens for clipboard changes and talks frames on stdin/stdout. The VMM drives it as a guest agent offering only clipboard text.

### The helper dex

Built from Java (`scripts/guest/android-helper/src`: `Clip`, `TlsCheck`) in a Linux VM: the Mac has no javac or d8. Not in git.

```bash
# in a Debian/Ubuntu VM with the vroom agent, once:
apt-get install --no-install-recommends openjdk-17-jdk-headless dalvik-exchange android-sdk-platform-23
# on the Mac:
scripts/build-android-helper.sh VM    # -> target/guest-tools/android/vroom-android.dex, prints its sha256
```

| | |
|---|---|
| tools (Ubuntu 26.04) | `openjdk-17-jdk-headless 17.0.21.1+2-1~26.04.1`, `dalvik-exchange 10.0.0+r36-4build1`, `android-sdk-platform-23 6.0.1+r72-6ubuntu2` |
| sha256 (this tree) | `372af358c12ed4879c0a3ddaf852e75b608e56f41d955a88079f1516ccc14751` (8132 bytes); rebuilds give the same bytes |
| found at | `VROOM_ANDROID_HELPER`, else `guest-tools/android/` (`target/guest-tools/` in a build, `vroom.app/Contents/Resources/guest-tools/` in the app; `scripts/app.sh` copies it, `make-guest-tools.sh` keeps it and says when it's missing) |
| on the device | `/data/local/tmp/vroom-android.dex`, pushed when missing or changed |
| missing | the VMM logs one line (`android: no Android helper dex ...: no clipboard sync (the rest works)`); `vroom android clip` and the `check` step of `vroom android pentest` fail; camera, CA, proxy work |

Limits:

- Text only. No helper, no adb forward or both directions off: no clipboard (logged once).
- Android shows "Shell pasted from your clipboard" when an app reads text that came from the Mac.
- An emptied Android clipboard doesn't empty the Mac's.
- `vroom android clip set` doesn't reach the Mac (Android doesn't tell the shell-uid listener about a shell-uid change); copies in apps do.
- Needs adbd up (any boot after `sys.boot_completed`); a locked screen doesn't matter.

## Pentest: one command

```bash
vroom android pentest VM [--proxy http://127.0.0.1:8080] [--ca burp.der] [--json]
```

| Step | Checks | Fails when |
|---|---|---|
| `vm` | running, Android booted (waits up to 120 s), root (`su`), vroom's files | not running; not userdebug |
| `proxy` | on the NAT adapter with the adb forward (eth2), live and saved in the VM file (`--proxy`, else the file's) | the sandbox: a loopback port the VM didn't start with (restart, or run the proxy on an allowed port: the message lists them) |
| `doctor` | the proxy from the Mac: listens, CONNECT, product, CA, TLS intercepted (`vroom proxy VM doctor`) | not listening, auth on, no interception |
| `ca` | `--ca FILE` (PEM/DER), else fetched through the proxy: mitmproxy `http://mitm.it/cert/pem`, Burp `http://burp/cert` | other proxies without `--ca` |
| `store` | the CA in the system store (`vroom android ca install`) | |
| `check` | the helper's Java TLS client (system CAs only, as an app with targetSdk 24+) to https://example.com/ through the proxy, and the NAT's record for it: `intercepted` | CA not trusted (`cert_rejected`), not proxied, no helper dex |

Exit 0 only if every step passes. Each step: `ok`/`warn`/`FAIL`/`info`, a line, and `->` what to do. `--json`: one line, one object: `{vm, ok, proxy, product, ca, steps: [{step, verdict, line, next}]}` (verdict `ok`/`warn`/`fail`/`info`).

`vroom new --os android` writes `proxy = { url = "http://127.0.0.1:8080", enabled = false }` on eth2: the sandbox allows port 8080 from the start, so Burp's default listener turns on without a restart. Other ports: in the VM file before the start, or restart.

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

Pentest limits:

| | |
|---|---|
| detection | `userdebug`, `test-keys`, unlocked (orange), `ro.debuggable=1`, `su`, emulator-ish props (`ro.hardware=cutf_cvm`, `vsoc_*`): root/emulator checks in banking apps see it |
| Play Integrity | fails (device and strong verdicts): apps that require it refuse. KeyMint is software (no hardware attestation) |
| telephony | no SIM, no SMS, no calls (no modem simulator): SMS OTP flows need another phone |
| 32-bit apps | don't install: arm64-only image |
| camera | 5 fps at 1080p, 7.5 at 720p (the HAL's caps; QR scanners still decode in seconds); no autofocus/torch |
| first boot | ~1 in 3 new VMs' first boot stalls ~3.5 min (camera HAL race; recovers by itself) |
| CT | system-store CAs need CT on Android 16+: vroom turns the CT log list off while it has CAs ([CA certificates](#ca-certificates-system-store)) |
| clipboard | Android shows "Shell pasted from your clipboard" when an app reads Mac text |
| TLS 1.3 | `cert_rejected` for TLS 1.3 is inferred (the alert is encrypted): the client closed right after the proxy's certificate |
| proxies | tested with mitmproxy 8.1.1 only; Burp untested (same CONNECT and `http://burp/cert` paths) |
| pinning | the system CA doesn't beat certificate pinning: Frida/objection or a patched APK |

- No vroom agent: no `vroom guest`, the screen stays `[display]` size. No rotation: it needs Android's `user_rotation`, the picture turned in both the window and its GPU layer, and the touch axes remapped; not done. Clipboard: through adb, see [Clipboard](#clipboard).
- The window's Shut down opens the power menu; a scripted shutdown needs adb (`reboot -p`).
- Lock screen after boot: swipe up (no PIN). `adb shell locksettings set-disabled true` drops it.
- Microphone (`[audio] input`) untested.
- GPU: software rendering only (SwiftShader).
- No Play services out of the box: see [Google Play services](#google-play-services).
- Bluetooth app crashes about every 25 s ("Can't start HAL": nothing on hvc5) and `com.android.phone` ANRs at startup in a loop, with or without GMS. Thread/BT/UWB/NFC HALs log errors: harmless.
- `console=ttyAMA0` instead of `hvc0` works; hvc numbers don't change.
- vbmeta digest isn't passed: AVB runs in the permissive (unlocked) mode.
