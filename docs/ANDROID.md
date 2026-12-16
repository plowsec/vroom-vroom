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

`vroom guest` doesn't work: Android has no vroom agent (no clipboard sharing, no resize to the window).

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
| `androidboot.vendor.apex.com.google.emulated.camera.provider.hal` | `com.google.emulated.camera.provider.hal` | apexd aborts (two APEXes), reboot loop |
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

```bash
adb connect localhost:5555        # the port is in the VM file
adb root                          # works (userdebug)
```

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

- No vroom agent: no clipboard, no `vroom guest`, the screen stays `[display]` size (no rotation to the window).
- The window's Shut down opens the power menu; a scripted shutdown needs adb (`reboot -p`).
- Lock screen after boot: swipe up (no PIN). `adb shell locksettings set-disabled true` drops it.
- Microphone (`[audio] input`) untested.
- GPU: software rendering only (SwiftShader); no Play services.
- Bluetooth app crashes (nothing on hvc5), Thread/BT/UWB/NFC HALs log errors: harmless.
- `console=ttyAMA0` instead of `hvc0` works; hvc numbers don't change.
- vbmeta digest isn't passed: AVB runs in the permissive (unlocked) mode.
