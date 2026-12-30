# Router Firmware Teardown — TP-Link Archer C7 (US) V5.8

**Firmware:** 1.3.1 Build 20260821 (published 2026-11-03)
**Chipset:** Qualcomm Atheros QCA9563 (AP152 "Dragonfly")
**CPU:** MIPS32r2, big-endian
**Flash:** 16 MiB
**Analysis date:** 2026-12-29
**Method:** static analysis only. No device was booted.

![Teardown overview](assets/archer-c7-teardown-overview.svg)

---

## Roadmap status

This writeup follows the 10-step roadmap. Every step was done.

| # | Step | Status | Where |
|---|------|--------|-------|
| 1 | Pick the device | Done | [Target](#1-target) |
| 2 | Get the firmware file | Done | [Get the image](#2-get-the-image) |
| 3 | Unpack the image | Done | [Unpack](#3-unpack-the-image) |
| 4 | Identify the architecture | Done | [Architecture](#4-architecture) |
| 5 | Map the boot sequence | Done | [Boot chain](#5-boot-chain) |
| 6 | Find the attack surface | Done | [Attack surface](#6-attack-surface) |
| 7 | Load binaries in Ghidra | Done | [Ghidra](#7-ghidra-analysis-of-tmpserver) |
| 8 | Look for known weak spots | Done | [Weak spots](#8-weak-spots-and-findings) |
| 9 | Write it up | Done | This file |
| 10 | Responsible disclosure | Checked | [Disclosure](#9-disclosure-status) |

**Result in one line:** the firmware is a standard OpenWrt-based TP-Link build. The web admin is `uhttpd` + compiled Lua controllers. The main vendor binary is `tmpServer` (180 KB). Its network listener is loopback-only (`127.0.0.1:20002`). I found no confirmed remote vulnerability in this static pass.

**Limitations:**
- The sandbox is headless. I could not run Ghidra's GUI and could not take GUI screenshots. This writeup uses real Ghidra headless decompiler output instead. The limitation is called out in [section 7](#7-ghidra-analysis-of-tmpserver).
- I did not run the firmware on hardware or an emulator. All findings are from static inspection.
- This is the newest firmware on the vendor page. I make no claim about older builds or known CVEs.

---

## 1. Target

| Item | Value |
|------|-------|
| Vendor | TP-Link |
| Model | Archer C7 (US) V5.8 (hardware V5) |
| Support page | <https://www.tp-link.com/us/support/download/archer-c7/> |
| Firmware | Archer C7(US)_V5.8_1.3.1 Build 20260821 |
| Firmware file | `c7v5_us-up-ver1-3-1-P1[20260821-rel41256]_2026-08-21_11.49.18.bin` |
| Chip vendor | Qualcomm Atheros |
| SoC | QCA9563 (from U-Boot board string `ap152 - Dragonfly 1.1` and kernel `qca956x` support) |

Why this chip? The bootloader identifies the board as `ap152 - Dragonfly 1.1`, which is the Qualcomm Atheros reference design for QCA9563. The kernel also contains `Qualcomm Atheros QCA%s rev %u` and `qca956x_wmac` / `qca956x_phy` strings. This is consistent with a QCA9563-based Archer C7 v5.

---

## 2. Get the image

TP-Link publishes the firmware as a ZIP on its US support page. The page listed the 2026-08-21 build under the US V5.8 download section.

```bash
curl -L -o c7_v5.8_1.3.1.zip \
  "https://static.tp-link.com/upload/firmware/2026/202611/20261103/Archer%20C7_V5_1.3.1%20Build%2020260821.zip"
unzip c7_v5.8_1.3.1.zip
```

Hashes:

```text
6e74fd46f5faa5a60fe0b1acaaaeec05262069e0e832d90cd0cc794c302ebdb0  c7_v5.8_1.3.1.zip
e67f2ab65182b69faa008e46966d281904c2ff25c4e1cfee28600a591e0a6bce  c7v5_us-up-ver1-3-1-P1[20260821-rel41256]_2026-08-21_11.49.18.bin
```

The ZIP also contains two PDFs (GPL terms and an upgrade guide). The `.bin` is 15,309,525 bytes.

---

## 3. Unpack the image

### 3.1 What kind of container is it?

The start of the file is not an executable format. The first readable string is:

```text
fw-type:Cloud
```

After that comes a text block with `fwup-ptn` lines and a flash partition table. This is TP-Link's own "Cloud" firmware container. It is not a TRX image.

```text
fwup-ptn fs-uboot base 0x01000 size 0x0dbc1
fwup-ptn partition-table base 0x00800 size 0x00800
fwup-ptn soft-version base 0x0ebc1 size 0x00059
fwup-ptn extra-para base 0x0ec1a size 0x0000b
fwup-ptn support-list base 0x0ec25 size 0x001cf
fwup-ptn profile base 0x0edf4 size 0x03606
fwup-ptn os-image base 0x123fa size 0x10d67a
fwup-ptn file-system base 0x11fa74 size 0xd75e0a
fwup-ptn default-config base 0xe9587e size 0x03243
```

The flash partition table from the same header:

```text
factory-boot     0x000000  0x020000
fs-uboot         0x020000  0x020000
partition-table  0x040000  0x010000
radio            0x050000  0x010000
default-mac      0x060000  0x000200
pin              0x060200  0x000200
device-id        0x060400  0x000100
product-info     0x060500  0x00fb00
soft-version     0x070000  0x001000
extra-para       0x071000  0x001000
support-list     0x072000  0x00a000
profile          0x07c000  0x004000
user-config      0x080000  0x040000
os-image         0x0c0000  0x120000
file-system      0x1e0000  0xde0000
log              0xfc0000  0x020000
certificate      0xfe0000  0x010000
default-config   0xff0000  0x010000
```

The table sums to `0x1000000` (16 MiB), which matches the Archer C7 v5 flash size.

### 3.2 Find the payloads by magic

The `fwup-ptn` offsets did not land exactly on the payloads in the `.bin`. The kernel and rootfs payloads start **0x1014 bytes after** the table's `os-image` / `file-system` base values. That is a fixed shift for both. I did not trust the base fields. I scanned for known magics instead.

Useful magics and where they were found in the `.bin`:

| Magic | Meaning | Offset |
|-------|---------|--------|
| `27 05 19 56` | U-Boot `uImage` (bootloader firmware) | `0x5ac0` |
| `27 05 19 56` | U-Boot `uImage` (Linux kernel) | `0x1340e` |
| `68 73 71 73` (`hsqs`) | SquashFS, little-endian | `0x120a88` |
| text `U-Boot 1.1.4` | bootloader banner | `0x5574` |

Tool note: the PyPI `binwalk` package available here was a broken stub (version 2.1.0, missing `binwalk.core`), and there was no root to install distro packages. I used a short Python magic scanner plus `PySquashfsImage` instead. The offsets above are what a `binwalk` scan would report.

### 3.3 Kernel

At `0x1340e` is a legacy U-Boot `uImage`, multi-file type, LZMA compressed:

```text
name:      MIPS OpenWrt Linux-3.3.8
os/arch:   Linux / MIPS
type:      Multi-File Image
compress:  LZMA
load:      0x80060000
entry:     0x80060000
data size: 0x10d631
```

Layout: 64-byte header, then one 8-byte `(size, offset)` entry (`0x10d631, 0`), then an LZMA stream at offset `0x48` from the header. The LZMA "alone" header has an uncompressed size of `0x310aa0` (3,213,984 bytes).

Extraction:

```python
import lzma
stream = uImage[72:72 + 0x10d631]
open("vmlinux", "wb").write(lzma.decompress(stream, format=lzma.FORMAT_ALONE))
```

The result is a raw MIPS kernel image, not an ELF. It starts with zero padding and is loaded at `0x80060000`.

### 3.4 Root filesystem

At `0x120a88` is a SquashFS 4.0 filesystem:

```text
magic:        hsqs (little-endian)
version:      4.0
compression:  xz (id 4)
block size:   131072
inodes:       2668
fragments:    120
bytes_used:   0xd75e09  (absolute end 0xe96891)
```

Extraction with `PySquashfsImage`:

```bash
python3 -m PySquashfsImage extract rootfs.squashfs -d rootfs
```

This produces `rootfs/squashfs-root` with 2669 entries and 46 MB of files: `bin`, `sbin`, `usr`, `etc`, `lib`, `www`, and so on. The rootfs is OpenWrt-derived.

If you have working `binwalk` and `unsquashfs`, the equivalent steps are:

```bash
binwalk -e firmware.bin
dd if=firmware.bin bs=1 skip=$((0x120a88)) count=14114313 of=rootfs.squashfs
unsquashfs -d rootfs rootfs.squashfs
```

---

## 4. Architecture

The kernel says:

```text
Linux version 3.3.8 ... (gcc version 4.6.3 20120201 ... Linaro GCC 4.6-2012.02)
3.3.8 mod_unload MIPS32_R2 32BIT
Qualcomm Atheros QCA...
qca956x_wmac
```

Userland binaries are:

```text
ELF 32-bit MSB executable, MIPS, MIPS32 rel2 version 1 (SYSV),
dynamically linked, interpreter /lib/ld-uClibc.so.0, no section header
```

Key points:

- **MIPS32r2, big-endian.** Load the Ghidra processor module `MIPS:BE:32:default`.
- **uClibc** userland, not glibc.
- **Stripped / no section headers.** Vendor ELFs keep program headers only. `objdump -d` fails on them. Ghidra still loads them and resolves the PLT imports.
- **OpenWrt base.** BusyBox, `rc.common`, `netifd`, `ubus`, UCI config, `uhttpd`, Lua 5.1, Dropbear.
- **184 kernel modules** in `/lib/modules/3.3.8`, including `ath_dev`, `ath_hal`, `ath_dfs`, `ath_rate_atheros`, `shortcut-fe*`, `domain_redirect`, and USB/print-server modules.

SoC confirmation: the kernel includes `qca956x_*` code and the bootloader board string is `ap152 - Dragonfly 1.1`. AP152 is the QCA9563 reference board. This matches the Archer C7 v5 hardware.

---

## 5. Boot chain

### 5.1 Bootloader → kernel

1. **BootROM** runs the QCA9563 boot code.
2. **U-Boot 1.1.4** is stored in the `fs-uboot` region. The image contains the banner `U-Boot 1.1.4-g4d0a4dd3-dirty (Aug 12 2026 - 20:08:58)`, the board string `ap152 - Dragonfly 1.1`, and an embedded `uImage` of type *firmware* (`u-boot image`, LZMA, load `0x80010000`) at file offset `0x5ac0`.
3. U-Boot loads the **os-image** uImage (`0x1340e`), decompresses it, and starts the Linux 3.3.8 kernel at `0x80060000`.
4. The kernel mounts the **SquashFS** rootfs from the `file-system` partition (plus a writable overlay/user-config).

### 5.2 init → rcS → S scripts

The rootfs has `/sbin/init -> ../bin/busybox`. `/etc/inittab` is minimal:

```text
::sysinit:/etc/init.d/rcS S boot
::shutdown:/etc/init.d/rcS K shutdown
```

`/etc/init.d/rcS` loads `/lib/functions.sh`, reads `system` config, then runs every executable `/etc/rc.d/S*` in name order. For `S44wireless` it starts it in the background.

The scripts that matter are:

| Order | Script | What it does |
|-------|--------|--------------|
| S05 | `defconfig` | applies default UCI config |
| S10 | `boot` | hostname, logd, klogd; region/OEM file setup (`set_coediton_fw`); loads `ktrk.ko` |
| S11 | `ubus` | starts `ubusd` (local RPC bus) |
| S25 | `network` | runs `ifmac`, `switch_bind_mac`, starts `netifd`, IPv6 setup |
| S44 | `wireless` | sets up ART/caldata, runs `wifi`/`wifi_firm`/`hostapd` |
| S45 | `firewall` | applies iptables zones (WAN input DROP, LAN ACCEPT) |
| S46 | `access_control`, `basic_security`, `nat`, `iptv` | firewall/NAT features |
| S47 | `administration`, `parental_control`, `qca-hnat-start` | local/remote management firewall rules |
| S50 | `cron`, `dropbear`, `radvd`, `tddp`, `tmpServer`, `uhttpd` | services |
| S60 | `pptpd` | VPN (if enabled) |
| S70+ | `client_mgmt`, `cloud_brd`, `cloud_client`, `openvpn`, `smart_home` | management / cloud / VPN |
| S97–S99 | `sysntpd`, `cloud_https`, `aria2`, `offline_download`, `watchdog`, … | late services |
| S99 | `watchdog` | starts `/sbin/watchdog -t 5 /dev/watchdog` (5 s timeout) |

So the order is: kernel → BusyBox init → `rcS` → `netifd` → wireless → firewall → SSH / web / vendor daemons → cloud services → watchdog.

Watchdog note: kernel support (`ath79_wdt.ko`) is present, but the `S99watchdog` script starts the BusyBox watchdog daemon only late in the sequence. The hardware watchdog is not fed by the early init scripts unless the kernel enables it.

Failsafe note: `/lib/preinit/99_10_failsafe_login` contains `telnetd -l /bin/login.sh`. This is the OpenWrt preinit failsafe path. It runs only if failsafe is triggered (button at boot), not in normal operation.

---

## 6. Attack surface

Zone policy from `/etc/config/firewall`:

- `lan`: input ACCEPT, forward DROP
- `wan`: input DROP, forward DROP, masquerade on
- Default `administration.remote.enable = off`
- Default `administration.local.mode = all`

So the default exposure is the LAN. The WAN only receives DHCP replies and whatever the user enables (port forwarding, UPnP, remote management, cloud).

| Service | Where / port | Default | Notes |
|---------|--------------|---------|-------|
| `uhttpd` | `0.0.0.0:80`, `0.0.0.0:443` | On (LAN) | Web admin. `/www`, CGI `/cgi-bin/luci`. HTTPS cert generated on boot if enabled. |
| `dropbear` | port 22 | On (LAN) | `PasswordAuth on`, `RootPasswordAuth on`, `RootLogin` default 1. Host key file is empty in the image (generated at boot). |
| `tmpServer` | `127.0.0.1:20002` TCP | On | Local TMP backend for the web/Lua layer. **Loopback only.** |
| `tdpServer` | vendor sync | On | OneMesh sync daemon. Started by `/etc/init.d/tmpServer`. Not fully reversed in this pass. |
| `pfclient` | outbound/server | On | Started by `/etc/init.d/tmpServer`. Small helper with token string. |
| `cloud-brd`, `cloud-client`, `cloud-https` | outbound 443 | On | TP-Link cloud config: `n-devs-gw.tplinkcloud.com:443`. |
| `miniupnpd` | WAN, SSDP 1900 | Off until enabled | UPnP/NAT-PMP. `secure_mode=1`; allow rule is high ports 1024–65535, default deny. Started by `50-miniupnpd` iface hotplug when the service is enabled. No `S*` link in the image. |
| `tddp` | UDP, TDDP v1/v2 | Off by default | Runs only if `factory.factorymode.enable = yes` (`/etc/init.d/tddp`). |
| `dnsmasq` | LAN DNS/DHCP | On | Standard. |
| `proftpd`, `samba`, `minidlna`, `aria2` | USB / LAN | Off | Present for USB sharing. |
| preinit `telnetd` | failsafe | Reboot + button | OpenWrt failsafe login only. |

### Web admin details

`www/index.html` redirects to `/webpages/login.html`. The UI has 65 vendor pages under `/www/webpages/pages/userrpm/`, plus compressed `.gz` copies under `/www/compress/`.

The API path is `/cgi-bin/luci/...` (183 references in the web UI). The CGI entry is:

```lua
#!/usr/bin/lua
require "luci.cacheloader"
require "luci.sgi.cgi"
luci.dispatcher.indexcache = "/tmp/luci-indexcache"
luci.sgi.cgi.run()
```

The controllers under `/usr/lib/lua/luci/controller/admin/` are **compiled Lua 5.1 bytecode** (magic `\x1bLuaQ`), so plain `grep` does not show the source logic. Ghidra does not apply here; this is Lua VM bytecode. A separate pass with `luadec`/`unluac` would be needed to audit each controller.

One controller that stands out is `admin/diag.lua` (diagnostics). Its bytecode strings show:

```text
/tmp/diagnostic/luci_ping
/tmp/diagnostic/luci_trace
/tmp/diagnostic/luci_TIME
```

This is the classic ping/traceroute area. I did not decompile the bytecode in this pass, so I cannot say whether input is sanitized. This is the top follow-up target.

---

## 7. Ghidra analysis of `tmpServer`

### 7.1 Loading

`tmpServer` is the largest vendor daemon in the image.

```text
/usr/bin/tmpServer        180,005 bytes
ELF32, MIPS, big-endian
Type: EXEC, entry 0x4020c0, base 0x400000
Interpreter: /lib/ld-uClibc.so.0
No section headers
Needed: libuci, libubus, libubox, libblobmsg_json,
        libssl, libcrypto, liblua, libm, libgcc_s, libpthread, libc
```

I loaded it with Ghidra 12.2 headless and the `MIPS:BE:32:default` processor module (JDK 25, because Ghidra 12.2 requires it):

```bash
analyzeHeadless ghidra prj \
  -import extract/rootfs/squashfs-root/usr/bin/tmpServer \
  -processor "MIPS:BE:32:default" -overwrite
```

Analysis took 22 seconds. Ghidra resolved the dynamic imports (PLT symbols `socket`, `bind`, `listen`, `accept`, `recv`, `send`, `popen`, `system`, `execv`, `fork`, `lua_*`, AES/MD5/DES, etc.) and identified **476 functions**.

I wrote two small post-scripts:
- `ghidra/scripts/DumpDecomp.java` — decompiles functions that reference selected strings.
- `ghidra/scripts/Callers.java` / `DecompileTargets.java` — find and decompile callers of key functions.

Output files:
- `ghidra/tmpServer_index.txt` — all 476 functions with addresses, sizes and matched keywords.
- `ghidra/tmpServer_decomp_part1.txt`, `ghidra/tmpServer_decomp_part2.txt`, `ghidra/tmpServer_decomp_part3.txt` — 52 decompiled functions, split into 3 parts. Join them with `cat ghidra/tmpServer_decomp_part*.txt > ghidra/tmpServer_decomp.txt`.
- `ghidra/tmpServer_callers.txt`, `ghidra/tmpServer_targets.txt` — callers and socket setup.

### 7.2 The TMPD server loop

The main loop is `FUN_0040d040`. It creates the listening socket with `FUN_0040bebc` and then runs a `select()` accept loop with a 500 ms timeout, up to 10 client slots.

`FUN_0040bebc`:

```c
__fd = socket(2, 2, 6);                 // AF_INET, SOCK_STREAM, IPPROTO_TCP
setsockopt(__fd, SOL_SOCKET, SO_REUSEADDR, ...);
local_24.sa_family = 2;
builtin_strncpy(local_24.sa_data, "N\"\x7f", 4);
local_24.sa_data[4] = '\0';
local_24.sa_data[5] = '\x01';
bind(__fd, &local_24, 0x10);
listen(__fd, 10);
```

Decoding the `sockaddr_in`:

- `sin_port` = bytes `0x4e 0x22` = **20002**
- `sin_addr` = bytes `0x7f 0x00 0x00 0x01` = **127.0.0.1**

So `tmpServer` listens on **127.0.0.1:20002** only.

The accept loop enforces that too. After `accept()`:

```c
pcVar5 = inet_ntoa(...);
log("TMP CLIENT IP:%s", pcVar5);
if ((client_addr & 0xff000000) == 0x7f000000) {
    // save client, init session
} else {
    log("INVALID TMP CLIENT.");
    close(iVar1);
}
```

It rejects any client not in `127.0.0.0/8`. This is a clear hardening design: `tmpServer` is the backend for local web/Lua calls, not a network service.

### 7.3 Protocol handling and auth

`FUN_0040ca40` receives bytes from the socket. It parses a TMP header that starts with `0xfe` and carries:

- service mask / auth length,
- service name (copied with `strncpy` into a 65-byte stack buffer after a length check `< 0x41`),
- session service type.

`FUN_0040c1d0` handles login/session setup. It walks a table of service descriptors at `0x43b2f8` (`DAT_0043b2f8`), compares the requested service type against an allow-list (`0x43b0f4`) and the service mask, and dispatches through a handler table (`PTR_FUN_0043b300`):

```c
iVar12 = (*(code *)(&PTR_FUN_0043b300)[(iVar11 - 1) * 3])(
    user_name, request, response, ctx);
```

The handler table is indexed by a matched service type. The service mask check and the per-service user checks (`param_1[8] == DAT_0043b0f0` etc.) gate dispatch. `FUN_0040c5b4` decodes and sends replies through `FUN_0040bce4` / `FUN_0040be44`.

I did not fully reverse the crypto of the TMP auth handshake in this pass. The strings `tpAppAuth.c`, `bind_with_token`, `session servicemask %u auth hdr length %d` show token-based auth is used for cloud binding flows.

### 7.4 The `system()` wrapper — `tddp_execCmd`

The most interesting primitive is `FUN_0040af10`, labelled by its own log string as `tddp_execCmd`:

```c
void FUN_0040af10(char *param_1, undefined4 param_2, ...)
{
  char acStack_10c[264];
  local_res4 = param_2; ...
  vsprintf(acStack_10c, param_1, &local_res4);
  printf("[%s():%d] cmd: %s \r\n\n", "tddp_execCmd", 0x43, acStack_10c);
  system(acStack_10c);
}
```

This is a format-string shell wrapper. A bug here would be command injection. So I traced every caller (via Ghidra call references and decompilation):

| Caller | Format string passed | Input source |
|--------|----------------------|--------------|
| `FUN_0040b080` | `nvrammanager -w /tmp/mac-tmp -p default-mac` | constant |
| `FUN_0040b080` | `tddp_hook_setmac %02X:%02X:%02X:%02X:%02X:%02X` | 6 MAC bytes, formatted with `%02X` |
| `FUN_0040b1c4` | `getfirm PRODUCT_ID > /tmp/productid-tmp` | constant |
| `FUN_0040b2d8` | `nvrammanager -w /tmp/pin-tmp -p pin` | constant |
| `FUN_0040b4f0` | `nvrammanager -e -p radio-bk` (and `radio_bk`, `radio`) | constant |

All call sites pass a fixed format string. The only variable data is MAC bytes passed as `%02X`. I found no path where a socket packet becomes the format string or an unquoted shell argument here. Within this binary, the `system()` wrapper is not directly injectable through the reviewed TDDP handlers.

The `popen` caller (`FUN_00417938`) is also fixed:

```c
popen("echo $(getfirm SPECIAL_ID) | tr -d \"\\n\"", "r");
```

It reads the special region ID and checks for `52550000` (the RU region). No input is concatenated.

`FUN_0040d4fc` has two more `system()` calls, both constants:

```c
system("rm /tmp/connecterror");
system("uci set quicksetup.quick_setup.to_show='false' && uci_commit_flash");
```

### 7.5 What `tmpServer` tells us

- It is a local, loopback-only service. User input must cross `uhttpd` → Lua controller → TMP protocol. The web layer is the real front door.
- The TMP protocol has a fixed header, a service allow-list, and a handler table. That is the right place to look next if the Lua bytecode is decompiled.
- The `system()` wrapper is dangerous by design, but the reviewed call sites only pass constants or `%02X`-formatted bytes.
- The imports include AES, MD5 and DES (`AES_cbc_encrypt`, `AES_set_decrypt_key`, `MD5_*`, `DES_*`), so parts of the protocol/crypto still need review. DES in 2026 is a weak choice, but I did not trace where it protects data and will not claim a flaw without evidence.

### 7.6 About the Ghidra screenshots

The roadmap asks for Ghidra screenshots. This environment is a headless cloud VM. There is no X display, no `Xvfb`, and no GUI. I ran Ghidra headless and exported the actual decompiler output to text. The excerpts above are copied from that output. I did not create fake screenshots. To capture real screenshots, open the project on a desktop with Ghidra 12.2 + JDK 25:

```bash
ghidra_12.2_PUBLIC/support/ghidraRun \
  ghidra/prj.gpr
```

Then open `tmpServer` and go to:
- `0x40d040` (TMPD select/accept loop)
- `0x40bebc` (bind setup, 127.0.0.1:20002)
- `0x40ca40` (receive/parse)
- `0x40c1d0` (session/service dispatch)
- `0x40af10` (`tddp_execCmd`)

---

## 8. Weak spots and findings

No confirmed exploitable vulnerability was found in this static pass. The notable observations are:

### 8.1 No default admin credential in the image

- `/etc/passwd`: `root:x`, `admin:x`, `guest::`.
- `/etc/shadow`: password fields are `x` / empty, not a usable hash.
- `admin` has no password hash in the image. The web password is set during setup.

The `guest` entry has an empty password field, but its shell is `/bin/false` and it is a service account (Samba/USB style), not a console or web admin login. Do not treat it as an admin bypass without runtime confirmation.

### 8.2 RSA key material in `/etc/config/accountmgnt` — but it is regenerated

The image contains a valid 1024-bit RSA key pair in `/etc/config/accountmgnt` (`n`, `e=0x10001`, `d`). I verified the `e*d` relation holds.

However, `/etc/init.d/luarsa_keys_gen` (`START=48`, runs at boot) calls `/usr/bin/luarsa_keys_gen`. That binary uses `RSA_generate_key`, then runs:

```text
uci set accountmgnt.keys.n=%s
uci set accountmgnt.keys.e=%s
uci set accountmgnt.keys.d=%s
uci commit accountmgnt
```

So the baked-in key is an initial value that the boot script replaces. The real observations are:

1. The key size is **1024-bit**. 1024-bit RSA is below current guidance, but I did not prove what this key protects or that it is reachable by an attacker.
2. If `luarsa_keys_gen` fails or is skipped, the image's fixed key pair stays in use. That would be a shared private key across units. This is worth a dynamic check on a real device.

I did not publish exploit steps or claim a vulnerability here. It is a design observation that needs runtime verification.

### 8.3 Dropbear allows root password login

The default Dropbear config enables password auth and root password auth, with `RootLogin` left at its default (enabled). The firewall blocks WAN input, so this is LAN-only by default. It is still a broad management surface on the LAN. Hardening: disable `RootPasswordAuth`, use keys, or restrict the interface.

### 8.4 Web auth and remote management

Remote management is off by default (`administration.remote.enable = off`) and `fw del_remote_mgnt port 80` is applied at start. Keep it off. If enabled, the web admin is exposed to WAN.

### 8.5 `tddp` and factory mode

`tddp` (TDDP v1/v2, UDP) runs only when `factory.factorymode.enable = yes`. The image ships the daemon and its `tddp_execCmd` shell wrapper. It is disabled in normal operation, but it is a high-value target if factory mode is ever left enabled or toggled by another bug.

### 8.6 Diagnostics controller not yet audited

`admin/diag.lua` handles ping/traceroute and is compiled Lua bytecode. Command injection in the ping/traceroute UI is a classic router bug class. I did not decompile the bytecode in this pass. **This is the recommended next step.**

### 8.7 MiniUPnP

UPnP/NAT-PMP is present but not enabled by default (no `S*` link; started from iface hotplug when enabled). `secure_mode=1`. If a user enables UPnP, hosts on the LAN can open high WAN ports (1024–65535) by design.

### 8.8 Outdated crypto libraries

The image links OpenSSL 1.0.0-era libraries (`libssl.so.1.0.0`) and includes DES in `tmpServer`. OpenSSL 1.0.0 is very old and out of support. That alone is not a vulnerability, but it raises the chance of a reachable crypto flaw in the cloud/TLS code.

---

## 9. Disclosure status

- **No real vulnerability is confirmed by this pass**, so there is nothing to withhold or report yet.
- If follow-up work (e.g., decompiling the Lua bytecode or the TMP handshake) confirms a security flaw, do not publish it first.
- Report it to TP-Link's security contact (their security.txt / product security page / PSIRT) or through CERT/CC's VINCE service.
- Agree on a disclosure date and only publish after a fix or after the agreed date.

This writeup contains no exploit payloads and no unverified CVE claims.

---

## 10. Reproduce

Working directory: the project root.

```bash
# 1. get and unpack
mkdir -p firmware extract
cd firmware
curl -sL -o c7_v5.8_1.3.1.zip \
  "https://static.tp-link.com/upload/firmware/2026/202611/20261103/Archer%20C7_V5_1.3.1%20Build%2020260821.zip"
unzip -q c7_v5.8_1.3.1.zip
cd ..

# 2. kernel and rootfs are carved by magic from the .bin:
#    uImage  @ 0x1340e  (LZMA, data at +0x48, size 0x10d631)
#    SquashFS @ 0x120a88 (length = superblock bytes_used = 0xd75e09)
#    See extract/ and ghidra/ for the already-carved artifacts.

# 3. Ghidra headless (JDK 25 required by Ghidra 12.2)
export JAVA_HOME="$PWD/ghidra-tools/jdk-25.0.5.1+2"
export PATH="$JAVA_HOME/bin:$PATH"
ghidra-tools/ghidra_12.2_PUBLIC/support/analyzeHeadless \
  "$PWD/ghidra" prj \
  -import "$PWD/extract/rootfs/squashfs-root/usr/bin/tmpServer" \
  -processor "MIPS:BE:32:default" -overwrite
```

Artifacts in the local analysis workspace (vendor binaries, the extracted rootfs and the Ghidra project are not committed to the public repo):

| Path | Contents |
|------|----------|
| `firmware/` | vendor ZIP and `.bin` |
| `extract/raw/` | fwup partition carves |
| `extract/uImage.os-image` | carved kernel uImage |
| `extract/vmlinux` | decompressed raw kernel (3.2 MB) |
| `extract/rootfs.squashfs` | carved SquashFS |
| `extract/rootfs/squashfs-root/` | extracted rootfs |
| `ghidra/prj.rep` | Ghidra project with analyzed `tmpServer` |
| `ghidra/tmpServer_index.txt` | 476 functions: address, size, string hits |
| `ghidra/tmpServer_decomp_part1.txt` … `part3.txt` | 52 decompiled functions, split into 3 parts (join with `cat ghidra/tmpServer_decomp_part*.txt > ghidra/tmpServer_decomp.txt`) |
| `ghidra/tmpServer_callers.txt` | callers of `system`/`popen`/`execv`/accept paths |
| `ghidra/tmpServer_targets.txt` | socket setup and dispatch decompilation |
| `ghidra/scripts/` | the Ghidra post-scripts used |

### Key facts cheat sheet

```text
Firmware:          Archer C7(US) V5.8 1.3.1 Build 20260821
SoC:               Qualcomm Atheros QCA9563 (AP152 Dragonfly)
Kernel:            Linux 3.3.8, MIPS32r2, big-endian, raw load 0x80060000
Kernel uImage:     file offset 0x1340e, LZMA, 0x10d631 data bytes
Rootfs:            SquashFS 4.0, XZ, file offset 0x120a88, 0xd75e09 bytes
Web admin:         uhttpd :80/:443, /cgi-bin/luci -> compiled Lua 5.1
Vendor binary:     /usr/bin/tmpServer, 180005 bytes, 476 functions
TMPD listener:     127.0.0.1:20002 TCP, loopback-only check
Shell primitive:   FUN_0040af10 = tddp_execCmd: vsprintf + system()
Review result:     reviewed callers only pass constants or %02X MAC bytes
Next target:       decompile luci/controller/admin/diag.lua bytecode
```
