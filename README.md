# TP-Link Archer C7 — Router Firmware Teardown

A static teardown of the TP-Link Archer C7 (US) V5.8 vendor firmware, following the 10-step router firmware roadmap: pick a device, get the firmware, unpack it, identify the architecture, map the boot chain, find the attack surface, analyze binaries in Ghidra, look for weak spots, write it up, and check the disclosure path.

**Target:** TP-Link Archer C7 (US) V5.8 — firmware **1.3.1 Build 20260821** (published 2026-11-03)
**SoC:** Qualcomm Atheros QCA9563 (AP152 "Dragonfly") · **CPU:** MIPS32r2 big-endian · **Flash:** 16 MiB
**Method:** static analysis only. No device was booted.

> Read the full writeup: [writeup/router-firmware-teardown-archer-c7.md](writeup/router-firmware-teardown-archer-c7.md)

![Teardown overview](writeup/assets/archer-c7-teardown-overview.svg)

## Result in one line

The firmware is a standard OpenWrt-based TP-Link build. The web admin is `uhttpd` plus compiled Lua controllers. The main vendor daemon is `tmpServer` (180 KB), and its network listener is loopback-only (`127.0.0.1:20002`). **This static pass found no confirmed exploitable vulnerability.**

## Key findings

| Area | Finding |
|------|---------|
| Firmware container | TP-Link "Cloud" `fwup-ptn` image, not a TRX image. Carve by magic: kernel uImage at `0x1340e`, SquashFS at `0x120a88`. |
| Kernel | Linux 3.3.8, MIPS32r2 big-endian, LZMA, load address `0x80060000`. |
| Root file system | SquashFS 4.0 (XZ), 2,669 entries, uClibc, BusyBox init. |
| Boot chain | U-Boot 1.1.4 → Linux 3.3.8 → BusyBox `/sbin/init` → `/etc/inittab` → `/etc/init.d/rcS S boot` → `/etc/rc.d/S*`. |
| Web admin | `uhttpd` on :80/:443 with `/cgi-bin/luci` and compiled Lua 5.1 bytecode. |
| `tmpServer` | 476 functions in Ghidra. Listens on `127.0.0.1:20002` only and rejects non-loopback clients. |
| Shell wrapper | `FUN_0040af10` (`tddp_execCmd`) does `vsprintf` + `system()`. All reviewed callers pass constant strings, or MAC bytes formatted with `%02X`. No injection found. |
| RSA key | A baked 1024-bit RSA key pair exists in `/etc/config/accountmgnt`, but `/etc/init.d/luarsa_keys_gen` regenerates it at boot. Needs a runtime check for failure cases. |
| Default login | No usable default admin password hash in the image. Dropbear allows root password login on the LAN by default. Remote management is off by default. |
| Next target | `admin/diag.lua` (ping/traceroute controller) is compiled Lua bytecode and was not audited yet. Also open: TMP protocol auth/crypto and the cloud/TLS code. |

## Repository layout

| Path | Contents |
|------|----------|
| `README.md` | This overview. |
| `writeup/router-firmware-teardown-archer-c7.md` | Full 10-step writeup with findings, limits, reproduce steps and a cheat sheet. |
| `writeup/assets/` | Diagrams embedded in the writeup. |
| `ghidra/tmpServer_index.txt` | All 476 functions in `tmpServer`: address, size, string hits. |
| `ghidra/tmpServer_decomp_part1.txt`, `ghidra/tmpServer_decomp_part2.txt`, `ghidra/tmpServer_decomp_part3.txt` | 52 decompiled functions from Ghidra headless, split into 3 parts. Join them with `cat ghidra/tmpServer_decomp_part*.txt > ghidra/tmpServer_decomp.txt`. |
| `ghidra/tmpServer_callers.txt` | Callers of `system`, `popen`, `execv` and the accept path. |
| `ghidra/tmpServer_targets.txt` | Socket setup and dispatch decompilation. |
| `ghidra/scripts/` | Ghidra post-scripts used to export the data. |

## What is not in this repository

Vendor firmware binaries, carved images and the extracted root file system are **not redistributed here**. Download the firmware from the vendor and carve it yourself:

<https://www.tp-link.com/us/support/download/archer-c7/>

SHA-256 hashes for the files used in this teardown:

```text
6e74fd46f5faa5a60fe0b1acaaaeec05262069e0e832d90cd0cc794c302ebdb0  c7_v5.8_1.3.1.zip
e67f2ab65182b69faa008e46966d281904c2ff25c4e1cfee28600a591e0a6bce  c7v5_us-up-ver1-3-1-P1[20260821-rel41256]_2026-08-21_11.49.18.bin
```

The Ghidra project database is also not included. It is 3.3 MB and easy to rebuild. See [ghidra/README.md](ghidra/README.md).

## Reproduce (short version)

1. Download and unzip the firmware from the vendor page. Check the SHA-256 hashes above.
2. Carve the parts from the `.bin` by magic:
   - kernel uImage at `0x1340e` (LZMA data at `+0x48`, size `0x10d631`)
   - SquashFS at `0x120a88` (length = superblock `bytes_used` = `0xd75e09`)
3. Extract the SquashFS, then load `usr/bin/tmpServer` into Ghidra 12.2 headless with the `MIPS:BE:32:default` processor and JDK 25.
4. Run the post-scripts in `ghidra/scripts/` to export the function list, decompilation and caller data.

Exact commands are in the writeup, section 10.

## Tools used

- Python 3 with `PySquashfsImage` for SquashFS extraction (the `binwalk` PyPI package was a broken stub in this environment, so magic scanning was done directly).
- Ghidra 12.2 PUBLIC with JDK 25, headless (`analyzeHeadless`).

## Disclosure status

No vulnerability is confirmed, so there is nothing to withhold yet. If follow-up work confirms a security flaw, do not publish it first. Report it to TP-Link PSIRT or CERT/CC VINCE, agree on a date, and publish only after a fix or the agreed date. This repository contains no exploit payloads and no unverified CVE claims.

## Limits

- Static analysis only. No hardware, emulator or runtime test.
- The analysis environment was headless, so no Ghidra GUI screenshots exist. The writeup uses real Ghidra headless decompiler output instead.
- This is the newest firmware on the vendor page. Older builds and known CVEs were not compared.
