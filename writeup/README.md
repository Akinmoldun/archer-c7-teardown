# Writeup

Start with the full teardown:

- [router-firmware-teardown-archer-c7.md](router-firmware-teardown-archer-c7.md)
- [assets/archer-c7-teardown-overview.svg](assets/archer-c7-teardown-overview.svg) — architecture, boot chain, attack surface and flash map diagram

The writeup follows the 10 roadmap steps:

1. Pick the device — TP-Link Archer C7 (US) V5.8
2. Get the firmware — vendor ZIP, hashes recorded
3. Unpack the image — `fwup-ptn` container, carved kernel and SquashFS
4. Identify the architecture — MIPS32r2 big-endian, QCA9563, uClibc, OpenWrt-derived
5. Map the boot sequence — U-Boot → Linux 3.3.8 → BusyBox init → `rcS` → `S*` services
6. Find the attack surface — uhttpd/Lua, Dropbear, tmpServer, tddp, cloud daemons, UPnP
7. Ghidra analysis — `tmpServer`, 476 functions, 52 decompiled
8. Weak spots — RSA key handling, Dropbear root login, crypto age, diag.lua not yet audited
9. Write it up — the Markdown file
10. Responsible disclosure — checked; no confirmed flaw to report

Raw Ghidra output used by the writeup is in [`../ghidra/`](../ghidra/README.md).

Notes on limits:

- All findings are from static inspection. No device was booted.
- The environment was headless, so there are no Ghidra GUI screenshots. The code excerpts are real headless decompiler output.
- Vendor firmware and extracted rootfs are not in this repo. Download the firmware from the vendor page and carve it by the offsets in section 3 and section 10 of the writeup.
