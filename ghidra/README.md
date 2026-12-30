# Ghidra analysis outputs

This folder holds the Ghidra headless results for `/usr/bin/tmpServer` from the Archer C7 V5.8 firmware and the post-scripts that produced them.

## Files

| File | Contents |
|------|----------|
| `tmpServer_index.txt` | All 476 functions (plus PLT imports): address, size, matched keywords. |
| `tmpServer_decomp_part1.txt`, `tmpServer_decomp_part2.txt`, `tmpServer_decomp_part3.txt` | 52 decompiled functions selected by string hits, split into 3 parts. Join them with `cat tmpServer_decomp_part*.txt > tmpServer_decomp.txt`. |
| `tmpServer_callers.txt` | Callers of `system`, `popen`, `execv` and the accept path. |
| `tmpServer_targets.txt` | Decompiled socket setup and session/service dispatch. |
| `scripts/DumpDecomp.java` | Decompiles functions that reference selected strings. |
| `scripts/Callers.java` | Finds and decompiles callers of key functions. |
| `scripts/DecompileTargets.java` | Decompiles named target functions (socket setup, accept loop, dispatch). |

The decompilation dump is stored in 3 parts because the upload tool has a size limit per file. Join the parts before reading:

```bash
cat tmpServer_decomp_part*.txt > tmpServer_decomp.txt
```

The joined file is 75,006 bytes and holds 52 functions, in the same order as in the Ghidra output.

The Ghidra project database (`prj.gpr`, `prj.rep/`) is not committed. Rebuild it with the steps below.

## Rebuild the project

Target binary: `tmpServer` (180,005 bytes), ELF32 MIPS big-endian, base `0x400000`, entry `0x4020c0`, no section headers.

You need:

- Ghidra 12.2 PUBLIC
- JDK 25 (Ghidra 12.2 requires it)
- `tmpServer` extracted from the firmware rootfs (`usr/bin/tmpServer`)

```bash
export JAVA_HOME="/path/to/jdk-25"
export PATH="$JAVA_HOME/bin:$PATH"

ghidra_12.2_PUBLIC/support/analyzeHeadless \
  "$PWD/ghidra" prj \
  -import "/path/to/tmpServer" \
  -processor "MIPS:BE:32:default" -overwrite
```

Analysis takes about 22 seconds. Then run a post-script against the saved project. The scripts write their output to the folder named by the `TEARDOWN_OUT` environment variable (current folder if it is not set):

```bash
export TEARDOWN_OUT="$PWD/ghidra"
ghidra_12.2_PUBLIC/support/analyzeHeadless \
  "$PWD/ghidra" prj -process tmpServer -noanalysis \
  -scriptPath "$PWD/ghidra/scripts" -postScript Callers.java
```

## Key addresses in `tmpServer`

| Address | Role |
|---------|------|
| `0x40d040` | TMPD `select()`/`accept()` loop (up to 10 client slots, 500 ms timeout) |
| `0x40bebc` | Socket setup: bind `127.0.0.1:20002`, listen |
| `0x40ca40` | Receive and parse TMP header (`0xfe`, service mask, length checks) |
| `0x40c1d0` | Session/service dispatch through the handler table |
| `0x40af10` | `tddp_execCmd`: `vsprintf` into a stack buffer, then `system()` |
| `0x417938` | Fixed `popen("echo $(getfirm SPECIAL_ID) | tr -d \"\\n\"", "r")` |
| `0x40d4fc` | Two fixed `system()` calls (`rm /tmp/connecterror`, `uci set ...`) |

## Review result

All reviewed callers of `tddp_execCmd` pass constant format strings. The only variable part is MAC bytes formatted with `%02X`. No command injection was found in the reviewed paths. The TMP auth/crypto handshake was not fully reversed. See the writeup, section 7, for the details and the exact decompiled excerpts.
