# real_cred chain — PYB110 6.18.21

Second, independent delivery for the same kernel build. It coexists with the
`tools/k61821w` single-ELF chain and shares no code with it: this one forges a
cred from `init_cred`, swaps it in, converts it to a normal cred with `setcon`,
and then lets the manager's own ksud do a `late-load`.

It needs **no kernel symbol table**. The `k61821w` chain has to bind the
module's undefined symbols offline (468-entry union, `kptr_restrict=2` blocks
ksud's own kallsyms read); this chain hands a real uid-0, full-capability,
shell-domain process to ksud, which then loads the KO itself.

## Status

| Item | Value |
|---|---|
| Kernel | `6.18.21-android17-5-g7fcbffcad3e1-ab16353812-4k` and `6.18.21-android17-5-g5489049a8442-ab16881216-4k`, both measured |
| Profile | `pyb110-61821-cve99491-profile.json` / `pyb110-g5489049-cve99491-profile.json` |
| Entry | `shell` domain, uid 2000, `/dev/uhid` |
| Endgame | uid 0 + full caps (`0x1ffffffffff`) + `u:r:shell:s0` + Enforcing |
| KSU | manager APK's `libksud.so late-load` → `kernelsu ... Live` |
| Symbol table | not needed |
| Measured | `TOTAL_SECONDS=1.7` on `g7fcbff`, `TOTAL_SECONDS=1.9` on `g5489049` (fresh boot, SukiSU Ultra) |

## Why it works where the raw finit path does not

`kptr_restrict` is 2 here, and writing the sysctl needs the full capability
set. The agent-style chain runs with `0xe00050000` and gets EPERM. This chain
forges a cred from the static `init_cred` template (uid 0 plus five FULLCAP
sets), installs it as both `cred` and `real_cred`, and then `setcon`s, which
runs `prepare_creds()`/`commit_creds()` and replaces the forged object with a
normal `cred_jar` cred carrying the full set. Every later syscall, including
ksud's, runs with real full capabilities.

## Two device-specific traps

1. **Do not read `task_struct`.** `task_struct` lives in a dedicated slab with
   a hardened-usercopy whitelist that covers only `comm`. The chain's reads go
   through the anchor's uhid `copy_to_user`, so reading `task + real_cred`
   aborts with a usercopy panic. The original flow never reads task memory;
   keep it that way.
2. **EV_ABS stores are defuzzed.** `input_handle_abs_event()` reads the fuzz
   dword at `target + 12`. On `selinux_state` that is `policycap[10..13]`
   (`0x01010101` on this build, all policycaps on), so a `0` store to the
   enforcing byte is filtered out and silently dropped — the uinput chain then
   looks like it "missed". Use an 8-byte EV_SYN zero record instead, or prime
   the slot with a distant value first.

## Usage

```sh
tools/realcred/build.sh
adb push tools/realcred/exp tools/realcred/pyb110-61821-cve99491-profile.json \
         /data/local/tmp/cve99491/profile.json
adb shell 'cd /data/local/tmp/cve99491 && ./exp --mode=real_cred'
```

For `g5489049` push `pyb110-g5489049-cve99491-profile.json` instead. The
loader refuses a profile whose `release` does not match `uname -r`; a
generated profile is reproducible from the OTA image with
`scripts/adapt.py --vmlinux <vmlinux.elf> --btf <btf.bin> --config <config>`
(see `device/pyb110-g5489049/`).

One command does the whole flow and prints elapsed seconds (1.4s on the
reference device; the chain is ~0.75s, ksud late-load ~0.4s).  Every stage
lives in the binary:

1. Before the exploit, `exp` resolves `<manager apk>/lib/arm64/libksud.so`
   and derives the KMI from the profile release, then forks a helper that
   stays uid 2000 and blocks on a pipe.
2. The chain forges the cred, `setcon`s, disarms the outq and keeps the
   permissive window open, then `execv`s itself as `late-load` — same pid,
   same cred, full capabilities.
3. `late-load` runs the manager's ksud late-load and polls
   `/proc/modules` for `kernelsu ... Live`.
4. It wakes the helper, which pipes the vendor HAL repair into
   `libksud.so debug su` and restores `Enforcing`; `late-load` reaps it and
   exits.

`--no-ksu` stops after the uid-0 shell and skips the handoff entirely.

### Manager selection

The manager package comes from the profile (`ksu_manager`), `--manager`, or
`CVE99491_KSU_MANAGER`.  Short names match the plant tool's mapping:
`finasu` `next` `bakasu` `sukisu` `yukisu` `sukisu_nova`, or pass a package
name directly.

Launcher components are a static table (measured on-device for the installed
managers, read out of the release APKs for the other two):

| Package | Launcher |
|---|---|
| `me.weishu.kernelsu` | `.ui.MainActivity` |
| `com.rifsxd.ksunext` | `.ui.MainActivity` |
| `com.resukisu.resukisu` | `org.bakasu.bakasu.ui.MainActivity` |
| `me.yuki.fina` | `me.weishu.kernelsu.ui.MainActivityDefault` |
| `com.sukisu.ultra` | `.ui.<random>ActivityAliasDefaultStatic` |
| `com.sukisu.nova` | `com.sukisu.nova.ui.jtrncdxzsyqActivity` |
| `org.rouyashiki.yukisu` | `org.rouyashiki.yukisu.ui.MainActivity` |

The table is used directly; `cmd package resolve-activity` runs only when two
launch attempts brought up no process, which covers obfuscated component
names that changed between manager releases.

Library discovery mirrors the plant tool:

1. `CVE99491_KSU_LIB` override
2. `lib/arm64/{libksud,libksud_lib,libksud64,libksu}.so`, >= 2 MB
3. any `lib*.so` in `lib/arm64` that carries the ksud `extract-binary`
   string — this is how obfuscated builds are found
4. the same names pulled out of the APK with `unzip -p`

`exp ksud-probe [--manager X]` prints what would be picked without loading
anything.

### Why the repair runs in a pre-forked helper

ksud's `debug su` reaches the driver through the `setresuid` hook. A process
that is already uid 0 does not trip that hook and falls back to a `ksu_driver`
ioctl, which the driver rejects with `EPERM` (`ksuctl failed: Operation not
permitted`). Dropping back to uid 2000 is refused too (OPLUS `root_check`), so
the only reliable source is a process that never left uid 2000: the helper is
forked before the exploit touches anything and woken once the module is Live.

### Why the HAL patch is needed at all

KSU's injected policy drops vendor allows. `hal_audio_default` then cannot
create its sockets or open the `sc-tcm` dma-heap (144 `socket:create` and 15
`chr_file:getattr` denials in the 6.18 field log), `system_server` hangs in
`StartAudioService`, and the device sits on the boot animation. Setting both
HAL domains permissive brings `boot_completed` back to 1. This is a runtime
change and does not survive a reboot.

## Files

| File | Purpose |
|---|---|
| `exp.c` | the chain (modes `real_cred`, `tracefs`, `no-tracefs`) |
| `profile.h` | profile schema and runtime validation |
| `pyb110-61821-cve99491-profile.json` | all symbols, offsets and geometry (`g7fcbff`) |
| `pyb110-g5489049-cve99491-profile.json` | the same for `g5489049` (derived from the OTA image) |
| `build.sh` | static aarch64 build |

`exp` is a static aarch64 ELF. SHA-256 is printed by `build.sh` after each
build.

## License

GPL-2.0-only.
