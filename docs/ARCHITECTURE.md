<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# uProot Architecture

**Release:** `v0.3.2` (`ABI v3`, `ulexec_config_t = 19,036 B`)  
**License:** Mozilla Public License 2.0 ([`LICENSE`](../LICENSE))  
**Scope:** Standalone freestanding userspace syscall & rootfs virtualization runtime ([`src/`](../src/Makefile)).

---

## 1. Design Principles & Clean-Room Boundary

`uProot` delivers fast, rootless Linux container and rootfs execution on Android (Termux) and unprivileged Linux hosts **without external `ptrace` tracers, IPC daemons, Python, or `libc` dependencies**.

- **Single freestanding binary:** Compiles to a zero-dependency static ELF (`~577 KB` stripped on `aarch64`, `~640 KB` on `armv7l` and `x86_64`).
- **Broad kernel & page-size span:** Designed for **Linux `3.5+` through `6.12+`** across **`4 KB` and `16 KB` kernel pages** (see [Tested Environments](TESTED.md) for hardware status).
- **Clean-room MPL-2.0 implementation:** Every interception, VFS/OverlayFS, ELF loader, and `svc #0` fast-path module in `src/` is written clean-room from scratch under MPL-2.0 with zero GPL-3.0 code borrowed from external runtimes.

---

## 2. Memory Isolation & Execution Model

```text
  Guest Process Space                     uProot Runtime Space
  ───────────────────                     ────────────────────
  0x00400000 / PIE ET_DYN  ──syscall──▶  [Tier-2 cBPF filter / svc_fast_bridge]
  Guest heap / stack / mmap                     │
                                                ▼
  Guest text (libc .text   <──24B BTI──  0x6e00000000 (.text/.rodata/.data/.bss)
   on aarch64 uses ±120MiB   veneer       ├── sigsys.c / vfs.c / vproc.c / vnet.c
   RW→RX veneer islands)                  └── elf_loader.c / vshm.c / svc_patch.c
                                                │
                                                ▼
                                         0x6f00000000 (.trampoline, whitelisted)
                                          └── raw_syscall / raw_clone_trampoline
```

### High-VA Segment Isolation (`link*.ld`)
- **64-bit (`aarch64`, `x86_64`):** Runtime `.text`, `.rodata`, `.data`, and `.bss` reside at `0x6e00000000`; `.trampoline` resides separately at `0x6f00000000`.
- **32-bit (`armv7l`):** Equivalent isolated mapping inside 3 GB user space (`0x6e000000` and `0x6f000000`).
- **Strict W^X & `16 KB` alignment:** Separate `R-X` (`.text`, `.trampoline`), `R--` (`.rodata`), and `RW-` (`.data`/`.bss`) `PT_LOAD` segments aligned to `0x10000` (`64 KB`, `-Wl,-z,max-page-size=0x10000`), plus a `0x554C4558` (`"ULEX"`) sentinel word in `.data` so legacy `Linux 4.14` `elf_map` never rejects zero-`p_filesz` segments.
- **Compiler ABI guards (`src/Makefile`):** `-nostdlib -ffreestanding -fno-pie -fno-stack-protector -fno-builtin`, plus AArch64 `-mgeneral-regs-only -ffixed-x28` (`0` NEON/FP instructions in `uproot`; preserves guest Go TLS register `x28`), `x86_64` `-mcmodel=large`, and `armv7l` `-marm -mfloat-abi=soft`.

### Primary Tier-2 cBPF + Emergency Tier-1 SUD ([`src/seccomp_bpf.c`](../src/seccomp_bpf.c))
1. **Primary — Tier-2 cBPF (`SECCOMP_SET_MODE_FILTER`, `prctl(PR_SET_SECCOMP)` fallback on `Linux 3.5–3.16`):**
   - Whitelists instructions inside `.trampoline` so `raw_syscall` executes host syscalls directly with zero recursion.
   - Traps only syscalls needed for path, credential, signal, socket, IPC, or `mmap` virtualization, leaving hot native I/O (`read`, `write`, `futex`, `epoll`, `gettid`, `fork`/`CLONE_THREAD` scheduling, regular `mmap`) at native kernel speed.
   - Uses narrow BPF argument filters to trap `rt_sigprocmask` (`SIG_BLOCK`/`SIG_SETMASK`, keeping `SIGSYS` unblocked), `ioctl` (`SIOCGIF*`, `TCGETS2`/`TCSETS*2`), `socket(AF_NETLINK)`, `fcntl(F_DUPFD*)`, `mmap` (AArch64 `PROT_EXEC` patching + `noexec` fallback), and `close`/`lseek` strictly on reserved internal FD bands (`>= 632`).
   - Preserved across `execve()` by the kernel (`_TDOCKER_BPF=1`).
2. **Emergency Fallback — Tier-1 SUD (`PR_SET_SYSCALL_USER_DISPATCH`):** Activated only if seccomp BPF installation fails (`ULEXEC_FLAG_AUTO_SUD`, gated by `g_sud_selector`).

### AArch64 `svc #0` Load-Time Fast-Path ([`src/svc_patch.c`](../src/svc_patch.c), [`src/svc_bridge.S`](../src/svc_bridge.S))
- Enabled by default on `aarch64` (opt out via `--no-fast-svc` or `UPROOT_NO_FAST_SVC=1`).
- **Zero-RWX W^X patching:** Intercepts file-backed `MAP_PRIVATE | PROT_EXEC` `mmap()` calls on non-writable mappings, patches eligible `svc #0` instructions (`getuid`, `geteuid`, `getgid`, `getegid`, `getpid`, `newfstatat`, `statx`, `openat`, `readlinkat`, etc.) while privately writable before transitioning to `RX`, and emits `24`-byte `bti c`-guarded veneers within `±120 MiB` targeting `svc_fast_bridge -> sigsys_dispatch_fast()`.
- **Safety invariants:** Preserves all AArch64 syscall-invariant GPRs, `x18`, `x28`, `NZCV`, and FP/NEON state; excludes Go binaries and unsafe control-flow instructions (`clone`, `vfork`, `rt_sigreturn`, generic `syscall()`); flushes `icache` per patched instruction; caches verified `(vaddr_off, nr)` sites in `shm_dir/.svcpatch_*`; and leaves `SIGSYS` intact as fallback.

### Self-Reexec `execve()` & ELF Loader ([`src/sigsys.c`](../src/sigsys.c), [`src/elf_loader.c`](../src/elf_loader.c))
- **Atomic process reset via self-reexec:** `handle_execve()` resolves guest binaries and `#!` shebangs, passes state via `cfg_fd` (`999`) + `_TDOCKER_*` wire env vars, and invokes `raw_syscall(U_NR_execve, uproot_bin, "--guest-exec", ...)` so the kernel atomically resets `mm_struct`, `brk`, `FD_CLOEXEC`, signal handlers, and sibling threads (`de_thread`).
- **`4 KB`-on-`16 KB` & `noexec` ELF loader:** Loads static and `PT_INTERP` `ET_EXEC`/`ET_DYN` images, applies a `4 KB` `load_bias` phase shift on `16 KB` kernels to isolate `RX` and `RW` (`PT_GNU_RELRO`) onto distinct hardware pages without `RWX`, provides anonymous W^X Copy-Load execution on `noexec` mounts (such as Android `/sdcard`), and builds a 16-byte aligned guest stack with `AT_PLATFORM`, `AT_EXECFN`, `AT_SECURE`, and `AT_MINSIGSTKSZ`.

---

## 3. Codebase Structure (`src/`)

Measured across all `20` files (`44,835` lines total: `11` C sources, `4` assembly files, `1` shared header, `3` linker scripts, `1` Makefile):

| File | Lines | % | Role |
|---|---:|---:|---|
| [`src/vfs.c`](../src/vfs.c) | 11,280 | 25.2% | Path translation, bind mounts (`<= 32`), `.uphl_store` hardlinks, `DT_LNK -> DT_REG`, `inotify` masking, userspace OverlayFS |
| [`src/sigsys.c`](../src/sigsys.c) | 8,863 | 19.8% | Syscall dispatcher (`SIGSYS` & fast bridge), `execve`/`execveat`, DAC/UID/capabilities/`S_ISUID`, `noexec` `mmap`, signals, `clone`/`vfork` |
| [`src/vproc.c`](../src/vproc.c) | 5,835 | 13.0% | Try-Host-First `/dev` & `/sys`, `/proc/{self,<pid>}` virtualization, virtual cgroup v2/v1 dirFDs, temp-file fallbacks |
| [`src/vnet.c`](../src/vnet.c) | 5,502 | 12.3% | Loopback IPv4/IPv6 remap, DNS redirect, `AF_UNIX` >108B shadow sockets, `SCM_CREDENTIALS`, `AF_NETLINK`, `SIOCGIF*` & `TCGETS2` |
| [`src/vshm.c`](../src/vshm.c) | 2,337 | 5.2% | SysV `shm*`/`sem*` emulation over unlinked/memfd backing files & high-FD (`900..963`) advisory locks |
| [`src/main.c`](../src/main.c) | 2,329 | 5.2% | Standalone CLI (`uproot`), `--pid1` subreaper supervisor, `--guest-exec` bootstrap, env allowlist & compat parsing |
| [`src/ulexec.h`](../src/ulexec.h) | 1,825 | 4.1% | Shared `ulexec_config_t` (`19,036 B`) ABI v3, FD band constants, `aarch64`/`x86_64`/`armv7l` syscall tables |
| [`src/elf_loader.c`](../src/elf_loader.c) | 1,772 | 4.0% | Freestanding ELF + `PT_INTERP` loader, `4 KB`-on-`16 KB` sub-page `load_bias`, `noexec` Copy-Load fallback, `auxv[]` |
| [`src/svc_patch.c`](../src/svc_patch.c) | 1,717 | 3.8% | Clean-room AArch64 W^X (`RW->RX`) `svc #0` patcher, 24-byte `bti c` veneers, `shm_dir` offset cache |
| [`src/seccomp_bpf.c`](../src/seccomp_bpf.c) | 1,011 | 2.3% | Tier-2 cBPF & emergency Tier-1 SUD filter builder, FD-band & arg-level syscall rules |
| [`src/vfs_cache.c`](../src/vfs_cache.c) | 989 | 2.2% | Zero-exec-tax `.bss` mount/CWD/prefix/opaque caches, relative `root_fd`/`upper_fd` resolution, `openat2(RESOLVE_*)` |
| [`src/util.c`](../src/util.c) | 687 | 1.5% | Freestanding strings/atomics, 128-slot scratch pool (`2 MiB` `.bss`), `vown` shared ownership helpers |
| `start*.S`, `svc_bridge.S`, `link*.ld`, `Makefile` | 688 | 1.5% | `.trampoline`, `_start`, `svc_fast_bridge`, 64 KB-aligned W^X linker scripts, 3-arch build rules |

---

## 4. Reserved File Descriptor Bands (`632–999`)

Guest FDs below `632` never pay `close()` or `lseek()` syscall traps; internal runtime descriptors stay isolated in high slots protected across `close()`, `dup*()`, `fcntl(F_DUPFD*)`, and `close_range()`:

| FD Range | Constant | Owner | Purpose |
|---|---|---|---|
| `632..647` | `ULEXEC_INO_FD_BASE..END` | `vfs.c` | Tracked `inotify` instances |
| `648..679` | `ULEXEC_CG_FD_BASE..END` | `vproc.c` | Read-only virtual cgroup v2/v1 directory handles |
| `680..695` | `ULEXEC_NL_FD_BASE..END` | `vnet.c` | Emulated `AF_NETLINK` / `NETLINK_ROUTE` sockets |
| `700..799` | `ULEXEC_OVL_DIR_FD_BASE` | `vfs.c` | OverlayFS tracked host directory FDs |
| `800..899` | `ULEXEC_OVL_MERGED_FD_BASE..END` | `vfs.c` | OverlayFS merged `getdents` snapshot FDs |
| `900..963` | — | `vshm.c` | SysV SHM/semaphore advisory lock FDs |
| `996` | `ULEXEC_EXEC_FD_TARGET` | `sigsys.c` | Direct-FD `execve`/`execveat` staging descriptor |
| `997` | `ULEXEC_UPPER_FD_TARGET` | `vfs_cache.c` | Lazy `O_PATH \| O_DIRECTORY` handle to `--upper` |
| `998` | `ULEXEC_ROOT_FD_TARGET` | `vfs_cache.c` | Lazy `O_PATH \| O_DIRECTORY` handle to guest `rootfs` |
| `999` | `ULEXEC_CFG_FD_TARGET` | `main.c` | ABI v3 `ulexec_config_t` inheritance descriptor |

---

## 5. Subsystems Summary

- **VFS, Path Cache & OverlayFS ([`src/vfs.c`](../src/vfs.c), [`src/vfs_cache.c`](../src/vfs_cache.c)):** Lockless-fast `.bss` CWD, 32-entry mount, prefix, and opaque caches (zero `fstat`/`mmap` startup tax); `root_fd`/`upper_fd` relative traversal bypassing host parent directory + SELinux AVC walks; full `openat2(2)` `RESOLVE_*` flag emulation; per-mount `.uphl_store/.uphl_<16hex>` shared-inode hardlinks with `DT_LNK -> DT_REG` fixup and `inotify` masking; and CoW OverlayFS (`--upper`) with dynamic dir slabs (up to 4,096 open dirs) and 255-byte `NAME_MAX` whiteouts.
- **Credentials, Signals & Scratch Pool ([`src/sigsys.c`](../src/sigsys.c), [`src/util.c`](../src/util.c)):** Cross-process `MAP_SHARED` `.vown.bin` ownership table, temporary `0700`/`0555` parent DAC handling in fake-root (`-0`), virtual `S_ISUID`/`S_ISGID` + `AT_SECURE`, `capget`/`capset`/`PR_SET_KEEPCAPS`, async-signal-safe `128`-slot (`16 KB` each) scratch pool, and `AT_MINSIGSTKSZ` forwarding.
- **Procfs, Sysfs, Devtmpfs & Cgroups ([`src/vproc.c`](../src/vproc.c)):** Try-Host-First resolution with virtual fallbacks for `/dev`, `/dev/pts`, `/dev/full`, `/sys`, empty PCI views, `/proc/self/{exe,maps,status,auxv,cgroup,mountinfo}`, cross-PID `/proc/<pid>/*` sanitization, read-only cgroups (`[648..679]`), and unlinked temp reopen fallbacks on SELinux-restricted kernels.
- **Process Spawn & ELF Loader ([`src/sigsys.c`](../src/sigsys.c), [`src/elf_loader.c`](../src/elf_loader.c)):** Preserves strict per-process OS address-space isolation while providing fast `posix_spawn` handling, streamlined guest `execve` transitions, and cached dynamic-linker startup across `aarch64`, `x86_64`, and `armv7l` (`Linux 3.5–6.12+`).
- **Networking & Terminal I/O ([`src/vnet.c`](../src/vnet.c)):** Loopback IPv4/IPv6 remapping, DNS redirect, `AF_UNIX` >108B shadow sockets, `SCM_CREDENTIALS` virtual UID/GID rewriting, `AF_NETLINK` `RTM_GETLINK` synthesis (`[680..695]`), `SIOCGIF*` ioctl proxying, and `TCGETS2`/`TCSETS*2` ↔ `TCGETS`/`TCSETS*` translation.

---

## 6. Measured Runtime Characteristics

Measured on `Linux 5.10.209` (`aarch64`, pinned Cortex-A75 @ 2.0 GHz, Alpine rootfs & Debian 12 workloads):

### Baseline Overhead vs. Traditional `ptrace`
| Workload (Alpine rootfs) | Traditional `ptrace` | `uProot` (no overlay) | `uProot --upper` (OverlayFS) |
|---|---:|---:|---:|
| `16,384 stat` | `5,167.9 ms` | **`436.2 ms`** (`11.8×`) | **`482.0 ms`** (`10.7×`) |
| `16,384 open/close` | `5,780.3 ms` | **`448.6 ms`** (`12.9×`) | **`772.2 ms`** (`7.5×`) |
| `128 fork/exec/wait` | `918.7 ms` | **`442.0 ms`** (`2.08×`) | **`518.1 ms`** (`1.77×`) |

### `v0.3.0` Fast-Path & Relative `root_fd` Gains (`FAST_SVC` + `.bss` Cache + FD Relocation)
| Workload | Mode | `--no-fast-svc` (`SIGSYS`) | `FAST_SVC` + `root_fd` | Notes |
|---|---|---:|---:|---|
| `GETUID_100K` | `--upper` | `375.76 ms` | **`3.69 ms`** | **101.8×** (`svc #0` veneer) |
| `GETCWD_16K` | `--upper` | `61.26 ms` | **`1.25 ms`** | **49.0×** (`.bss` CWD cache + veneer) |
| `GETPID_100K` | `--upper` | `461.75 ms` | **`86.60 ms`** | **5.33×** |
| `STAT_16K` | no overlay | `—` | **`91.16 ms`** | `5.56 µs/op` (`1.52×` over raw veneer) |
| `OPENCLOSE_16K` | `--upper` | `257.84 ms` | **`150.54 ms`** | **4.92×** vs initial OverlayFS baseline (1.71 GHz) |
| `STAT_16K_DEEP8` | `--upper` | `321.19 ms` | **`243.88 ms`** | **6.90×** vs initial OverlayFS baseline (1.71 GHz) |
| Debian `update-ca-certificates --fresh` | `--upper` | `4,117.4 ms` | **`4,116.0 ms`** | `1.36×` vs initial baseline, byte-identical output |

### `v0.3.2` Process Spawn & Hot-Path Comparison (`Android 14`, `Linux 5.10.209`, `aarch64`, Debian)
| Workload | Termux Native | PRoot | `uProot v0.3.1` | **`uProot v0.3.2`** |
|---|---:|---:|---:|---:|
| **Python 3 (`128 MiB`) `posix_spawn` (`/bin/true`)** | `19.14 ms` | `9.26 ms` | `33.81 ms` | **`6.50 ms`** (`5.20×` vs `v0.3.1`) |
| **C (`128 MiB`) `posix_spawn` (`/bin/true`)** | `16.42 ms` | `4.36–5.57 ms` | `23.95–24.20 ms` | **`5.66 ms`** (`4.25×` vs `v0.3.1`) |
| **C (`128 MiB`) `posix_spawn` (static PIE)** | `1.05 ms` | `3.86 ms` | `28.75 ms` | **`4.14 ms`** (`6.94×` vs `v0.3.1`) |
| **C `fork+execve` (static PIE)** | `3.11 ms` | `3.36 ms` | `3.48 ms` | **`2.71 ms`** (`1.28×` vs `v0.3.1`) |
| **Shell loop (`30× /bin/sh -> /bin/true`)** | `585 ms` | `261 ms` | `174 ms` | **`151 ms`** (`1.73×` vs PRoot) |
| **Hot syscall (`10,000× stat`)** | `24.24 ms` | `3,532.93 ms` | `60.51 ms` | **`57.59 ms`** (`61.3×` vs PRoot) |
| **4-thread `mmap`/`munmap` storm (`8,000 ops`)** | `87.80 ms` | `100.68 ms` | `87.87 ms` | **`91.86 ms`** (no regression) |

See [`CHANGELOG.md`](../CHANGELOG.md) for release notes, [Tested Environments](TESTED.md) for device & workload matrices, [Roadmap](ROADMAP.md) for upcoming milestones, and [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) for automated 3-arch build & smoke checks.
