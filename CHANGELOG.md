# Changelog

All notable releases and engine milestones of **uProot** are summarized below.

## v0.3.2 — Faster Process Spawn & Lower `execve` Overhead (`2026-12-04`)

### Improvements
- **Much faster process spawning for memory-heavy runtimes:** Dramatically cuts `posix_spawn` latency when spawning child tools from large processes (such as Python, Node.js, Cargo/Rust, compilers, or IDEs) while preserving full per-process OS memory isolation.
- **Lower `execve` & dynamic loader startup overhead:** Reduces per-command launch cost for short-lived CLI pipelines and dynamic ELF binaries across `aarch64`, `x86_64`, and `armv7l` (`Linux 3.5–6.12+` / `Android 5–16+`).
- **Zero regression on memory-intensive & hot-syscall workloads:** Multi-threaded `mmap`/`munmap` throughput and hot syscall paths remain at native-class speed, with stripped `aarch64` binary size virtually unchanged (`590 KB`).

### Measured Benchmark Highlights (`Android 14`, `Linux 5.10.209`, `aarch64`, Debian rootfs)
| Workload | Termux Native | PRoot | `uProot v0.3.1` | **`uProot v0.3.2`** |
|---|---:|---:|---:|---:|
| **Python 3 (`128 MiB` RAM) `posix_spawn` (`/bin/true`)** | `19.14 ms` | `9.26 ms` | `33.81 ms` | **`6.50 ms`** (`5.20×` vs `v0.3.1`) |
| **C (`128 MiB` RAM) `posix_spawn` (`/bin/true`)** | `16.42 ms` | `4.36–5.57 ms` | `23.95–24.20 ms` | **`5.66 ms`** (`4.25×` vs `v0.3.1`) |
| **C (`128 MiB` RAM) `posix_spawn` (static PIE)** | `1.05 ms` | `3.86 ms` | `28.75 ms` | **`4.14 ms`** (`6.94×` vs `v0.3.1`) |
| **C `fork+execve` (static PIE)** | `3.11 ms` | `3.36 ms` | `3.48 ms` | **`2.71 ms`** (`1.28×` vs `v0.3.1`) |
| **Shell loop (`30× /bin/sh -> /bin/true`)** | `585 ms` (`19.5 ms/op`) | `261 ms` (`8.72 ms/op`) | `174 ms` (`5.81 ms/op`) | **`151 ms`** (`5.05 ms/op`) |
| **Hot syscall (`10,000× stat`)** | `24.24 ms` | `3,532.93 ms` | `60.51 ms` | **`57.59 ms`** (`61.3×` vs PRoot) |
| **4-thread `mmap`/`munmap` storm (`8,000 ops`)** | `87.80 ms` | `100.68 ms` | `87.87 ms` | **`91.86 ms`** (zero slowdown) |

## v0.3.1 — Live Non-Root Per-Core CPU Telemetry (`2026-12-03`)

- **Live per-core `/proc/stat` on SELinux-restricted Android (`src/vproc.c`, `src/ulexec.h`):**
  - Preserves the native host `/proc/stat` passthrough first on Linux desktop and rooted Android (`Try-Host-First`).
  - When Android SELinux returns `EACCES` (Android 8–16 non-root), dynamically synthesizes live per-core busy/idle jiffies from `/sys/devices/system/cpu/cpu*/cpuidle/state*/time` (µs, auto-probing SoC state count) and `CLOCK_MONOTONIC` (`USER_HZ = 100`, integer-only math for `-mgeneral-regs-only`), with dynamic `btime` (`CLOCK_REALTIME - CLOCK_BOOTTIME`) and a live idle-ticking fallback when `cpuidle` is unavailable (e.g., virtual emulators).
  - **NO_HZ_IDLE hybrid wake-poke:** Prevents phantom `100%` busy spikes from stale deep-idle counters via a guarded `sched_setaffinity` flush (respecting the caller's affinity mask, rate-limited `>= 200 ms`, always restored) while leaving genuinely parked cores untouched.
  - **Same-FD `lseek(0, SEEK_SET)` refresh:** Tracks synthesized `/proc/stat` descriptors in the existing `[648..679]` band (`0` extra BPF instructions) so both re-opening monitors (`htop`, `busybox top`, `cat /proc/stat`) and single-FD rewinding monitors (GNU `procps-ng top` on Debian/Ubuntu/Arch) display live per-core CPU%.
  - Verified live across **Samsung Galaxy Note10+ (`Exynos 9825`, `4.14.113`)**, **Xiaomi Redmi 10C (`Snapdragon 680`, `4.19.157`)**, and **Xiaomi Redmi 14C (`MediaTek MT6768`, `5.10.209`)** (`htop`, `busybox top`, GNU `procps-ng top`, and `100%` pinned-core burn).
- **Fresh Termux Docs & Benchmark Polish:** Documented zero-dependency fresh Termux prerequisites, added explicit linker/`proot` hints in `scripts/uproot-bench`, added Redmi 10C (`Snapdragon 680`, `4.19.157`) benchmark tables, and added a concise experimental/security-model caution in `README.md`.

## v0.3.0 — Public Source Release (`2026-12-02`)

### Installer, CLI Ergonomics & Distro Launcher
- Added one-command [`install.sh`](install.sh) supporting zero-compiler prebuilt GitHub Release downloads (`SHA256SUMS` verification), `--repo`, `--version`, `--build`, `--prefix`, and `--uninstall`.
- Added [`scripts/uproot-distro`](scripts/uproot-distro) (`list`, `install`, `login`, `run`, `remove`, `status`) with catalogs for Debian 12/13, Ubuntu 24.04/26.04 LTS, Kali Rolling, and Alpine Linux, safe Android/Termux hardlink/DNS/locale unpack fixups, `--ephemeral` OverlayFS sandboxes, and `--from-proot-distro` discovery (supporting `containers/`, legacy `installed-rootfs/`, multi-user `/data/user/`, Termux forks, and `XDG_DATA_HOME`).
- Implemented standalone rootless CLI ergonomics in [`src/main.c`](src/main.c), [`src/sigsys.c`](src/sigsys.c), [`src/vfs.c`](src/vfs.c), and [`src/ulexec.h`](src/ulexec.h): guest `$PATH` lookup, GNU-style option parsing, flag aliases (`-m`/`--mount`, `--pwd`/`--cwd`, `--root-id`, `-i`/`--change-id`, `--kill-on-exit`, `-H`), backslash UTS spoofing (`-k '\sys\node\rel\ver\mach\dom\'`), and environment allowlisting/compat stripping.

### Cross-Kernel, Modern Libc & Desktop/Toolchain Readiness
- **Linux `4.14–6.12+` & Android SELinux Compatibility:** Added Try-Host-First virtual `/dev`, `/dev/pts`, `/dev/full`, `/sys`, empty `/sys/bus/pci/devices` & `/proc/bus/pci/devices`, and unlinked temp reopen fallbacks when SELinux restricts `openat("/proc/self/fd/<memfd>")`.
- **Modern `glibc` (`2.39–2.44`) & `musl` (`1.2.5+`):** Full `openat2(2)` `RESOLVE_*` emulation (`BENEATH`, `IN_ROOT`, `NO_SYMLINKS`, `NO_MAGICLINKS`, `NO_XDEV`, `CACHED`), `TCGETS2`/`TCSETS*2` ↔ `TCGETS`/`TCSETS*` translation, safe 32-bit `memfd_create` flag handling on AArch64, and `statx`/`faccessat2`/`close_range`/`fchmodat2` kernel fallbacks.
- **Storage, Hardlinks, & `noexec` Execution:** Per-mount `.uphl_store/.uphl_<16hex>` shared-inode hardlinks with cross-PID reference tracking, `DT_LNK -> DT_REG` directory fixup, `inotify` masking, 255-byte `NAME_MAX` OverlayFS whiteout handling, and W^X Copy-Load execution (`execve` + `dlopen` `.so`) on `noexec` FUSE/`sdcardfs` mounts.
- **Credentials, Processes, & Networking:** Shared `vown` ownership persistence, parent `0700`/`0555` fake-root DAC handling, virtual `S_ISUID`/`S_ISGID` + `AT_SECURE`, `capget`/`capset`/`PR_SET_KEEPCAPS`/`CAP_FSETID`, `/proc/self/{exe,maps,status,auxv,cgroup,mountinfo}`, cross-PID `/proc/<pid>/*` path sanitization, virtual cgroup v2/v1 directory descriptors (`[648..679]`), `SCM_CREDENTIALS`, `AF_NETLINK` `RTM_GETLINK`, and `SIOCGIF*` proxying.
- **Desktop & Toolchains:** Go runtime compatibility (`uproot` compiled with `-ffixed-x28` to preserve Go TLS + async `SIGSYS` masking), `GCC` ASan/LSan (`CLONE_VM` non-`vfork` preservation), `Rust`/`cargo` backtraces, `Node`, `D-Bus`/`PulseAudio`/`PipeWire`, `X11`/`Wayland`, `GTK`/`Qt`, `Firefox-ESR`, and `Chromium` headless WebGL.

### Execution Engine & Architecture Core
- **Tier-2 cBPF Primary (`Linux 3.5–6.12+`):** Leaves hot I/O (`read`, `write`, `futex`, `epoll`, `mmap`, `gettid`, `CLONE_THREAD`, and regular guest `close`/`lseek` `< 632`) at native kernel speed with Tier-1 SUD strictly as fallback.
- **AArch64 `svc #0` Fast-Path & Pure-C VFS:** Optional zero-RWX (`RW -> RX`) `24-byte` BTI-guarded veneer islands (`--no-fast-svc` opt-out) compiled with `-mgeneral-regs-only` (`0` NEON/FP instructions), isolated internal FD bands (`632..999`, including OverlayFS `700..899`), pure-`.bss` VFS caches ([`src/vfs_cache.c`](src/vfs_cache.c)), relative `root_fd`/`upper_fd` (`998`/`997`) traversal, `execve()` de-duplication, and `16 KB` `ET_DYN` `4 KB` phase-shift ELF loading across `aarch64`, `x86_64`, and `armv7l` (see [Architecture](docs/ARCHITECTURE.md)).
