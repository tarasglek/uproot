# Changelog

All notable releases and engine milestones of **uProot** are summarized below.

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
