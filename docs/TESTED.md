<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# Tested Environments

Factual record of Android/Linux hosts and guest distributions verified with `uProot`, what workloads were tested on each, and known platform limits.

---

## 1. Tested Hosts

| Host | Arch / VA | Kernel (`uname -a` / release) | What Was Tested |
|---|---|---|---|
| **Samsung Galaxy Note10+** (`SM-N975F`, Exynos 9825, 12 GB RAM, Android 12 / SDK 31, non-root Termux) | `aarch64` / 39-bit VA (`4 KB` pages) | `Linux localhost 4.14.113-24230781 #1 SMP PREEMPT Mon May 9 19:41:47 KST 2022 aarch64 Android` | Core VFS, OverlayFS `--upper`, PTY/`TCGETS2`, `openat2`, `/proc` & cgroups, signal recovery, sockets/DNS, `PRoot` CLI flags, `uproot-distro` (`--ephemeral`, `--from-proot-distro`), & 10 distro variants |
| **Xiaomi Redmi 10C** (Qualcomm Snapdragon 680, non-root Termux) | `aarch64` (`4 KB` pages) | `Linux localhost 4.19.157-perf-gc9801239f692 #1 SMP PREEMPT Mon Jun 27 19:46:34 WIB 2022 aarch64 Android` | Prebuilt `install.sh`, Alpine minirootfs boot, OverlayFS `--upper`, AArch64 `svc #0` fast-path & `--no-fast-svc`, & full `uproot-bench` (`--with-proot` + `--syscall`) |
| **Xiaomi Redmi 14C** (`2409BRN2CY`, MediaTek `mt6768`, 6× Cortex-A55 + 2× Cortex-A75, ~5.6 GiB RAM, Android 14 / SDK 34, non-root Termux) | `aarch64` / 39-bit VA (`4 KB` pages) | `Linux localhost 5.10.209-android12-9-00016-g7c6bbcca33e1-ab12029497 #1 SMP PREEMPT Fri Jun 28 13:58:53 UTC 2024 aarch64 Android` | Full POSIX/VFS/signals/net behavior, OverlayFS `--upper`, `/sdcard` `noexec` ELF/`dlopen`, `GCC`/`Rust`/`Go`/`Node`, X11/Wayland desktops & browsers, `install.sh` + `uproot-distro` (`proot-distro 5.10.3` Debian 12), & rootless OCI containers |
| **GitHub Actions CI (`ubuntu-latest` / `ubuntu-26.04`)** | `x86_64` (`4 KB` pages) | Linux `6.x` | Clean 3-arch builds (`x86_64`, `armv7l`, `aarch64`), `aarch64` NEON/`x28`/frame invariants, and native `x86_64` runtime checks |

---

## 2. Tested Guest Distributions

### Deep Workload Verification

| Distribution | Libc / Userland | What Was Tested |
|---|---|---|
| **Debian 12 (Bookworm)** | `glibc 2.36` | `apt-get` (`_apt` user drop), `dpkg-deb`, `tar`, `curl` TLS, `useradd`/`groupadd`/`su`, POSIX VFS/hardlinks/DAC/`SUID`, signals/timers, `UNIX`/`TCP`/`Netlink`/DNS, `GCC 12` (+ ASan/LSan), `Go`, `Rust`/`cargo` backtraces, `Node 18`/`npm`, `D-Bus`/`PulseAudio`/`PipeWire`, `Openbox`/`XFCE4`/`LXQt`/`Xtigervnc`/`Weston`, `GTK3`/`GTK4`/`Qt5`/`Tkinter`/`SDL2`, `Firefox-ESR`, `Chromium` headless WebGL, & `uproot-distro` (`--from-proot-distro` / `--ephemeral`) |
| **Debian 13 (Trixie)** | `glibc 2.41` | Core VFS/credentials/signals/PTY, `apt`, OverlayFS `--upper` (`groupadd`, 255-byte filenames), `tar` `0555`, `/proc/<pid>/maps`, & `uproot-distro --from-proot-distro --ephemeral` |
| **Ubuntu 26.04.1 LTS (Resolute)** | `glibc 2.43` + Rust `uutils` | Core VFS/credentials/PTY (`TCGETS2`/`ttyname`), `openat2` + GNU `tar` `0555`, `dpkg-deb -b`, `curl` TLSv1.3, `ld.so` / `memfd` exec, & `/proc/<pid>/maps` |
| **Kali Linux Rolling (`2026.3`)** | `glibc 2.43` | Core `fd`/`/proc`/signals/PTY (`TCGETS2` & `ttyname`), `openat2` + `tar`, `nmap`, `gobuster`, & `sqlmap` smoke checks |
| **Alpine Linux (`3.21.10` / `3.24.4`)** | `musl 1.2.5` / `1.2.6` | Shell, `apk`, OverlayFS `--upper`, AArch64 fast-path & `--no-fast-svc` fallback, static `Go`, `PRoot` CLI flags, & `uproot-distro install` / `--ephemeral` non-root runs |

### Boot & Smoke Verification

| Distribution | Libc | What Was Tested |
|---|---|---|
| **Devuan 6 (Excalibur)** | `glibc 2.41` | Boot, shell, PTY/`openat2`/OverlayFS/cgroups & cross-PID `/proc` checks on `4.14.113` |
| **Ubuntu 24.04.5 LTS (Noble)** | `glibc 2.39` | Boot, DNS, `apt-get`, toolchain, and `ldconfig` wrapper execution on `4.14.113` |
| **Void Linux** | `glibc 2.39 -> 2.41` | Boot and live in-guest `glibc` package upgrade on `4.14.113` |
| **openSUSE Tumbleweed** | `glibc 2.44` | Boot and basic command execution on `glibc 2.44` (`4.14.113`) |
| **Arch Linux ARM** | `glibc 2.43` | Boot, `pacman 7` sync with `alpm` UID switch on `4.14.113` (with `DisableSandboxFilesystem` on Linux `< 5.13`) |

---

## 3. Known Limitations & Hardware Gaps

### Kernel & Android Host Constraints
- **39-bit user VA (both tested ARM64 phones: `4.14.113` and `5.10.209`):** `GCC 14` `libasan8` (Debian 13) hardcodes a 48-bit shadow address (`0x500000000000`) and fails with `ENOMEM` on 39-bit VA kernels. `GCC 12` ASan (Debian 12) runs fine on both 39-bit phones; `GCC 14` ASan requires a `>= 48-bit` user VA kernel.
- **Linux `< 5.13` (no Landlock LSM):** Arch `pacman 7` filesystem sandboxing requires Landlock; set `DisableSandboxFilesystem` in `/etc/pacman.conf` on pre-5.13 kernels (`alpm` UID switch still works).
- **Android 14 vs Android 12 SELinux policies:** Android 14 restricts direct `/dev` and `/sys/bus/pci/devices` access (handled via virtual fallbacks); Android 12 (`4.14`) restricts `openat("/proc/self/fd/<memfd>")` (handled via unlinked temp reopen).
- **Termux rootfs unpacking:** Android blocks `link()` (`EACCES`) and Termux defaults to `umask 0077`. Extracting raw LXC tarballs with plain `tar` can fail on hardlinks or leave `/` `0700`; `uproot-distro install` handles this automatically.
- **Unprivileged Android limits:** Real host `CAP_SYS_ADMIN` / `CAP_NET_RAW` syscalls (`mount`, real `chroot`, raw sockets, unprivileged user namespaces) remain blocked by the Android kernel.

### Not Yet Hardware-Verified
- **Android <= 11 (`Linux 3.5–4.9`) & native 32-bit `armv7l` devices**
- **Android 15–16 (`16 KB` kernel page size)**
- **ARMv9 BTI hardware & `48-bit` VA ARM64 Android kernels**
- **RPM / Fedora (`dnf` / `rpm`)**
