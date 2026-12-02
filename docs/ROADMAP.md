<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# uProot Public Roadmap

Focused engineering milestones for `uProot` (`MPL-2.0`, freestanding `src/` core with zero `libc`/runtime dependencies).

## Current Foundation
- Tier-2 cBPF primary engine (`Linux 3.5–6.12+`) + optional AArch64 `svc #0` W^X fast-path (`0` NEON/FP instructions, `--no-fast-svc` fallback).
- Userspace OverlayFS (`--upper` & `--ephemeral`), `.uphl_store` shared-inode hardlinks, `/sdcard` `noexec` W^X ELF/`dlopen` execution, virtual `/proc`/`/sys`/cgroups, `AF_NETLINK`/`SIOCGIF*`/`SCM_CREDENTIALS`, and `glibc 2.36–2.44` / `musl` compatibility.
- One-command installer (`install.sh`), `uproot-distro` launcher, and `PRoot`-style CLI Phase 0–1 ergonomics (`-i`, `-k` UTS, `--kill-on-exit`, `-H`).

## Upcoming Milestones
1. **High-FD Band & Multi-Layer OverlayFS:** Dynamic FD relocation above standard `rlimit` bounds, multi-layer lowerdir stacking, and `--diff` export from ephemeral overlays.
2. **CLI Parity Phase 2+:** High-count bind mounts (`>32`), `-R`/`-S` presets, host relocation (`-r /`), and `termux-chroot` parity.
3. **Sandboxing & Virtual Namespaces:** Virtual `CLONE_NEWUSER` + stacked seccomp `SIGSYS` chaining (enabling Chromium/Firefox sandboxes without `--no-sandbox`) alongside standalone `ulexec-broker` / `ulexec-jail`.
4. **Broad Distro & Hardware Verification:**
   - Complete physical device verification across **`Android <= 12` (`Linux 3.5–4.9` & native 32-bit `armv7l`)**, **`Android 15–16` (`16 KB` kernel pages)**, **`ARMv9` BTI hardware**, and **`48-bit` user VA ARM64 kernels** (see [Tested Environments](TESTED.md)).
   - RPM / Fedora (`dnf` / `rpm`) ecosystem validation.
5. **Portable GPU Acceleration Sidecar:** Host Bionic NDK worker (`GLES`/`EGL` + `Vulkan`/`Zink`) over lock-free `memfd` ringbuffers and zero-copy `dma_heap` / `AHardwareBuffer` while keeping core `src/` freestanding (`~577 KB`).

See [Architecture](ARCHITECTURE.md) for engine internals and [Tested Environments](TESTED.md) for current verification coverage.
