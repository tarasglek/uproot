# uProot

Standalone, zero-`ptrace`, zero-`libc` userspace `chroot` and syscall virtualization runtime for Android/Termux and unprivileged Linux environments.

> **Status:** Active development — public source release coming soon.

## Overview

- **Zero `ptrace`:** In-process syscall virtualization via Tier-2 cBPF + `SIGSYS` with an AArch64 `svc #0` fast-path.
- **Freestanding static binary:** Zero runtime dependencies (`-nostdlib -ffreestanding`), supporting `aarch64`, `x86_64`, and `armv7l`.
- **Broad compatibility:** Android 6–16 (`Linux 3.5 – 6.12+`, `4 KB` & `16 KB` pages) and unprivileged desktop/server Linux.
- **Multi-distro ready:** Verified across Debian, Ubuntu, Alpine, Arch Linux, Void Linux, and openSUSE Tumbleweed.
- **Userspace OverlayFS:** Stateless writable `--upper` layer over read-only rootfs.

## License

[Mozilla Public License 2.0](LICENSE) (MPL-2.0).
