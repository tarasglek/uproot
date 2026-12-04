/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "ulexec.h"

/* Weak definition in .bss: cleanly defers to util.c if util.c defines g_state,
 * or supplies the single storage definition if util.c does not. */
__attribute__((weak)) ulexec_state_t g_state;
__attribute__((weak)) int            g_init_pid;

#define U_AT_PAGESZ              6ULL
#define U_AT_HWCAP               16ULL
#define U_AT_HWCAP2              26ULL
#define U_AT_SYSINFO_EHDR        33ULL
#define U_AT_MINSIGSTKSZ         51ULL
#define U_PR_SET_CHILD_SUBREAPER 36L
#define U_TCGETS                 0x5401UL
#define U_TIOCSCTTY              0x540EUL

#define U_SIGHUP                 1
#define U_SIGINT                 2
#define U_SIGQUIT                3
#define U_SIGKILL                9
#define U_SIGUSR1                10
#define U_SIGUSR2                12
#define U_SIGTERM                15
#define U_SIGCHLD                17
#define U_SIGWINCH               28
#define U_SA_SIGINFO             0x00000004UL
#define U_SA_RESTORER            0x04000000UL
#define U_SI_KERNEL              0x80
#define U_WNOHANG                1L

#if defined(__arm__)
#define U_MAIN_SI_PID_OFFSET     12U
typedef struct {
    void    (*sa_handler_fn)(int, void *, void *);
    uint32_t  sa_flags;
    void    (*sa_restorer)(void);
    uint32_t  sa_mask_lo;
    uint32_t  sa_mask_hi;
} u_main_sigaction_t;
#else
#define U_MAIN_SI_PID_OFFSET     16U
typedef struct {
    void    (*sa_handler_fn)(int, void *, void *);
    uint64_t  sa_flags;
    void    (*sa_restorer)(void);
    uint64_t  sa_mask;
} u_main_sigaction_t;
#endif

static volatile long g_reaper_child_pid = 0;
static char g_uproot_cleanup_dir[512];
static int  g_uproot_standalone   = 0;
static int  g_uproot_want_pid1    = 0;
static int  g_uproot_kill_on_exit = 0;
static char s_uts_nodename_buf[ULEXEC_MAX_UTS];
static char s_resolved_cmd_vpath[ULEXEC_MAX_PATH];

static long uproot_read_proc_ppid(long pid) {
    char pbuf[48];
    u_memcpy(pbuf, "/proc/", 6U);
    u_fmt_int((int)pid, pbuf + 6, sizeof(pbuf) - 12U);
    size_t plen = u_strlen(pbuf);
    if (plen + 6U > sizeof(pbuf)) {
        return -1;
    }
    u_memcpy(pbuf + plen, "/stat", 6U);
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)pbuf,
                          U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        return -1;
    }
    char sbuf[512];
    long n = raw_syscall(U_NR_read, fd, (long)(uintptr_t)sbuf,
                         (long)(sizeof(sbuf) - 1U), 0, 0, 0);
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    if (n <= 0) {
        return -1;
    }
    sbuf[n] = '\0';
    /* Comm field may contain spaces or ')': locate the LAST ')'. */
    long rp = -1;
    for (long k = n - 1; k >= 0; k--) {
        if (sbuf[k] == ')') {
            rp = k;
            break;
        }
    }
    if (rp < 0 || rp + 4 >= n) {
        return -1;
    }
    /* Format after ')': " <state> <ppid> ..." */
    const char *q = sbuf + rp + 1;
    while (*q == ' ') q++;
    if (*q == '\0') return -1;
    q++; /* skip state char */
    while (*q == ' ') q++;
    if (*q < '0' || *q > '9') {
        return -1;
    }
    long ppid = 0;
    while (*q >= '0' && *q <= '9') {
        ppid = ppid * 10L + (long)(*q - '0');
        q++;
    }
    return ppid;
}

/* Safely terminate all orphaned guest descendants reparented to this subreaper
 * without ever signalling the host process group (never kills Termux shell). */
static void uproot_kill_subreaper_descendants(long sup_pid) {
    if (sup_pid <= 1) {
        return;
    }
    for (int pass = 0; pass < 8; pass++) {
        int killed = 0;
        long dfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)"/proc",
                               U_O_RDONLY | U_O_DIRECTORY | U_O_CLOEXEC, 0, 0, 0);
        if (dfd < 0) {
            break;
        }
        char dbuf[2048];
        for (;;) {
            long nread = raw_syscall(U_NR_getdents64, dfd, (long)(uintptr_t)dbuf,
                                     (long)sizeof(dbuf), 0, 0, 0);
            if (nread <= 0) {
                break;
            }
            long pos = 0;
            while (pos + 19 < nread) {
                uint16_t reclen = 0;
                u_memcpy(&reclen, dbuf + pos + 16, sizeof(reclen));
                if (reclen < 20 || pos + reclen > nread) {
                    break;
                }
                const char *dname = dbuf + pos + 19;
                pos += reclen;
                if (dname[0] < '1' || dname[0] > '9') {
                    continue;
                }
                long pid = 0;
                int all_digits = 1;
                for (const char *c = dname; *c != '\0'; c++) {
                    if (*c < '0' || *c > '9') {
                        all_digits = 0;
                        break;
                    }
                    pid = pid * 10L + (long)(*c - '0');
                }
                if (!all_digits || pid <= 1 || pid == sup_pid) {
                    continue;
                }
                if (uproot_read_proc_ppid(pid) == sup_pid) {
                    if (raw_syscall(U_NR_kill, pid, U_SIGKILL, 0, 0, 0, 0) == 0) {
                        killed++;
                    }
                }
            }
        }
        raw_syscall(U_NR_close, dfd, 0, 0, 0, 0, 0);
        for (;;) {
            int zst = 0;
            long zp = raw_syscall(U_NR_wait4, -1, (long)(uintptr_t)&zst, U_WNOHANG, 0, 0, 0);
            if (zp <= 0) {
                break;
            }
        }
        if (killed == 0) {
            break;
        }
        long ts[2] = { 0L, 5000000L }; /* 5 ms for reparenting of grandchildren */
        raw_syscall(U_NR_nanosleep, (long)(uintptr_t)ts, 0, 0, 0, 0, 0);
    }
}

static void uproot_rm_tree(const char *path, int depth) {
    if (!path || path[0] != '/' || depth > 5) {
        return;
    }
    long dfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                           U_O_RDONLY | U_O_DIRECTORY | U_O_NOFOLLOW | U_O_CLOEXEC,
                           0, 0, 0);
    if (dfd >= 0) {
        char dbuf[2048];
        for (;;) {
            long nread = raw_syscall(U_NR_getdents64, dfd, (long)(uintptr_t)dbuf,
                                     (long)sizeof(dbuf), 0, 0, 0);
            if (nread <= 0) {
                break;
            }
            long pos = 0;
            while (pos + 19 < nread) {
                uint16_t reclen = 0;
                u_memcpy(&reclen, dbuf + pos + 16, sizeof(reclen));
                if (reclen < 20 || pos + reclen > nread) {
                    break;
                }
                const char *dname = dbuf + pos + 19;
                pos += reclen;
                if (u_strcmp(dname, ".") == 0 || u_strcmp(dname, "..") == 0) {
                    continue;
                }
                long ur = raw_syscall(U_NR_unlinkat, dfd, (long)(uintptr_t)dname, 0, 0, 0, 0);
                if (ur == -U_EISDIR || ur == -U_EPERM) {
                    char sub[600];
                    size_t plen = u_strlen(path);
                    size_t nlen = u_strlen(dname);
                    if (plen + 1U + nlen + 1U <= sizeof(sub)) {
                        u_memcpy(sub, path, plen);
                        sub[plen] = '/';
                        u_memcpy(sub + plen + 1U, dname, nlen);
                        sub[plen + 1U + nlen] = '\0';
                        uproot_rm_tree(sub, depth + 1);
                    }
                }
            }
        }
        raw_syscall(U_NR_close, dfd, 0, 0, 0, 0, 0);
    }
    raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)path,
                (long)U_AT_REMOVEDIR, 0, 0, 0);
}

static void reaper_sig_handler(int sig, void *info, void *uctx) {
    (void)uctx;
    long child = g_reaper_child_pid;
    if (child <= 0) {
        return;
    }
    if (info != NULL) {
        const uint8_t *si = (const uint8_t *)info;
        int32_t si_code = 0;
        u_memcpy(&si_code, si + 8, sizeof(si_code));
        if (si_code == U_SI_KERNEL) {
            /* Kernel/TTY foreground process-group delivery already reached child. */
            return;
        }
        if (si_code <= 0) {
            int32_t si_pid = 0;
            u_memcpy(&si_pid, si + U_MAIN_SI_PID_OFFSET, sizeof(si_pid));
            if ((long)si_pid == child) {
                /* Signal originated from child's own pgrp broadcast; don't echo back. */
                return;
            }
        }
    }
    raw_syscall(U_NR_kill, child, (long)sig, 0, 0, 0, 0);
}

static void reaper_set_action(int sig, void (*handler)(int, void *, void *), unsigned long flags) {
    u_main_sigaction_t ksa;
    u_memset(&ksa, 0, sizeof(ksa));
    ksa.sa_handler_fn = handler;
#if defined(__aarch64__)
    ksa.sa_flags      = (uint64_t)flags;
    ksa.sa_restorer   = NULL;
#else
    if (handler != NULL && (uintptr_t)handler != 1U) {
        flags |= U_SA_RESTORER;
        ksa.sa_restorer = ulexec_sigreturn_restorer;
    }
#if defined(__arm__)
    ksa.sa_flags      = (uint32_t)flags;
#else
    ksa.sa_flags      = (uint64_t)flags;
#endif
#endif
    raw_syscall(U_NR_rt_sigaction, (long)sig, (long)(uintptr_t)&ksa, 0, 8, 0, 0);
}

/* Fork a tiny freestanding subreaper supervisor before loading the guest ELF.
 * Returns 0 in the guest child (or if fork fails gracefully); never returns in supervisor. */
static void run_subreaper_supervisor(void) {
    static const int fwd_sigs[] = {
        U_SIGHUP, U_SIGINT, U_SIGQUIT, U_SIGUSR1, U_SIGUSR2, U_SIGTERM, U_SIGWINCH
    };

    /* Set PR_SET_CHILD_SUBREAPER on the supervisor process (NOT the guest). */
    raw_syscall(U_NR_prctl, U_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0, 0);
    /* Ensure SIGCHLD is SIG_DFL so wait4() can always reap children. */
    reaper_set_action(U_SIGCHLD, NULL, 0UL);

    uint64_t block_mask = 0;
    for (size_t i = 0; i < sizeof(fwd_sigs) / sizeof(fwd_sigs[0]); i++) {
        block_mask |= (1ULL << (unsigned int)(fwd_sigs[i] - 1));
    }
    uint64_t old_mask = 0;
    raw_syscall(U_NR_rt_sigprocmask, 0 /* SIG_BLOCK */,
                (long)(uintptr_t)&block_mask, (long)(uintptr_t)&old_mask, 8, 0, 0);

    long sup_pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
    long child = raw_syscall(U_NR_clone, (long)U_SIGCHLD, 0, 0, 0, 0, 0);
    if (child < 0) {
        /* Fallback: if clone failed (e.g. RLIMIT_NPROC), reset subreaper & run guest directly. */
        raw_syscall(U_NR_prctl, U_PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0, 0);
        raw_syscall(U_NR_rt_sigprocmask, 2 /* SIG_SETMASK */,
                    (long)(uintptr_t)&old_mask, 0, 8, 0, 0);
        return;
    }

    if (child == 0) {
        /* Guest child: record supervisor PID, clear subreaper bit & restore signal mask. */
        if (sup_pid > 1) {
            g_state.supervisor_pid = (int32_t)sup_pid;
        }
        raw_syscall(U_NR_prctl, U_PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0, 0);
        raw_syscall(U_NR_rt_sigprocmask, 2 /* SIG_SETMASK */,
                    (long)(uintptr_t)&old_mask, 0, 8, 0, 0);
        return;
    }

    /* Supervisor parent: forward signals and reap all direct + reparented zombies. */
    g_reaper_child_pid = child;
    if (g_state.cfg_fd >= 0) {
        raw_syscall(U_NR_close, g_state.cfg_fd, 0, 0, 0, 0, 0);
    }

    for (size_t i = 0; i < sizeof(fwd_sigs) / sizeof(fwd_sigs[0]); i++) {
        reaper_set_action(fwd_sigs[i], reaper_sig_handler, U_SA_SIGINFO);
    }
    raw_syscall(U_NR_rt_sigprocmask, 2 /* SIG_SETMASK */,
                (long)(uintptr_t)&old_mask, 0, 8, 0, 0);

    int guest_exited = 0;
    int guest_status = 0;

    while (!guest_exited) {
        int status = 0;
        long wp = raw_syscall(U_NR_wait4, -1, (long)(uintptr_t)&status, 0, 0, 0, 0);
        if (wp < 0) {
            if (wp == -U_EINTR) {
                continue;
            }
            break;
        }
        if (wp == child) {
            guest_exited = 1;
            guest_status = status;
        }
        for (;;) {
            int zst = 0;
            long zp = raw_syscall(U_NR_wait4, -1, (long)(uintptr_t)&zst, U_WNOHANG, 0, 0, 0);
            if (zp <= 0) {
                break;
            }
            if (zp == child) {
                guest_exited = 1;
                guest_status = zst;
            }
        }
    }

    /* If --kill-on-exit is active, terminate all reparented descendants immediately. */
    if (g_uproot_kill_on_exit && sup_pid > 1) {
        uproot_kill_subreaper_descendants(sup_pid);
    }

    /* Final non-blocking reap sweep for any remaining exited zombies. */
    for (;;) {
        int zst = 0;
        long zp = raw_syscall(U_NR_wait4, -1, (long)(uintptr_t)&zst, U_WNOHANG, 0, 0, 0);
        if (zp <= 0) {
            break;
        }
    }

    if (g_uproot_cleanup_dir[0] != '\0') {
        uproot_rm_tree(g_uproot_cleanup_dir, 0);
        g_uproot_cleanup_dir[0] = '\0';
    }

    int low7 = guest_status & 0x7f;
    if (low7 == 0) {
        int exit_code = (guest_status >> 8) & 0xff;
        raw_syscall(U_NR_exit_group, (long)exit_code, 0, 0, 0, 0, 0);
    } else if (low7 != 0x7f) {
        /* Guest died due to signal: re-raise same signal with SIG_DFL so caller
         * observes identical wait status (-sig). */
        int termsig = low7;
        reaper_set_action(termsig, NULL, 0UL);
        uint64_t unblock = (1ULL << (unsigned int)(termsig - 1));
        raw_syscall(U_NR_rt_sigprocmask, 1 /* SIG_UNBLOCK */,
                    (long)(uintptr_t)&unblock, 0, 8, 0, 0);
        long my_pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
        if (my_pid > 0) {
            raw_syscall(U_NR_kill, my_pid, (long)termsig, 0, 0, 0, 0);
        }
        raw_syscall(U_NR_exit_group, (long)(128 + termsig), 0, 0, 0, 0, 0);
    }
    raw_syscall(U_NR_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) {
        raw_syscall(U_NR_exit, 0, 0, 0, 0, 0, 0);
    }
}

static inline int is_space_tab(char c) {
    return c == ' ' || c == '\t';
}

static char *buf_strdup(char *arena, size_t cap, size_t *used, const char *s) {
    size_t len = u_strlen(s);
    if (*used + len + 1 > cap) {
        return NULL;
    }
    char *dst = arena + *used;
    u_memcpy(dst, s, len + 1);
    *used += len + 1;
    return dst;
}

static void write_stdout_str(const char *s) {
    size_t len = u_strlen(s);
    size_t off = 0;
    while (off < len) {
        long r = raw_syscall(U_NR_write, 1, (long)(uintptr_t)(s + off),
                             (long)(len - off), 0, 0, 0);
        if (r > 0) {
            off += (size_t)r;
        } else if (r != -U_EINTR) {
            break;
        }
    }
}

static int uproot_write_all(long fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long w = raw_syscall(U_NR_write, fd, (long)(uintptr_t)(p + off),
                             (long)(len - off), 0, 0, 0);
        if (w > 0) {
            off += (size_t)w;
        } else if (w == -U_EINTR) {
            continue;
        } else {
            return (w < 0) ? (int)w : -U_EINVAL;
        }
    }
    return 0;
}

static int uproot_realpath(const char *path, char *out, size_t out_sz) {
    if (!path || path[0] == '\0' || !out || out_sz < 2) {
        return -U_EINVAL;
    }
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                          U_O_PATH | U_O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        return (int)fd;
    }
    char fd_path[48];
    u_memcpy(fd_path, "/proc/self/fd/", 14);
    u_fmt_int((int)fd, fd_path + 14, sizeof(fd_path) - 14);
    long n = raw_syscall(U_NR_readlinkat, U_AT_FDCWD, (long)(uintptr_t)fd_path,
                         (long)(uintptr_t)out, (long)(out_sz - 1U), 0, 0);
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    if (n <= 0) {
        return (n < 0) ? (int)n : -U_ENOENT;
    }
    out[n] = '\0';
    return 0;
}

static int uproot_norm_vpath(const char *in, char *out, size_t out_sz) {
    if (!in || in[0] == '\0' || !out || out_sz < 2) {
        return -U_EINVAL;
    }
    size_t pos = 0;
    out[pos++] = '/';
    const char *p = in;
    while (*p == '/') {
        p++;
    }
    while (*p != '\0') {
        if (*p == '/') {
            if (pos > 1 && out[pos - 1] != '/') {
                if (pos + 1 >= out_sz) {
                    return -U_ENAMETOOLONG;
                }
                out[pos++] = '/';
            }
            while (*p == '/') {
                p++;
            }
            continue;
        }
        if (pos + 1 >= out_sz) {
            return -U_ENAMETOOLONG;
        }
        out[pos++] = *p++;
    }
    while (pos > 1 && out[pos - 1] == '/') {
        pos--;
    }
    out[pos] = '\0';
    return 0;
}

static int uproot_has_mount_dst(const char *dst_norm) {
    for (uint32_t i = 0; i < g_state.cfg.mount_count && i < ULEXEC_MAX_MOUNTS; i++) {
        if (u_strcmp(g_state.cfg.mounts[i].dst, dst_norm) == 0) {
            return 1;
        }
    }
    return 0;
}

static void uproot_add_mount(const char *src, const char *dst, uint32_t flags) {
    char dst_norm[256];
    if (uproot_norm_vpath(dst, dst_norm, sizeof(dst_norm)) < 0) {
        return;
    }
    if (uproot_has_mount_dst(dst_norm)) {
        return;
    }
    if (g_state.cfg.mount_count >= ULEXEC_MAX_MOUNTS) {
        u_die("uproot: too many -b/--bind mounts (max 32)\n", 1);
    }
    ulexec_mount_t *m = &g_state.cfg.mounts[g_state.cfg.mount_count];
    u_strcpy_safe(m->src, sizeof(m->src), src);
    u_strcpy_safe(m->dst, sizeof(m->dst), dst_norm);
    m->flags = flags;
    m->_pad  = 0;
    g_state.cfg.mount_count++;
}

static void uproot_add_bind_spec(const char *spec, int ignore_missing, int debug_on) {
    char buf[600];
    u_strcpy_safe(buf, sizeof(buf), spec);
    char *c1 = NULL;
    char *c2 = NULL;
    for (char *p = buf; *p != '\0'; p++) {
        if (*p == ':') {
            if (!c1) {
                *p = '\0';
                c1 = p + 1;
            } else if (!c2) {
                *p = '\0';
                c2 = p + 1;
                break;
            }
        }
    }
    const char *raw_src = buf;
    const char *dst     = (c1 && c1[0] != '\0') ? c1 : raw_src;
    uint32_t    flags   = 0U;
    if (c2 && c2[0] != '\0') {
        if (u_strcmp(c2, "ro") == 0) {
            flags = ULEXEC_MOUNT_RO;
        } else if (u_strcmp(c2, "rw") != 0) {
            u_die("uproot: invalid bind mode (expected :ro or :rw)\n", 1);
        }
    }
    char resolved[256];
    if (uproot_realpath(raw_src, resolved, sizeof(resolved)) == 0) {
        uproot_add_mount(resolved, dst, flags);
    } else if (ignore_missing) {
        if (debug_on) {
            u_log("uproot: ignoring missing bind source: ");
            u_log(raw_src);
            u_log("\n");
        }
    } else if (raw_src[0] == '/') {
        uproot_add_mount(raw_src, dst, flags);
    } else {
        u_die("uproot: bind source path does not exist\n", 1);
    }
}

static void uproot_join2(const char *a, const char *b, char *out, size_t sz) {
    size_t alen = u_strlen(a);
    size_t blen = u_strlen(b);
    if (alen + 1U + blen + 1U > sz) {
        u_die("uproot: runtime path too long\n", 1);
    }
    u_memcpy(out, a, alen);
    out[alen] = '/';
    u_memcpy(out + alen + 1U, b, blen);
    out[alen + 1U + blen] = '\0';
}

static int uproot_is_nonempty_file(const char *path) {
    long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)path,
                          U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
    if (fd < 0) {
        return 0;
    }
    char b[64];
    long r = raw_syscall(U_NR_read, fd, (long)(uintptr_t)b, sizeof(b), 0, 0, 0);
    raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
    return (r > 0) ? 1 : 0;
}

static void uproot_print_version(void) {
#if defined(__aarch64__)
    static const char k_ver[] = "uProot 0.3.2 (ABI v3, aarch64, MPL-2.0)\n";
#elif defined(__x86_64__)
    static const char k_ver[] = "uProot 0.3.2 (ABI v3, x86_64, MPL-2.0)\n";
#elif defined(__arm__)
    static const char k_ver[] = "uProot 0.3.2 (ABI v3, armv7l, MPL-2.0)\n";
#else
    static const char k_ver[] = "uProot 0.3.2 (ABI v3, linux, MPL-2.0)\n";
#endif
    write_stdout_str(k_ver);
    raw_syscall(U_NR_exit_group, 0, 0, 0, 0, 0, 0);
}

static void uproot_print_help(void) {
    write_stdout_str(
        "uProot — standalone userspace chroot/syscall virtualization\n"
        "Usage: uproot -r <rootfs> [options] [--] [command [args...]]\n\n"
        "Options:\n"
        "  -r, --rootfs=<dir>             Target guest rootfs directory (required)\n"
        "  -w, --workdir=<dir>            Initial working directory (aliases: --cwd, --pwd)\n"
        "  -b, --bind=<src[:dst[:ro]]>    Bind host path into guest (aliases: -m, --mount)\n"
        "  -0, --root-id                  Fake root uid=0/gid=0 inside guest\n"
        "  -i, --change-id=<uid[:gid]>    Set virtual uid[:gid] inside guest\n"
        "  -k, --kernel-release=<str>     Spoof uname release or \\sys\\node\\rel\\ver\\mach\\dom\\bits\\\n"
        "      --hostname=<name>          Set guest hostname (default: uproot)\n"
        "  -e, --env=<KEY=VAL>            Set guest environment variable (repeatable)\n"
        "      --keep-env                 Inherit host environment (filtered for safety)\n"
        "  -l, --link2symlink             Enable link2symlink emulation (default; --no-link2symlink)\n"
        "      --sysvipc                  Enable SysV IPC emulation (default; --no-sysvipc)\n"
        "      --kill-on-exit             Kill all guest child processes when main command exits\n"
        "  -H                             Hide .proot.* entries in directory listings\n"
        "  -L, --ashmem-memfd             Accepted for PRoot CLI compatibility\n"
        "      --pid1                     Spoof virtual PID 1 for init/container workloads\n"
        "      --upper=<dir>              Writable OverlayFS upperdir over read-only rootfs\n"
        "      --no-recvmsg-trap          Skip seccomp trapping recvmsg/recvmmsg (fast I/O)\n"
        "      --no-fast-svc              Disable AArch64 load-time svc #0 fast-path\n"
        "  -v, --verbose[=<lvl>]          Enable ulexec debug logging (lvl <= 0 disables)\n"
        "  -V, --version, --about         Show version, ABI, architecture, and license\n"
        "  -h, --help, --usage            Show this help text\n"
    );
    raw_syscall(U_NR_exit_group, 0, 0, 0, 0, 0, 0);
}

static int uproot_is_int_str(const char *s) {
    if (!s || s[0] == '\0') {
        return 0;
    }
    const char *p = s;
    if (*p == '-' || *p == '+') {
        p++;
    }
    if (*p < '0' || *p > '9') {
        return 0;
    }
    while (*p >= '0' && *p <= '9') {
        p++;
    }
    return (*p == '\0') ? 1 : 0;
}

static void uproot_parse_uid_gid(const char *spec, uint32_t *out_uid, uint32_t *out_gid) {
    if (!spec || spec[0] < '0' || spec[0] > '9') {
        u_die("uproot: invalid -i/--change-id (expected <uid> or <uid>:<gid>)\n", 1);
    }
    const char *p = spec;
    uint64_t u = 0ULL;
    while (*p >= '0' && *p <= '9') {
        u = u * 10ULL + (uint64_t)(*p - '0');
        if (u > 0xffffffffULL) {
            u_die("uproot: uid out of range in -i/--change-id\n", 1);
        }
        p++;
    }
    uint64_t g = u;
    if (*p == ':') {
        p++;
        if (*p != '\0') {
            if (*p < '0' || *p > '9') {
                u_die("uproot: invalid gid in -i/--change-id\n", 1);
            }
            g = 0ULL;
            while (*p >= '0' && *p <= '9') {
                g = g * 10ULL + (uint64_t)(*p - '0');
                if (g > 0xffffffffULL) {
                    u_die("uproot: gid out of range in -i/--change-id\n", 1);
                }
                p++;
            }
        }
    }
    if (*p != '\0') {
        u_die("uproot: invalid -i/--change-id syntax\n", 1);
    }
    *out_uid = (uint32_t)u;
    *out_gid = (uint32_t)g;
}

static void uproot_copy_slice(char *dst, size_t cap, const char *src, size_t len) {
    if (!dst || cap == 0U) {
        return;
    }
    if (len >= cap) {
        len = cap - 1U;
    }
    if (len > 0U) {
        u_memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

/* Parse PRoot/proot-distro 7-field backslash UTS spec:
 *   \sysname\nodename\release\version\machine\domainname\bitness\
 * or plain kernel release string. */
static void uproot_apply_kernel_release_spec(const char *spec, const char **io_hostname) {
    g_state.virt_uts_sysname[0]    = '\0';
    g_state.virt_uts_version[0]    = '\0';
    g_state.virt_uts_machine[0]    = '\0';
    g_state.virt_uts_domainname[0] = '\0';
    g_state.cfg.uts_release[0]     = '\0';

    if (!spec || spec[0] == '\0') {
        return;
    }
    if (spec[0] != '\\') {
        u_strcpy_safe(g_state.cfg.uts_release, sizeof(g_state.cfg.uts_release), spec);
        return;
    }
    const char *p = spec + 1;
    for (int f = 0; f < 6 && *p != '\0'; f++) {
        const char *seg = p;
        while (*p != '\0' && *p != '\\') {
            p++;
        }
        size_t flen = (size_t)(p - seg);
        if (flen > 0U) {
            if (f == 0) {
                uproot_copy_slice(g_state.virt_uts_sysname, sizeof(g_state.virt_uts_sysname), seg, flen);
            } else if (f == 1) {
                uproot_copy_slice(s_uts_nodename_buf, sizeof(s_uts_nodename_buf), seg, flen);
                *io_hostname = s_uts_nodename_buf;
            } else if (f == 2) {
                uproot_copy_slice(g_state.cfg.uts_release, sizeof(g_state.cfg.uts_release), seg, flen);
            } else if (f == 3) {
                uproot_copy_slice(g_state.virt_uts_version, sizeof(g_state.virt_uts_version), seg, flen);
            } else if (f == 4) {
                uproot_copy_slice(g_state.virt_uts_machine, sizeof(g_state.virt_uts_machine), seg, flen);
            } else if (f == 5) {
                uproot_copy_slice(g_state.virt_uts_domainname, sizeof(g_state.virt_uts_domainname), seg, flen);
            }
        }
        if (*p == '\\') {
            p++;
        }
    }
}

static void uproot_parse_uts_env(const char *val) {
    char *targets[4] = {
        g_state.virt_uts_sysname,
        g_state.virt_uts_version,
        g_state.virt_uts_machine,
        g_state.virt_uts_domainname
    };
    const char *p = val;
    for (int f = 0; f < 4; f++) {
        const char *seg = p;
        while (*p != '\0' && *p != '\\') {
            p++;
        }
        uproot_copy_slice(targets[f], ULEXEC_MAX_UTS, seg, (size_t)(p - seg));
        if (*p == '\\') {
            p++;
        } else {
            for (int r = f + 1; r < 4; r++) {
                targets[r][0] = '\0';
            }
            break;
        }
    }
}

static int uproot_match_long_val(
    const char *arg,
    const char *name,
    size_t      nlen,
    int         argc,
    char      **argv,
    int        *io_i,
    char      **out_val
) {
    if (u_strncmp(arg, name, nlen) != 0) {
        return 0;
    }
    if (arg[nlen] == '=') {
        *out_val = (char *)(arg + nlen + 1U);
        (*io_i)++;
        return 1;
    }
    if (arg[nlen] == '\0') {
        if (*io_i + 1 >= argc) {
            u_log("uproot: missing argument for ");
            u_log(name);
            u_die("\nTry 'uproot --help'\n", 1);
        }
        *out_val = argv[*io_i + 1];
        (*io_i) += 2;
        return 1;
    }
    return 0;
}

static char  *s_standalone_envp[512];
static char  *s_default_shell_argv[2];
static char   s_default_shell[]  = "/bin/sh";
static char   s_clean_path[]     = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
static char   s_clean_home[]     = "HOME=/root";
static char   s_clean_term[]     = "TERM=xterm-256color";
static char   s_clean_lang[]     = "LANG=C.UTF-8";
static char   s_clean_tmpdir[]   = "TMPDIR=/tmp";
static char   s_clean_user[]     = "USER=root";
static char   s_clean_logname[]  = "LOGNAME=root";
static char   s_clean_shell_buf[256];

static int uproot_is_shell_basename(const char *cmd) {
    if (!cmd || cmd[0] == '\0') {
        return 0;
    }
    const char *base = cmd;
    for (const char *p = cmd; *p != '\0'; p++) {
        if (*p == '/') {
            base = p + 1;
        }
    }
    return u_strcmp(base, "sh") == 0   || u_strcmp(base, "ash") == 0  ||
           u_strcmp(base, "bash") == 0 || u_strcmp(base, "dash") == 0 ||
           u_strcmp(base, "zsh") == 0  || u_strcmp(base, "fish") == 0 ||
           u_strcmp(base, "ksh") == 0  || u_strcmp(base, "mksh") == 0 ||
           u_strcmp(base, "csh") == 0  || u_strcmp(base, "tcsh") == 0;
}

static int uproot_host_env_allowed(const char *entry) {
    return u_strncmp(entry, "TERM=", 5) == 0            ||
           u_strncmp(entry, "COLORTERM=", 10) == 0      ||
           u_strncmp(entry, "TZ=", 3) == 0              ||
           u_strncmp(entry, "DISPLAY=", 8) == 0         ||
           u_strncmp(entry, "WAYLAND_DISPLAY=", 16) == 0 ||
           u_strncmp(entry, "PULSE_SERVER=", 13) == 0   ||
           u_strncmp(entry, "http_proxy=", 11) == 0     ||
           u_strncmp(entry, "https_proxy=", 12) == 0    ||
           u_strncmp(entry, "HTTP_PROXY=", 11) == 0     ||
           u_strncmp(entry, "HTTPS_PROXY=", 12) == 0    ||
           u_strncmp(entry, "no_proxy=", 9) == 0        ||
           u_strncmp(entry, "NO_PROXY=", 9) == 0        ||
           u_strncmp(entry, "all_proxy=", 10) == 0      ||
           u_strncmp(entry, "ALL_PROXY=", 10) == 0;
}

static void uproot_env_set(char **dst, size_t *count, size_t cap, char *kv) {
    const char *eq = kv;
    while (*eq != '\0' && *eq != '=') {
        eq++;
    }
    if (*eq != '=' || eq == kv) {
        return;
    }
    size_t klen = (size_t)(eq - kv) + 1U; /* include '=' */
    for (size_t idx = 0; idx < *count; idx++) {
        if (u_strncmp(dst[idx], kv, klen) == 0) {
            dst[idx] = kv;
            return;
        }
    }
    if (*count + 1U < cap) {
        dst[(*count)++] = kv;
    }
}

static void uproot_setup_standalone(
    int         argc,
    char      **argv,
    char      **envp,
    const char **out_vpath,
    int        *out_argc,
    char     ***out_argv,
    char     ***out_envp
) {
    const char *raw_rootfs      = NULL;
    const char *workdir         = "/";
    const char *custom_hostname = NULL;
    const char *raw_upper       = NULL;
    const char *bind_specs[64];
    size_t      n_bind_specs    = 0;
    char       *extra_envs[64];
    size_t      n_extra_envs    = 0;
    int         fake_root       = 0;
    int         has_change_id   = 0;
    uint32_t    cid_uid         = 0U;
    uint32_t    cid_gid         = 0U;
    int         use_link2sym    = 1;
    int         use_sysvipc     = 1;
    int         hide_proot      = 0;
    int         ignore_missing  = 0;
    int         debug_on        = 0;
    int         no_recvmsg      = 0;
    int         no_fast_svc     = 0;
    int         keep_env        = 0;

    u_memset(&g_state.cfg, 0, sizeof(g_state.cfg));
    g_state.cfg.magic   = ULEXEC_MAGIC;
    g_state.cfg.version = ULEXEC_VERSION_V3;

    /* Pre-scan host environment for PRoot / uProot runtime toggles (CLI overrides). */
    for (char **p = envp; *p != NULL; p++) {
        if (u_strcmp(*p, "TDOCKER_NO_RECVMSG_TRAP=1") == 0 ||
            u_strcmp(*p, "UPROOT_NO_RECVMSG_TRAP=1") == 0) {
            no_recvmsg = 1;
        } else if (u_strcmp(*p, "UPROOT_NO_FAST_SVC=1") == 0 ||
                   u_strcmp(*p, "TDOCKER_NO_FAST_SVC=1") == 0) {
            no_fast_svc = 1;
        } else if (u_strcmp(*p, "PROOT_IGNORE_MISSING_BINDINGS=1") == 0) {
            ignore_missing = 1;
        } else if (u_strncmp(*p, "PROOT_VERBOSE=", 14) == 0) {
            int pv = 0;
            if (u_parse_int(*p + 14, &pv) == 0 && pv > 0) {
                debug_on = 1;
            }
        }
    }

    int i = 1;
    while (i < argc) {
        const char *arg = argv[i];
        if (u_strcmp(arg, "--") == 0) {
            i++;
            break;
        }
        if (arg[0] != '-' || arg[1] == '\0') {
            break; /* POSIXLY_CORRECT: stop at first non-option (guest command) */
        }

        if (arg[1] == '-') {
            char *val = NULL;
            if (u_strcmp(arg, "--help") == 0 || u_strcmp(arg, "--usage") == 0) {
                uproot_print_help();
            } else if (u_strcmp(arg, "--version") == 0 || u_strcmp(arg, "--about") == 0) {
                uproot_print_version();
            } else if (u_strcmp(arg, "--root-id") == 0) {
                fake_root = 1;
                has_change_id = 0;
                cid_uid = 0U;
                cid_gid = 0U;
                i++;
            } else if (u_strcmp(arg, "--link2symlink") == 0) {
                use_link2sym = 1;
                i++;
            } else if (u_strcmp(arg, "--no-link2symlink") == 0) {
                use_link2sym = 0;
                i++;
            } else if (u_strcmp(arg, "--sysvipc") == 0) {
                use_sysvipc = 1;
                i++;
            } else if (u_strcmp(arg, "--no-sysvipc") == 0) {
                use_sysvipc = 0;
                i++;
            } else if (u_strcmp(arg, "--ashmem-memfd") == 0 ||
                       u_strcmp(arg, "--shm-helper") == 0) {
                i++;
            } else if (u_strcmp(arg, "--kill-on-exit") == 0) {
                g_uproot_kill_on_exit = 1;
                i++;
            } else if (u_strcmp(arg, "--pid1") == 0) {
                g_uproot_want_pid1 = 1;
                i++;
            } else if (u_strcmp(arg, "--no-recvmsg-trap") == 0) {
                no_recvmsg = 1;
                i++;
            } else if (u_strcmp(arg, "--no-fast-svc") == 0) {
                no_fast_svc = 1;
                i++;
            } else if (u_strcmp(arg, "--keep-env") == 0) {
                keep_env = 1;
                i++;
            } else if (u_strncmp(arg, "--verbose=", 10) == 0) {
                int lvl = 1;
                if (u_parse_int(arg + 10, &lvl) != 0) {
                    u_die("uproot: invalid --verbose level\n", 1);
                }
                debug_on = (lvl > 0) ? 1 : 0;
                i++;
            } else if (u_strcmp(arg, "--verbose") == 0) {
                if (i + 1 < argc && uproot_is_int_str(argv[i + 1])) {
                    int lvl = 1;
                    u_parse_int(argv[i + 1], &lvl);
                    debug_on = (lvl > 0) ? 1 : 0;
                    i += 2;
                } else {
                    debug_on = 1;
                    i++;
                }
            } else if (uproot_match_long_val(arg, "--rootfs", 8, argc, argv, &i, &val)) {
                raw_rootfs = val;
            } else if (uproot_match_long_val(arg, "--workdir", 9, argc, argv, &i, &val) ||
                       uproot_match_long_val(arg, "--cwd", 5, argc, argv, &i, &val) ||
                       uproot_match_long_val(arg, "--pwd", 5, argc, argv, &i, &val)) {
                workdir = val;
            } else if (uproot_match_long_val(arg, "--bind", 6, argc, argv, &i, &val) ||
                       uproot_match_long_val(arg, "--mount", 7, argc, argv, &i, &val)) {
                if (n_bind_specs < 64U) {
                    bind_specs[n_bind_specs++] = val;
                } else {
                    u_die("uproot: too many -b/--bind mounts (max 32)\n", 1);
                }
            } else if (uproot_match_long_val(arg, "--change-id", 11, argc, argv, &i, &val)) {
                uproot_parse_uid_gid(val, &cid_uid, &cid_gid);
                has_change_id = 1;
                fake_root = (cid_uid == 0U && cid_gid == 0U) ? 1 : 0;
            } else if (uproot_match_long_val(arg, "--kernel-release", 16, argc, argv, &i, &val)) {
                uproot_apply_kernel_release_spec(val, &custom_hostname);
            } else if (uproot_match_long_val(arg, "--hostname", 10, argc, argv, &i, &val)) {
                custom_hostname = val;
            } else if (uproot_match_long_val(arg, "--env", 5, argc, argv, &i, &val)) {
                if (n_extra_envs < 64U) {
                    extra_envs[n_extra_envs++] = val;
                }
            } else if (uproot_match_long_val(arg, "--upper", 7, argc, argv, &i, &val)) {
                raw_upper = val;
            } else {
                u_log("uproot: unknown option: ");
                u_log(arg);
                u_die("\nTry 'uproot --help'\n", 1);
            }
            continue;
        }

        /* Short option(s): supports -0lLH bundles, -Xval attached values, and -v [int]. */
        const char *s = arg + 1;
        while (*s != '\0') {
            char opt = *s;
            if (opt == 'h') {
                uproot_print_help();
            } else if (opt == 'V') {
                uproot_print_version();
            } else if (opt == '0') {
                fake_root = 1;
                has_change_id = 0;
                cid_uid = 0U;
                cid_gid = 0U;
                s++;
            } else if (opt == 'l') {
                use_link2sym = 1;
                s++;
            } else if (opt == 'L') {
                s++; /* PRoot lstat symlink-size fix: already accurate in uProot */
            } else if (opt == 'H') {
                hide_proot = 1;
                s++;
            } else if (opt == 'v') {
                if (s[1] != '\0' && uproot_is_int_str(s + 1)) {
                    int lvl = 1;
                    u_parse_int(s + 1, &lvl);
                    debug_on = (lvl > 0) ? 1 : 0;
                    break;
                } else if (s[1] == '\0' && i + 1 < argc && uproot_is_int_str(argv[i + 1])) {
                    int lvl = 1;
                    u_parse_int(argv[i + 1], &lvl);
                    debug_on = (lvl > 0) ? 1 : 0;
                    i++;
                    break;
                } else {
                    debug_on = 1;
                    s++;
                }
            } else if (opt == 'r' || opt == 'w' || opt == 'b' || opt == 'm' ||
                       opt == 'k' || opt == 'i' || opt == 'e') {
                char *val = NULL;
                if (s[1] != '\0') {
                    val = (char *)(s + 1);
                } else if (i + 1 < argc) {
                    val = argv[++i];
                } else {
                    u_log("uproot: missing argument for option: ");
                    u_log(arg);
                    u_die("\nTry 'uproot --help'\n", 1);
                }
                if (opt == 'r') {
                    raw_rootfs = val;
                } else if (opt == 'w') {
                    workdir = val;
                } else if (opt == 'b' || opt == 'm') {
                    if (n_bind_specs < 64U) {
                        bind_specs[n_bind_specs++] = val;
                    } else {
                        u_die("uproot: too many -b/--bind mounts (max 32)\n", 1);
                    }
                } else if (opt == 'k') {
                    uproot_apply_kernel_release_spec(val, &custom_hostname);
                } else if (opt == 'i') {
                    uproot_parse_uid_gid(val, &cid_uid, &cid_gid);
                    has_change_id = 1;
                    fake_root = (cid_uid == 0U && cid_gid == 0U) ? 1 : 0;
                } else if (opt == 'e') {
                    if (n_extra_envs < 64U) {
                        extra_envs[n_extra_envs++] = val;
                    }
                }
                break;
            } else {
                u_log("uproot: unknown option: ");
                u_log(arg);
                u_die("\nTry 'uproot --help'\n", 1);
            }
        }
        i++;
    }

    for (size_t bi = 0; bi < n_bind_specs; bi++) {
        uproot_add_bind_spec(bind_specs[bi], ignore_missing, debug_on);
    }

    if (!raw_rootfs || raw_rootfs[0] == '\0') {
        u_die("uproot: missing required -r <rootfs> (try 'uproot --help')\n", 1);
    }

    if (uproot_realpath(raw_rootfs, g_state.cfg.rootfs, sizeof(g_state.cfg.rootfs)) < 0) {
        u_die("uproot: rootfs directory does not exist\n", 1);
    }
    g_state.rootfs_len = u_strlen(g_state.cfg.rootfs);

    long exe_len = raw_syscall(U_NR_readlinkat, U_AT_FDCWD, (long)(uintptr_t)"/proc/self/exe",
                               (long)(uintptr_t)g_state.cfg.ulexec_bin,
                               (long)(sizeof(g_state.cfg.ulexec_bin) - 1U), 0, 0);
    if (exe_len > 0) {
        g_state.cfg.ulexec_bin[exe_len] = '\0';
    } else if (uproot_realpath(argv[0], g_state.cfg.ulexec_bin, sizeof(g_state.cfg.ulexec_bin)) < 0) {
        u_die("uproot: cannot resolve own executable path\n", 1);
    }

    u_strcpy_safe(g_state.cfg.workdir, sizeof(g_state.cfg.workdir), workdir);
    g_state.cfg.flags = ULEXEC_FLAG_VPROC | ULEXEC_FLAG_UNIX_REMAP |
                        ULEXEC_FLAG_AUTO_SUD | ULEXEC_FLAG_SUBREAPER;
    if (use_link2sym) {
        g_state.cfg.flags |= ULEXEC_FLAG_LINK2SYM;
    }
    if (use_sysvipc) {
        g_state.cfg.flags |= ULEXEC_FLAG_VSHM;
    }
    if (hide_proot) {
        g_state.cfg.flags |= ULEXEC_FLAG_HIDE_PROOT;
    }
    if (fake_root || has_change_id) {
        g_state.cfg.flags |= ULEXEC_FLAG_FAKE_ROOT | ULEXEC_FLAG_DAC_OVERRIDE;
        g_state.virt_uid   = g_state.virt_euid  = g_state.virt_suid = g_state.virt_fsuid = cid_uid;
        g_state.virt_gid   = g_state.virt_egid  = g_state.virt_sgid = g_state.virt_fsgid = cid_gid;
    }
    if (debug_on) {
        g_state.cfg.flags |= ULEXEC_FLAG_DEBUG;
    }
    if (no_recvmsg) {
        g_state.cfg.flags |= ULEXEC_FLAG_NO_RECVMSG_TRAP;
    }
    if (no_fast_svc) {
        g_state.cfg.flags |= ULEXEC_FLAG_NO_FAST_SVC;
    }
    /* Always spoof nodename to virtual hostname ("uproot" or --hostname/-k) in standalone
     * mode; only spoof kernel release/fields when -k / --kernel-release is specified. */
    g_state.cfg.flags |= ULEXEC_FLAG_SPOOF_UNAME;
    if (custom_hostname && custom_hostname[0] != '\0') {
        u_strcpy_safe(g_state.virt_hostname, sizeof(g_state.virt_hostname), custom_hostname);
    } else {
        u_strcpy_safe(g_state.virt_hostname, sizeof(g_state.virt_hostname), "uproot");
    }
    if (raw_upper && raw_upper[0] != '\0') {
        if (uproot_realpath(raw_upper, g_state.cfg.upper_dir, sizeof(g_state.cfg.upper_dir)) < 0) {
            u_die("uproot: --upper directory does not exist\n", 1);
        }
        g_state.cfg.flags |= ULEXEC_FLAG_OVERLAYFS;
        g_state.upper_dir_len = u_strlen(g_state.cfg.upper_dir);
    }

    /* Prepare isolated runtime dirs under UPROOT_TMP_DIR -> PROOT_TMP_DIR -> TMPDIR ->
     * $PREFIX/tmp -> /tmp, with devshm strictly outside shm_dir (V2-R3-M-01). */
    const char *env_uproot_tmp = NULL;
    const char *env_proot_tmp  = NULL;
    const char *env_tmpdir     = NULL;
    for (char **p = envp; *p != NULL; p++) {
        if (u_strncmp(*p, "UPROOT_TMP_DIR=", 15) == 0 && (*p)[15] == '/') {
            env_uproot_tmp = *p + 15;
        } else if (u_strncmp(*p, "PROOT_TMP_DIR=", 14) == 0 && (*p)[14] == '/') {
            env_proot_tmp = *p + 14;
        } else if (u_strncmp(*p, "TMPDIR=", 7) == 0 && (*p)[7] == '/') {
            env_tmpdir = *p + 7;
        }
    }
    const char *tmp_base = env_uproot_tmp ? env_uproot_tmp
                         : (env_proot_tmp ? env_proot_tmp : env_tmpdir);
    char tmp_probe[256];
    if (tmp_base == NULL || uproot_realpath(tmp_base, tmp_probe, sizeof(tmp_probe)) < 0) {
        if (uproot_realpath("/data/data/com.termux/files/usr/tmp", tmp_probe, sizeof(tmp_probe)) == 0) {
            tmp_base = tmp_probe;
        } else {
            tmp_base = "/tmp";
        }
    } else {
        tmp_base = tmp_probe;
    }

    long pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
    char pid_str[24];
    u_fmt_int((int)(pid > 0 ? pid : 1), pid_str, sizeof(pid_str));
    char leaf[48];
    u_memcpy(leaf, "up_", 3);
    u_strcpy_safe(leaf + 3, sizeof(leaf) - 3, pid_str);

    uproot_join2(tmp_base, leaf, g_uproot_cleanup_dir, sizeof(g_uproot_cleanup_dir));
    raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)g_uproot_cleanup_dir, 0700, 0, 0, 0);

    char dir_sock[256];
    char dir_shm[256];
    char dir_devshm[256];
    uproot_join2(g_uproot_cleanup_dir, "s", dir_sock, sizeof(dir_sock));
    uproot_join2(g_uproot_cleanup_dir, "m", dir_shm, sizeof(dir_shm));
    uproot_join2(g_uproot_cleanup_dir, "d", dir_devshm, sizeof(dir_devshm));
    raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)dir_sock, 0700, 0, 0, 0);
    raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)dir_shm, 0700, 0, 0, 0);
    raw_syscall(U_NR_mkdirat, U_AT_FDCWD, (long)(uintptr_t)dir_devshm, 0700, 0, 0, 0);

    u_strcpy_safe(g_state.cfg.sock_dir, sizeof(g_state.cfg.sock_dir), dir_sock);
    u_strcpy_safe(g_state.cfg.shm_dir, sizeof(g_state.cfg.shm_dir), dir_shm);

    uproot_add_mount("/dev", "/dev", 0U);
    uproot_add_mount("/proc", "/proc", 0U);
    uproot_add_mount("/sys", "/sys", 0U);
    uproot_add_mount(dir_devshm, "/dev/shm", 0U);

    char rootfs_resolv[600];
    uproot_join2(g_state.cfg.rootfs, "etc/resolv.conf", rootfs_resolv, sizeof(rootfs_resolv));
    if (!uproot_has_mount_dst("/etc/resolv.conf") && !uproot_is_nonempty_file(rootfs_resolv)) {
        char host_resolv[256];
        uproot_join2(g_uproot_cleanup_dir, "resolv.conf", host_resolv, sizeof(host_resolv));
        long rfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)host_resolv,
                               U_O_WRONLY | U_O_CREAT | U_O_TRUNC | U_O_CLOEXEC,
                               0644, 0, 0);
        if (rfd >= 0) {
            static const char k_dns[] = "nameserver 8.8.8.8\nnameserver 1.1.1.1\n";
            uproot_write_all(rfd, k_dns, sizeof(k_dns) - 1U);
            raw_syscall(U_NR_close, rfd, 0, 0, 0, 0, 0);
            uproot_add_mount(host_resolv, "/etc/resolv.conf", 0U);
        }
    }

    /* Serialize g_state.cfg into an inheritable FD so execve() children receive _TDOCKER_CFG_FD=999. */
    long cfd = raw_syscall(U_NR_memfd_create, (long)(uintptr_t)"uproot_cfg", 0, 0, 0, 0, 0);
    if (cfd < 0) {
        char cfg_tmp[256];
        uproot_join2(g_uproot_cleanup_dir, "cfg.bin", cfg_tmp, sizeof(cfg_tmp));
        cfd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)cfg_tmp,
                          U_O_RDWR | U_O_CREAT | U_O_TRUNC, 0600, 0, 0);
        if (cfd >= 0) {
            raw_syscall(U_NR_unlinkat, U_AT_FDCWD, (long)(uintptr_t)cfg_tmp, 0, 0, 0, 0);
        }
    }
    /* Pre-canonicalize sock_dir/shm_dir/mounts so --guest-exec skips vfs_init_mounts(). */
    {
        char real[ULEXEC_MAX_PATH];
        int all_ok = 1;
        if (uproot_realpath(g_state.cfg.sock_dir, real, sizeof(g_state.cfg.sock_dir)) == 0) {
            u_strcpy_safe(g_state.cfg.sock_dir, sizeof(g_state.cfg.sock_dir), real);
        } else {
            all_ok = 0;
        }
        if (uproot_realpath(g_state.cfg.shm_dir, real, sizeof(g_state.cfg.shm_dir)) == 0) {
            u_strcpy_safe(g_state.cfg.shm_dir, sizeof(g_state.cfg.shm_dir), real);
        } else {
            all_ok = 0;
        }
        uint32_t mc = g_state.cfg.mount_count;
        if (mc > ULEXEC_MAX_MOUNTS) {
            mc = ULEXEC_MAX_MOUNTS;
        }
        for (uint32_t mi = 0; mi < mc; mi++) {
            ulexec_mount_t *m = &g_state.cfg.mounts[mi];
            if (m->dst[0] != '/' || m->src[0] != '/') {
                all_ok = 0;
                continue;
            }
            if (u_strcmp(m->dst, "/dev") == 0 || u_strcmp(m->dst, "/proc") == 0 ||
                (u_strcmp(m->dst, "/sys") == 0 && u_strcmp(m->src, "/sys") == 0)) {
                continue;
            }
            if (uproot_realpath(m->src, real, sizeof(m->src)) == 0) {
                u_strcpy_safe(m->src, sizeof(m->src), real);
            } else {
                all_ok = 0;
            }
        }
        if (all_ok) {
            g_state.cfg.flags |= ULEXEC_FLAG_CANONICAL_PATHS;
        }
    }
    if (cfd < 0 || uproot_write_all(cfd, &g_state.cfg, sizeof(g_state.cfg)) < 0) {
        u_die("uproot: failed to create config descriptor\n", 127);
    }
    raw_syscall(U_NR_lseek, cfd, 0, 0, 0, 0, 0);
    if (cfd != ULEXEC_CFG_FD_TARGET) {
        long dr = raw_syscall(U_NR_dup3, cfd, ULEXEC_CFG_FD_TARGET, 0, 0, 0, 0);
        if (dr >= 0) {
            raw_syscall(U_NR_close, cfd, 0, 0, 0, 0, 0);
            cfd = ULEXEC_CFG_FD_TARGET;
        }
    }
    raw_syscall(U_NR_fcntl, cfd, U_F_SETFD, 0, 0, 0, 0);
    g_state.cfg_fd = (int)cfd;

    if (i < argc) {
        *out_vpath = argv[i];
        *out_argc  = argc - i;
        *out_argv  = &argv[i];
    } else {
        s_default_shell_argv[0] = s_default_shell;
        s_default_shell_argv[1] = NULL;
        *out_vpath = s_default_shell;
        *out_argc  = 1;
        *out_argv  = s_default_shell_argv;
    }

    /* Build a clean, distro-agnostic POSIX guest environment (allowlist by default
     * so Android/Termux variables like SHELL, LANG=en_US.UTF-8, ANDROID_*, TERMUX_*,
     * LD_PRELOAD, JAVA_HOME, PWD, etc. never leak into any Linux distro). */
    size_t ei = 0;
    int    saw_term = 0;
    for (char **p = envp; *p != NULL && ei + 16 < 512; p++) {
        if (keep_env) {
            if (u_strncmp(*p, "LD_PRELOAD=", 11) == 0 ||
                u_strncmp(*p, "LD_LIBRARY_PATH=", 16) == 0 ||
                u_strncmp(*p, "PREFIX=", 7) == 0 ||
                u_strncmp(*p, "TMPDIR=", 7) == 0 ||
                u_strncmp(*p, "TERMUX_", 7) == 0 ||
                u_strncmp(*p, "PROOT_", 6) == 0 ||
                u_strncmp(*p, "UPROOT_TMP_DIR=", 15) == 0 ||
                u_strncmp(*p, "PATH=", 5) == 0 ||
                u_strncmp(*p, "HOME=", 5) == 0 ||
                u_strncmp(*p, "SHELL=", 6) == 0 ||
                u_strncmp(*p, "PWD=", 4) == 0 ||
                u_strncmp(*p, "OLDPWD=", 7) == 0) {
                continue;
            }
        } else if (!uproot_host_env_allowed(*p)) {
            continue;
        }
        if (u_strncmp(*p, "TERM=", 5) == 0) {
            saw_term = 1;
        }
        s_standalone_envp[ei++] = *p;
    }
    uproot_env_set(s_standalone_envp, &ei, 512, s_clean_path);
    uproot_env_set(s_standalone_envp, &ei, 512, s_clean_home);
    uproot_env_set(s_standalone_envp, &ei, 512, s_clean_tmpdir);
    if (!keep_env) {
        uproot_env_set(s_standalone_envp, &ei, 512, s_clean_lang);
    }
    if (fake_root) {
        uproot_env_set(s_standalone_envp, &ei, 512, s_clean_user);
        uproot_env_set(s_standalone_envp, &ei, 512, s_clean_logname);
    }
    const char *guest_shell = ((*out_vpath)[0] == '/' && uproot_is_shell_basename(*out_vpath))
                              ? *out_vpath : s_default_shell;
    u_memcpy(s_clean_shell_buf, "SHELL=", 6);
    u_strcpy_safe(s_clean_shell_buf + 6, sizeof(s_clean_shell_buf) - 6, guest_shell);
    uproot_env_set(s_standalone_envp, &ei, 512, s_clean_shell_buf);
    if (!saw_term) {
        uproot_env_set(s_standalone_envp, &ei, 512, s_clean_term);
    }
    for (size_t k = 0; k < n_extra_envs; k++) {
        uproot_env_set(s_standalone_envp, &ei, 512, extra_envs[k]);
    }
    s_standalone_envp[ei] = NULL;
    *out_envp = s_standalone_envp;
}

static void read_config_from_fd(int fd) {
    size_t total = 0;
    uint8_t *dst = (uint8_t *)&g_state.cfg;
    u_memset(dst, 0, sizeof(g_state.cfg));

    /* Coalesce into 1 pread64 for ABI v3 configs (and break early on exact ABI v2 size). */
    while (total < sizeof(g_state.cfg)) {
        long r = u_sys_pread64(fd, dst + total, sizeof(g_state.cfg) - total, (uint64_t)total);
        if (r == -U_EINTR) {
            continue;
        }
        if (r < 0) {
            u_die("ulexec: failed to read config from cfg_fd\n", 127);
        }
        if (r == 0) {
            break;
        }
        total += (size_t)r;
        if (total >= ULEXEC_CONFIG_V2_SIZE &&
            g_state.cfg.magic == ULEXEC_MAGIC &&
            g_state.cfg.version == ULEXEC_VERSION_V2) {
            break;
        }
    }

    if (total < ULEXEC_CONFIG_V2_SIZE || g_state.cfg.magic != ULEXEC_MAGIC ||
        (g_state.cfg.version != ULEXEC_VERSION_V2 &&
         g_state.cfg.version != ULEXEC_VERSION_V3)) {
        u_die("ulexec: invalid config magic or version\n", 127);
    }

    if (g_state.cfg.version == ULEXEC_VERSION_V3) {
        if (total < sizeof(g_state.cfg)) {
            u_die("ulexec: failed to read v3 config tail from cfg_fd\n", 127);
        }
    } else {
        /* ABI v2 backward compatibility: upper_dir stays zeroed, OverlayFS disabled. */
        g_state.cfg.flags &= ~ULEXEC_FLAG_OVERLAYFS;
        g_state.cfg.upper_dir[0] = '\0';
    }

    /* Defensive NUL-termination of fixed-size config strings. */
    g_state.cfg.ulexec_bin[ULEXEC_MAX_PATH - 1] = '\0';
    g_state.cfg.rootfs[ULEXEC_MAX_PATH - 1]     = '\0';
    g_state.cfg.workdir[ULEXEC_MAX_PATH - 1]    = '\0';
    g_state.cfg.uts_release[ULEXEC_MAX_UTS - 1] = '\0';
    g_state.cfg.sock_dir[ULEXEC_SHORT_DIR - 1]  = '\0';
    g_state.cfg.shm_dir[ULEXEC_SHORT_DIR - 1]   = '\0';
    g_state.cfg.upper_dir[ULEXEC_MAX_PATH - 1]  = '\0';
    if (g_state.cfg.mount_count > ULEXEC_MAX_MOUNTS) {
        g_state.cfg.mount_count = ULEXEC_MAX_MOUNTS;
    }

    g_state.rootfs_len = u_strlen(g_state.cfg.rootfs);
    while (g_state.rootfs_len > 1 && g_state.cfg.rootfs[g_state.rootfs_len - 1] == '/') {
        g_state.cfg.rootfs[--g_state.rootfs_len] = '\0';
    }
    if (g_state.rootfs_len == 0) {
        u_die("ulexec: empty rootfs path in config\n", 127);
    }

    g_state.upper_dir_len = u_strlen(g_state.cfg.upper_dir);
    while (g_state.upper_dir_len > 1 &&
           g_state.cfg.upper_dir[g_state.upper_dir_len - 1] == '/') {
        g_state.cfg.upper_dir[--g_state.upper_dir_len] = '\0';
    }
    if (g_state.cfg.flags & ULEXEC_FLAG_OVERLAYFS) {
        if (g_state.upper_dir_len == 0 || g_state.cfg.upper_dir[0] != '/') {
            u_die("ulexec: ULEXEC_FLAG_OVERLAYFS requires absolute upper_dir\n", 127);
        }
    } else {
        g_state.upper_dir_len = 0;
    }
}

/* Lexically normalize an invoked path (without resolving symlinks) into an
 * absolute virtual path starting with '/' for AT_EXECFN. */
void ulexec_build_execfn_vpath(const char *raw, char *out, size_t out_sz) {
    if (!out || out_sz < 2U) {
        return;
    }
    out[0] = '\0';
    if (!raw || raw[0] == '\0') {
        return;
    }

    char joined[ULEXEC_MAX_PATH * 2];
    const char *src = raw;
    if (raw[0] != '/') {
        char cwd[ULEXEC_MAX_PATH];
        if (vfs_cache_get_cwd(cwd, sizeof(cwd), 1) != 0 || cwd[0] != '/') {
            cwd[0] = '/';
            cwd[1] = '\0';
        }
        size_t clen = u_strlen(cwd);
        size_t rlen = u_strlen(raw);
        while (clen > 1U && cwd[clen - 1U] == '/') {
            clen--;
        }
        if (clen + 1U + rlen + 1U > sizeof(joined)) {
            return;
        }
        u_memcpy(joined, cwd, clen);
        size_t pos = clen;
        if (pos == 0U || joined[pos - 1U] != '/') {
            joined[pos++] = '/';
        }
        u_memcpy(joined + pos, raw, rlen + 1U);
        src = joined;
    }

    size_t o = 0U;
    out[o++] = '/';
    const char *p = src;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t slen = (size_t)(p - seg);
        if (slen == 1U && seg[0] == '.') {
            continue;
        }
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            if (o > 1U) {
                o--;
                while (o > 1U && out[o - 1U] != '/') {
                    o--;
                }
                if (o > 1U && out[o - 1U] == '/') {
                    o--;
                }
            }
            continue;
        }
        if (o > 1U) {
            if (o + 1U >= out_sz) {
                out[0] = '\0';
                return;
            }
            out[o++] = '/';
        }
        if (o + slen >= out_sz) {
            out[0] = '\0';
            return;
        }
        u_memcpy(out + o, seg, slen);
        o += slen;
    }
    out[o] = '\0';
}

void ulexec_main(uintptr_t *initial_sp) {
    /* 1. Parse argc, argv, envp, auxv from kernel initial stack. */
    int    argc = (int)initial_sp[0];
    char **argv = (char **)&initial_sp[1];
    char **envp = argv + argc + 1;
    char **ep   = envp;
    while (*ep != NULL) {
        ep++;
    }
    uintptr_t *auxv = (uintptr_t *)(ep + 1);

    /* Extract host auxv entries (AT_PAGESZ, AT_HWCAP, AT_HWCAP2, AT_SYSINFO_EHDR, AT_MINSIGSTKSZ). */
    g_state.page_size   = 4096U;
    g_state.initial_brk = (uintptr_t)raw_syscall(U_NR_brk, 0, 0, 0, 0, 0, 0);
    for (uintptr_t *av = auxv; av[0] != 0; av += 2) {
        if (av[0] == (uintptr_t)U_AT_PAGESZ && av[1] >= 4096U) {
            g_state.page_size = (size_t)av[1];
        } else if (av[0] == (uintptr_t)U_AT_HWCAP) {
            g_state.host_hwcap = av[1];
            g_state.has_hwcap  = 1;
        } else if (av[0] == (uintptr_t)U_AT_HWCAP2) {
            g_state.host_hwcap2 = av[1];
            g_state.has_hwcap2  = 1;
        } else if (av[0] == (uintptr_t)U_AT_SYSINFO_EHDR) {
            g_state.host_sysinfo_ehdr = av[1];
            g_state.has_sysinfo_ehdr  = 1;
        } else if (av[0] == (uintptr_t)U_AT_MINSIGSTKSZ) {
            g_state.host_minsigstksz = av[1];
            g_state.has_minsigstksz  = 1;
        }
    }

    /* 2. Scan envp for internal _TDOCKER_* variables. */
    int raw_cfg_fd  = -1;
    int exec_fd     = -1;
    int bpf_active  = 0;
    int has_bpf_env = 0;
    int is_chain    = 0;
    int no_reaper   = 0;
    int no_recvmsg  = 0;
    int no_fast_svc = 0;
    int vshm_att    = 0;
    const char *host_exe_env = NULL;
    const char *cg_fds_env   = NULL;
    const char *execfn_env   = NULL;
    size_t cfg_plen     = u_strlen(ULEXEC_ENV_CFG_FD);
    size_t bpf_plen     = u_strlen(ULEXEC_ENV_BPF_ACTIVE);
    size_t cred_plen    = u_strlen(ULEXEC_ENV_CRED);
    size_t groups_plen  = u_strlen(ULEXEC_ENV_GROUPS);
    size_t pid_plen     = u_strlen(ULEXEC_ENV_INIT_PID);
    size_t sup_plen     = u_strlen(ULEXEC_ENV_SUP_PID);
    size_t chain_plen   = u_strlen(ULEXEC_ENV_CHAIN);
    size_t noreap_plen  = u_strlen(ULEXEC_ENV_NO_REAPER);
    size_t memlim_plen  = u_strlen(ULEXEC_ENV_MEM_LIMIT);
    size_t ncpu_plen    = u_strlen(ULEXEC_ENV_NANO_CPUS);
    size_t pidlim_plen  = u_strlen(ULEXEC_ENV_PIDS_LIMIT);
    size_t hostexe_plen = u_strlen(ULEXEC_ENV_HOST_EXE);
    size_t vshmatt_plen = u_strlen(ULEXEC_ENV_VSHM_ATT);
    size_t hostnm_plen  = u_strlen(ULEXEC_ENV_HOSTNAME);
    size_t execfd_plen  = u_strlen(ULEXEC_ENV_EXEC_FD);
    size_t cgfds_plen   = u_strlen(ULEXEC_ENV_CG_FDS);
    size_t execfn_plen  = u_strlen(ULEXEC_ENV_EXECFN);
    size_t nnp_plen     = u_strlen(ULEXEC_ENV_NNP);
    size_t secure_plen  = u_strlen(ULEXEC_ENV_SECURE);
    size_t uts_plen     = u_strlen(ULEXEC_ENV_UTS);
    size_t env_count    = 0;

    for (char **p = envp; *p != NULL; p++) {
        env_count++;
        if (u_strncmp(*p, ULEXEC_ENV_CFG_FD, cfg_plen) == 0) {
            int parsed = -1;
            if (u_parse_int(*p + cfg_plen, &parsed) == 0 && parsed >= 0) {
                raw_cfg_fd = parsed;
            }
        } else if (u_strcmp(*p, "TDOCKER_NO_RECVMSG_TRAP=1") == 0 ||
                   u_strcmp(*p, "UPROOT_NO_RECVMSG_TRAP=1") == 0) {
            no_recvmsg = 1;
        } else if (u_strcmp(*p, "UPROOT_NO_FAST_SVC=1") == 0 ||
                   u_strcmp(*p, "TDOCKER_NO_FAST_SVC=1") == 0) {
            no_fast_svc = 1;
        } else if (u_strncmp(*p, ULEXEC_ENV_BPF_ACTIVE, bpf_plen) == 0) {
            has_bpf_env = 1;
            if ((*p)[bpf_plen] == '1') {
                bpf_active = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_CHAIN, chain_plen) == 0) {
            if ((*p)[chain_plen] == '1') {
                is_chain = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_NO_REAPER, noreap_plen) == 0) {
            if ((*p)[noreap_plen] == '1') {
                no_reaper = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_INIT_PID, pid_plen) == 0) {
            int parsed_pid = 0;
            if (u_parse_int(*p + pid_plen, &parsed_pid) == 0 && parsed_pid > 0) {
                g_state.init_pid = (int32_t)parsed_pid;
                g_init_pid       = parsed_pid;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_SUP_PID, sup_plen) == 0) {
            int parsed_sup = 0;
            if (u_parse_int(*p + sup_plen, &parsed_sup) == 0 && parsed_sup > 1) {
                g_state.supervisor_pid = (int32_t)parsed_sup;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_MEM_LIMIT, memlim_plen) == 0) {
            uint64_t parsed_u64 = 0ULL;
            if (u_parse_u64(*p + memlim_plen, &parsed_u64) == 0) {
                g_state.mem_limit = parsed_u64;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_NANO_CPUS, ncpu_plen) == 0) {
            uint64_t parsed_u64 = 0ULL;
            if (u_parse_u64(*p + ncpu_plen, &parsed_u64) == 0) {
                g_state.nano_cpus = parsed_u64;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_PIDS_LIMIT, pidlim_plen) == 0) {
            uint64_t parsed_u64 = 0ULL;
            if (u_parse_u64(*p + pidlim_plen, &parsed_u64) == 0) {
                g_state.pids_limit = parsed_u64;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_HOST_EXE, hostexe_plen) == 0) {
            host_exe_env = *p + hostexe_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_VSHM_ATT, vshmatt_plen) == 0) {
            if ((*p)[vshmatt_plen] == '1') {
                vshm_att = 1;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_HOSTNAME, hostnm_plen) == 0) {
            u_strcpy_safe(g_state.virt_hostname, sizeof(g_state.virt_hostname),
                          *p + hostnm_plen);
        } else if (u_strncmp(*p, ULEXEC_ENV_EXEC_FD, execfd_plen) == 0) {
            int parsed_efd = -1;
            if (u_parse_int(*p + execfd_plen, &parsed_efd) == 0 && parsed_efd >= 0) {
                exec_fd = parsed_efd;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_CG_FDS, cgfds_plen) == 0) {
            cg_fds_env = *p + cgfds_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_EXECFN, execfn_plen) == 0) {
            execfn_env = *p + execfn_plen;
        } else if (u_strncmp(*p, ULEXEC_ENV_NNP, nnp_plen) == 0) {
            if ((*p)[nnp_plen] == '1') {
                g_state.virt_no_new_privs = 1U;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_SECURE, secure_plen) == 0) {
            if ((*p)[secure_plen] == '1') {
                g_state.virt_secure = 1U;
            }
        } else if (u_strncmp(*p, ULEXEC_ENV_UTS, uts_plen) == 0) {
            uproot_parse_uts_env(*p + uts_plen);
        } else if (u_strncmp(*p, ULEXEC_ENV_CRED, cred_plen) == 0) {
            const char *s = *p + cred_plen;
            uint32_t vals[6] = {0, 0, 0, 0, 0, 0};
            for (int i = 0; i < 6 && *s != '\0'; i++) {
                uint64_t v = 0;
                while (*s >= '0' && *s <= '9') {
                    v = v * 10ULL + (uint64_t)(*s - '0');
                    if (v > 0xffffffffULL) {
                        v = 0xffffffffULL;
                    }
                    s++;
                }
                vals[i] = (uint32_t)v;
                while (*s != '\0' && *s != ',') {
                    s++;
                }
                if (*s == ',') s++;
            }
            g_state.virt_uid  = vals[0];
            g_state.virt_euid = vals[1];
            g_state.virt_suid = vals[2];
            g_state.virt_gid  = vals[3];
            g_state.virt_egid = vals[4];
            g_state.virt_sgid = vals[5];
        } else if (u_strncmp(*p, ULEXEC_ENV_GROUPS, groups_plen) == 0) {
            const char *s = *p + groups_plen;
            uint32_t ng = 0U;
            while (*s != '\0' && ng < ULEXEC_MAX_VIRT_GROUPS) {
                while (*s == ',' || *s == ' ' || *s == '\t') {
                    s++;
                }
                if (*s == '\0') {
                    break;
                }
                if (*s < '0' || *s > '9') {
                    while (*s != '\0' && *s != ',') {
                        s++;
                    }
                    continue;
                }
                uint64_t v = 0ULL;
                while (*s >= '0' && *s <= '9') {
                    v = v * 10ULL + (uint64_t)(*s - '0');
                    if (v > 0xffffffffULL) {
                        v = 0xffffffffULL;
                    }
                    s++;
                }
                g_state.virt_groups[ng++] = (uint32_t)v;
                while (*s != '\0' && *s != ',') {
                    s++;
                }
                if (*s == ',') {
                    s++;
                }
            }
            g_state.virt_ngroups    = ng;
            g_state.virt_groups_set = 1U;
        }
    }
    g_state.virt_fsuid = g_state.virt_euid;
    g_state.virt_fsgid = g_state.virt_egid;

    const char *guest_vpath = NULL;
    int         guest_argc  = 0;
    char      **guest_argv  = NULL;
    char      **active_envp = envp;

    if (raw_cfg_fd < 0) {
        /* Standalone CLI invocation (`uproot -r <rootfs> [options] [cmd...]`). */
        g_uproot_standalone = 1;
        uproot_setup_standalone(argc, argv, envp,
                                &guest_vpath, &guest_argc, &guest_argv, &active_envp);
        g_state.bpf_active = 0;
        vfs_init_mounts();
    } else {
        g_state.bpf_active = bpf_active;

        /* 3. Relocate config fd to ULEXEC_CFG_FD_TARGET without O_CLOEXEC. */
        if (raw_cfg_fd != ULEXEC_CFG_FD_TARGET) {
            long dr = raw_syscall(U_NR_dup3, raw_cfg_fd, ULEXEC_CFG_FD_TARGET, 0, 0, 0, 0);
            if (dr < 0) {
                g_state.cfg_fd = raw_cfg_fd;
            } else {
                raw_syscall(U_NR_close, raw_cfg_fd, 0, 0, 0, 0, 0);
                g_state.cfg_fd = ULEXEC_CFG_FD_TARGET;
            }
        } else {
            g_state.cfg_fd = ULEXEC_CFG_FD_TARGET;
        }
        /* Ensure FD_CLOEXEC is clear on non-chained initial launch (handle_execve already
         * cleared it before chained execve). */
        if (!is_chain || raw_cfg_fd != ULEXEC_CFG_FD_TARGET) {
            raw_syscall(U_NR_fcntl, g_state.cfg_fd, U_F_SETFD, 0, 0, 0, 0);
        }

        /* 4. Load & validate binary config. */
        read_config_from_fd(g_state.cfg_fd);
        if (no_recvmsg) {
            g_state.cfg.flags |= ULEXEC_FLAG_NO_RECVMSG_TRAP;
        }
        if (no_fast_svc) {
            g_state.cfg.flags |= ULEXEC_FLAG_NO_FAST_SVC;
        }
        vfs_init_mounts();
        if (is_chain && vshm_att && (g_state.cfg.flags & ULEXEC_FLAG_VSHM)) {
            vshm_on_execve_cleanup();
        }

        /* 5. Parse invocation mode (--guest-exec vs initial container startup). */
        if (argc >= 4 && u_strcmp(argv[1], "--guest-exec") == 0) {
            guest_vpath = argv[2];
            guest_argc  = argc - 3;
            guest_argv  = &argv[3];
        } else if (argc >= 2) {
            guest_vpath = argv[1];
            guest_argc  = argc - 1;
            guest_argv  = &argv[1];
        } else {
            u_die("uproot: usage: uproot -r <rootfs> [options] [cmd...]\n", 127);
        }
    }

    char host_exe[4096];
    char norm_vpath[4096];

    /* On initial container startup (_TDOCKER_BPF and _TDOCKER_CHAIN absent),
     * fork the freestanding subreaper supervisor (unless _TDOCKER_NO_REAPER=1)
     * so orphaned grandchild zombies are reaped cleanly without burdening guest,
     * then record the guest's real PID as virtual PID 1 and chdir into workdir. */
    if (!has_bpf_env && !is_chain) {
        /* V2-H-01: If stdin (fd 0) is a TTY and we are the session leader
         * (e.g. Python Popen(..., start_new_session=True) without preexec_fn),
         * acquire fd 0 as the session's controlling terminal BEFORE forking
         * the subreaper supervisor so /dev/tty & ^C/^Z job control work! */
        uint8_t tbuf[64];
        if (raw_syscall(U_NR_ioctl, 0, (long)U_TCGETS, (long)(uintptr_t)tbuf, 0, 0, 0) == 0) {
            long cur_pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
            long cur_sid = raw_syscall(U_NR_getsid, 0, 0, 0, 0, 0, 0);
            if (cur_pid > 0 && cur_sid == cur_pid) {
                raw_syscall(U_NR_ioctl, 0, (long)U_TIOCSCTTY, 0, 0, 0, 0);
            }
        }

        if (!no_reaper && (g_state.cfg.flags & ULEXEC_FLAG_SUBREAPER) &&
            g_state.init_pid == 0) {
            run_subreaper_supervisor();
        }
        if (g_state.init_pid == 0) {
            if (g_uproot_standalone && !g_uproot_want_pid1) {
                /* Use real host PIDs (matching proot) unless --pid1 is requested so
                 * interactive shells can call setpgid/tcsetpgrp cleanly on Termux PTYs. */
                g_state.init_pid = 1;
                g_init_pid       = 1;
            } else {
                long my_pid = raw_syscall(U_NR_getpid, 0, 0, 0, 0, 0, 0);
                if (my_pid > 0) {
                    g_state.init_pid = (int32_t)my_pid;
                    g_init_pid       = (int)my_pid;
                }
            }
        }
        const char *wd = g_state.cfg.workdir[0] ? g_state.cfg.workdir : "/";
        char host_wd[4096];
        int wr = vfs_resolve_path(wd, VFS_FOLLOW_FINAL, host_wd, sizeof(host_wd));
        if (wr < 0 || raw_syscall(U_NR_chdir, (long)(uintptr_t)host_wd, 0, 0, 0, 0, 0) < 0) {
            if (vfs_resolve_path("/", VFS_FOLLOW_FINAL, host_wd, sizeof(host_wd)) == 0) {
                raw_syscall(U_NR_chdir, (long)(uintptr_t)host_wd, 0, 0, 0, 0, 0);
            }
        }
    }

    if (g_state.cfg.flags & ULEXEC_FLAG_FAKE_ROOT) {
        vown_init();
        if ((is_chain &&
             (g_state.virt_secure ||
              g_state.virt_uid != g_state.virt_euid ||
              g_state.virt_gid != g_state.virt_egid)) ||
            (g_uproot_standalone &&
             (g_state.virt_uid != 0U || g_state.virt_gid != 0U))) {
            sigsys_refresh_self_vcred();
        }
    }
    if (cg_fds_env && (g_state.cfg.flags & ULEXEC_FLAG_VPROC)) {
        vproc_init_cg_dirs_from_env(cg_fds_env);
    }

    /* 6. Resolve guest executable path and chase #! shebangs (up to 4 hops),
     *    or reuse resolved host_exe passed from handle_execve() on chained exec. */
    char  shebang_arena[2048];
    char *extra_args[12];
    int   n_extra             = 0;
    int   shebang_used        = 0;
    char *last_interp         = NULL;
    int   resolved_from_chain = 0;

    if (raw_cfg_fd >= 0 && is_chain && argc >= 4 && u_strcmp(argv[1], "--guest-exec") == 0) {
        if (exec_fd >= 0 && guest_vpath != NULL && guest_vpath[0] == '/' &&
            u_strlen(guest_vpath) < sizeof(norm_vpath)) {
            host_exe[0] = '\0';
            u_strcpy_safe(norm_vpath, sizeof(norm_vpath), guest_vpath);
            resolved_from_chain = 1;
        } else if (host_exe_env != NULL && host_exe_env[0] == '/' &&
                   guest_vpath != NULL && guest_vpath[0] == '/' &&
                   u_strlen(host_exe_env) < sizeof(host_exe) &&
                   u_strlen(guest_vpath) < sizeof(norm_vpath)) {
            u_strcpy_safe(host_exe, sizeof(host_exe), host_exe_env);
            u_strcpy_safe(norm_vpath, sizeof(norm_vpath), guest_vpath);
            resolved_from_chain = 1;
        }
    }

    if (!resolved_from_chain) {
        /* P0.1: Resolve initial standalone command without '/' via guest $PATH
         * (strictly isolated to standalone CLI startup; never affects POSIX execve). */
        if (g_uproot_standalone && guest_vpath != NULL && guest_vpath[0] != '\0') {
            int has_slash = 0;
            for (const char *q = guest_vpath; *q != '\0'; q++) {
                if (*q == '/') {
                    has_slash = 1;
                    break;
                }
            }
            if (!has_slash) {
                const char *path_val = s_clean_path + 5;
                for (char **ep2 = active_envp; ep2 && *ep2 != NULL; ep2++) {
                    if (u_strncmp(*ep2, "PATH=", 5) == 0 && (*ep2)[5] != '\0') {
                        path_val = *ep2 + 5;
                        break;
                    }
                }
                size_t clen = u_strlen(guest_vpath);
                int found = 0;
                const char *p = path_val;
                while (*p != '\0') {
                    const char *seg = p;
                    while (*p != '\0' && *p != ':') {
                        p++;
                    }
                    size_t dlen = (size_t)(p - seg);
                    char cand[ULEXEC_MAX_PATH];
                    size_t pos = 0U;
                    if (dlen == 0U) {
                        cand[pos++] = '.';
                        cand[pos++] = '/';
                    } else if (dlen + 1U + clen + 1U <= sizeof(cand)) {
                        u_memcpy(cand, seg, dlen);
                        pos = dlen;
                        if (cand[pos - 1U] != '/') {
                            cand[pos++] = '/';
                        }
                    } else {
                        if (*p == ':') p++;
                        continue;
                    }
                    if (pos + clen + 1U <= sizeof(cand)) {
                        u_memcpy(cand + pos, guest_vpath, clen + 1U);
                        char cand_host[4096];
                        char cand_norm[ULEXEC_MAX_PATH];
                        if (vfs_resolve_at(U_AT_FDCWD, cand,
                                           VFS_FOLLOW_FINAL | VFS_KEEP_UPHL_VPATH,
                                           cand_host, sizeof(cand_host),
                                           cand_norm, sizeof(cand_norm)) == 0) {
                            struct u_stat st;
                            if (raw_syscall(U_NR_newfstatat, U_AT_FDCWD,
                                            (long)(uintptr_t)cand_host,
                                            (long)(uintptr_t)&st, 0, 0, 0) == 0 &&
                                (st.st_mode & 0170000U) == 0100000U &&
                                (st.st_mode & 0111U) != 0U) {
                                u_strcpy_safe(s_resolved_cmd_vpath,
                                              sizeof(s_resolved_cmd_vpath), cand);
                                guest_vpath = s_resolved_cmd_vpath;
                                if (uproot_is_shell_basename(guest_vpath) &&
                                    u_strcmp(s_clean_shell_buf, "SHELL=/bin/sh") == 0) {
                                    u_memcpy(s_clean_shell_buf, "SHELL=", 6U);
                                    u_strcpy_safe(s_clean_shell_buf + 6,
                                                  sizeof(s_clean_shell_buf) - 6U,
                                                  guest_vpath);
                                }
                                found = 1;
                                break;
                            }
                        }
                    }
                    if (*p == ':') {
                        p++;
                    }
                }
                if (!found) {
                    u_log("uproot: command not found: ");
                    u_log(guest_vpath);
                    u_die("\n", 127);
                }
            }
        }

        /* Preserve un-canonicalized invoked path (before symlink / shebang resolution)
         * for AT_EXECFN so symlink-dispatching tools (Python venv, busybox, etc.) see
         * the invoked path while /proc/self/exe sees canonical guest_exe_vpath. */
        ulexec_build_execfn_vpath(guest_vpath, g_state.guest_execfn_vpath,
                                  sizeof(g_state.guest_execfn_vpath));

        int rr = vfs_resolve_at(U_AT_FDCWD, guest_vpath,
                                VFS_FOLLOW_FINAL | VFS_KEEP_UPHL_VPATH,
                                host_exe, sizeof(host_exe),
                                norm_vpath, sizeof(norm_vpath));
        if (rr < 0) {
            u_log_hex("ulexec: cannot resolve guest binary, errno=", (uint64_t)(long)(-rr));
            u_die("ulexec: guest binary not found\n", 127);
        }

        size_t arena_pos = 0;
        for (int hop = 0; hop <= 4; hop++) {
            long fd = raw_syscall(U_NR_openat, U_AT_FDCWD, (long)(uintptr_t)host_exe,
                                  U_O_RDONLY | U_O_CLOEXEC, 0, 0, 0);
            if (fd < 0) {
                u_log_hex("ulexec: open guest failed, errno=", (uint64_t)(-fd));
                u_die("ulexec: cannot open guest binary\n", 126);
            }
            char hdr[256];
            long nread = 0;
            while (nread < 255) {
                long r = raw_syscall(U_NR_read, fd, (long)(uintptr_t)(hdr + nread),
                                     255 - nread, 0, 0, 0);
                if (r == -U_EINTR) {
                    continue;
                }
                if (r <= 0) {
                    if (nread == 0) {
                        nread = r;
                    }
                    break;
                }
                nread += r;
            }
            raw_syscall(U_NR_close, fd, 0, 0, 0, 0, 0);
            if (nread < 2 || hdr[0] != '#' || hdr[1] != '!') {
                break;
            }
            if (hop >= 4) {
                u_die("ulexec: shebang recursion limit exceeded\n", 126);
            }
            hdr[nread] = '\0';

            char *p   = hdr + 2;
            char *end = hdr + nread;
            for (char *q = p; q < end; q++) {
                if (*q == '\n' || *q == '\r' || *q == '\0') {
                    *q = '\0';
                    end = q;
                    break;
                }
            }
            while (p < end && is_space_tab(*p)) p++;
            char *interp = p;
            while (p < end && !is_space_tab(*p) && *p != '\0') p++;
            if (p == interp) {
                u_die("ulexec: empty shebang interpreter\n", 126);
            }

            char *opt_arg = NULL;
            if (p < end && *p != '\0') {
                *p++ = '\0';
                while (p < end && is_space_tab(*p)) p++;
                if (p < end && *p != '\0') {
                    char *t = end;
                    while (t > p && (t[-1] == '\0' || is_space_tab(t[-1]))) {
                        t--;
                    }
                    *t = '\0';
                    if (t > p) {
                        opt_arg = p;
                    }
                }
            } else {
                *p = '\0';
            }

            const char *script_arg = (hop == 0) ? guest_vpath : norm_vpath;
            char *script_dup = buf_strdup(shebang_arena, sizeof(shebang_arena),
                                          &arena_pos, script_arg);
            if (!script_dup || n_extra >= 10) {
                u_die("ulexec: shebang arg overflow\n", 126);
            }
            for (int k = n_extra; k > 0; k--) extra_args[k] = extra_args[k - 1];
            extra_args[0] = script_dup;
            n_extra++;

            if (opt_arg) {
                char *opt_dup = buf_strdup(shebang_arena, sizeof(shebang_arena),
                                           &arena_pos, opt_arg);
                if (!opt_dup || n_extra >= 10) {
                    u_die("ulexec: shebang arg overflow\n", 126);
                }
                for (int k = n_extra; k > 0; k--) extra_args[k] = extra_args[k - 1];
                extra_args[0] = opt_dup;
                n_extra++;
            }

            last_interp = buf_strdup(shebang_arena, sizeof(shebang_arena),
                                     &arena_pos, interp);
            if (!last_interp) {
                u_die("ulexec: shebang interp overflow\n", 126);
            }

            rr = vfs_resolve_at(U_AT_FDCWD, last_interp,
                                VFS_FOLLOW_FINAL | VFS_KEEP_UPHL_VPATH,
                                host_exe, sizeof(host_exe),
                                norm_vpath, sizeof(norm_vpath));
            if (rr < 0) {
                u_log_hex("ulexec: cannot resolve shebang interpreter, errno=",
                          (uint64_t)(long)(-rr));
                u_die("ulexec: shebang interpreter not found\n", 127);
            }
            shebang_used = 1;
        }
    }

    /* Record canonical virtual path for /proc/self/exe, and ensure AT_EXECFN is populated. */
    u_strcpy_safe(g_state.guest_exe_vpath, sizeof(g_state.guest_exe_vpath), norm_vpath);

    /* W9-R1: Record backing /.uphl_store/.uphl_<hex> virtual path if guest exe is a hardlink. */
    g_state.guest_exe_uphl_vpath[0] = '\0';
    {
        char        raw_exe_buf[4096];
        const char *raw_exe_host = NULL;
        if (host_exe[0] == '/') {
            raw_exe_host = host_exe;
        } else if (exec_fd >= 0) {
            char fd_path[48];
            u_memcpy(fd_path, "/proc/self/fd/", 14U);
            u_fmt_int(exec_fd, fd_path + 14, sizeof(fd_path) - 14U);
            long n = raw_syscall(U_NR_readlinkat, U_AT_FDCWD,
                                 (long)(uintptr_t)fd_path,
                                 (long)(uintptr_t)raw_exe_buf,
                                 (long)(sizeof(raw_exe_buf) - 1U), 0, 0);
            if (n > 0 && n < (long)(sizeof(raw_exe_buf) - 1U) && raw_exe_buf[0] == '/') {
                size_t rlen = (size_t)n;
                if (rlen > 10U &&
                    u_memcmp(raw_exe_buf + rlen - 10U, " (deleted)", 10U) == 0) {
                    rlen -= 10U;
                }
                raw_exe_buf[rlen] = '\0';
                raw_exe_host = raw_exe_buf;
            }
        }
        if (raw_exe_host != NULL) {
            char tmp_vpath[ULEXEC_MAX_PATH];
            if (vfs_host_to_virtual(raw_exe_host, tmp_vpath, sizeof(tmp_vpath)) == 0 &&
                vfs_is_uphl_data_basename(tmp_vpath)) {
                u_strcpy_safe(g_state.guest_exe_uphl_vpath,
                              sizeof(g_state.guest_exe_uphl_vpath),
                              tmp_vpath);
                if (exec_fd >= 0) {
                    vfs_uphl_note_open_vpath(raw_exe_host, exec_fd, g_state.guest_exe_vpath);
                }
            }
        }
    }

    if (resolved_from_chain) {
        if (execfn_env != NULL && execfn_env[0] != '\0') {
            ulexec_build_execfn_vpath(execfn_env, g_state.guest_execfn_vpath,
                                      sizeof(g_state.guest_execfn_vpath));
        }
        if (g_state.guest_execfn_vpath[0] == '\0' &&
            exec_fd < 0 && guest_argc > 0 && guest_argv[0] != NULL &&
            u_strcmp(guest_argv[0], norm_vpath) != 0) {
            int has_slash = 0;
            for (const char *q = guest_argv[0]; *q != '\0'; q++) {
                if (*q == '/') {
                    has_slash = 1;
                    break;
                }
            }
            if (has_slash) {
                char chk_host[1024];
                char chk_vpath[ULEXEC_MAX_PATH];
                if (vfs_resolve_at(U_AT_FDCWD, guest_argv[0],
                                   VFS_FOLLOW_FINAL | VFS_KEEP_UPHL_VPATH,
                                   chk_host, sizeof(chk_host),
                                   chk_vpath, sizeof(chk_vpath)) == 0 &&
                    u_strcmp(chk_vpath, norm_vpath) == 0) {
                    ulexec_build_execfn_vpath(guest_argv[0], g_state.guest_execfn_vpath,
                                              sizeof(g_state.guest_execfn_vpath));
                }
            }
        }
        if (g_state.guest_execfn_vpath[0] == '\0') {
            u_strcpy_safe(g_state.guest_execfn_vpath,
                          sizeof(g_state.guest_execfn_vpath), norm_vpath);
        }
    } else if (g_state.guest_execfn_vpath[0] == '\0') {
        u_strcpy_safe(g_state.guest_execfn_vpath,
                      sizeof(g_state.guest_execfn_vpath), norm_vpath);
    }

    /* 7. Build final guest_argv (if shebang rewrote args) & clean guest_envp. */
    char  *stack_ptrs[512];
    void  *mmap_ptrs = NULL;
    size_t mmap_sz   = 0;

    int    final_argc = guest_argc;
    size_t need_argv  = 0;
    if (shebang_used) {
        int tail = guest_argc > 1 ? (guest_argc - 1) : 0;
        final_argc = 1 + n_extra + tail;
        need_argv  = (size_t)final_argc + 1U;
    }
    env_count = 0;
    for (char **p = active_envp; *p != NULL; p++) {
        env_count++;
    }
    size_t need_envp  = env_count + 1U;
    size_t need_total = need_argv + need_envp;

    char **ptr_pool = stack_ptrs;
    if (need_total > sizeof(stack_ptrs) / sizeof(stack_ptrs[0])) {
        size_t bytes = need_total * sizeof(char *);
        size_t pg = g_state.page_size;
        mmap_sz = (bytes + pg - 1U) & ~(pg - 1U);
        long mr = u_sys_mmap(0, mmap_sz,
                             U_PROT_READ | U_PROT_WRITE,
                             U_MAP_PRIVATE | U_MAP_ANONYMOUS, -1, 0);
        if ((uintptr_t)mr >= (uintptr_t)(-4095L)) {
            u_die("ulexec: mmap failed for argv/envp\n", 126);
        }
        mmap_ptrs = (void *)(uintptr_t)mr;
        ptr_pool  = (char **)mmap_ptrs;
    }

    char **final_argv = guest_argv;
    if (shebang_used) {
        final_argv = ptr_pool;
        int ai = 0;
        final_argv[ai++] = last_interp ? last_interp : norm_vpath;
        for (int k = 0; k < n_extra; k++) {
            final_argv[ai++] = extra_args[k];
        }
        for (int k = 1; k < guest_argc; k++) {
            final_argv[ai++] = guest_argv[k];
        }
        final_argv[ai] = NULL;
    }

    char **clean_envp = ptr_pool + need_argv;
    size_t ei = 0;
    for (char **p = active_envp; *p != NULL; p++) {
        if (u_strncmp(*p, ULEXEC_ENV_CFG_FD, cfg_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_BPF_ACTIVE, bpf_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_CRED, cred_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_GROUPS, groups_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_INIT_PID, pid_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_SUP_PID, sup_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_CHAIN, chain_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_NO_REAPER, noreap_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_MEM_LIMIT, memlim_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_NANO_CPUS, ncpu_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_PIDS_LIMIT, pidlim_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_HOST_EXE, hostexe_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_VSHM_ATT, vshmatt_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_HOSTNAME, hostnm_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_EXEC_FD, execfd_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_CG_FDS, cgfds_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_EXECFN, execfn_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_NNP, nnp_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_SECURE, secure_plen) == 0 ||
            u_strncmp(*p, ULEXEC_ENV_UTS, uts_plen) == 0) {
            continue;
        }
        clean_envp[ei++] = *p;
    }
    clean_envp[ei] = NULL;

    /* Record guest cmdline for virtual /proc/self/cmdline and set kernel task comm
     * via PR_SET_NAME (15) so /proc/self/comm, /proc/self/status Name:, pgrep,
     * pkill, pidof, ps, and btop see the guest executable instead of "uproot". */
    vproc_set_guest_cmdline(final_argc, final_argv);
    vproc_persist_self_meta();
    {
        const char *comm_src = (final_argc > 0 && final_argv[0] && final_argv[0][0])
                               ? final_argv[0] : g_state.guest_exe_vpath;
        const char *base = comm_src;
        for (const char *p = comm_src; *p != '\0'; p++) {
            if (*p == '/' && p[1] != '\0') {
                base = p + 1;
            }
        }
        char comm[16];
        u_strcpy_safe(comm, sizeof(comm), base);
        if (comm[0] != '\0') {
            raw_syscall(U_NR_prctl, 15L /* PR_SET_NAME */,
                        (long)(uintptr_t)comm, 0, 0, 0, 0);
        }
    }

    /* 8. Load guest ELF64 (and PT_INTERP if dynamic) & build fresh guest stack. */
    ulexec_elf_loaded_t loaded;
    u_memset(&loaded, 0, sizeof(loaded));
    int err;
    if (exec_fd >= 0) {
        err = elf_load_guest_fd(exec_fd, &loaded);
        raw_syscall(U_NR_close, exec_fd, 0, 0, 0, 0, 0);
    } else {
        err = elf_load_guest(host_exe, &loaded);
    }
    if (err < 0) {
        u_log_hex("ulexec: elf_load_guest failed, errno=", (uint64_t)(long)(-err));
        u_die("ulexec: failed to load guest ELF\n", 126);
    }

    void *guest_sp = NULL;
    err = elf_build_guest_stack(
        &loaded, final_argc, final_argv, clean_envp,
        g_state.guest_execfn_vpath[0] ? g_state.guest_execfn_vpath : g_state.guest_exe_vpath,
        &guest_sp
    );
    if (err < 0) {
        u_log_hex("ulexec: elf_build_guest_stack failed, errno=", (uint64_t)(long)(-err));
        u_die("ulexec: failed to build guest stack\n", 126);
    }

    if (mmap_ptrs) {
        raw_syscall(U_NR_munmap, (long)(uintptr_t)mmap_ptrs, (long)mmap_sz, 0, 0, 0, 0);
    }

    /* 9. Install SIGSYS handler & adaptive syscall interception (Tier-1 SUD / Tier-2 BPF). */
    err = sigsys_install_handler();
    if (err < 0) {
        u_log_hex("ulexec: sigsys_install_handler failed, errno=", (uint64_t)(long)(-err));
        u_die("ulexec: failed to install SIGSYS handler\n", 126);
    }

    if (!g_state.bpf_active) {
        err = seccomp_detect_and_install();
        if (err < 0) {
            u_log_hex("ulexec: seccomp_detect_and_install failed, errno=",
                      (uint64_t)(long)(-err));
            u_die("ulexec: failed to install syscall interception\n", 126);
        }
    } else {
        g_state.active_tier = ULEXEC_TIER_BPF;
    }

    /* 10. Transfer control cleanly to guest entry point (never returns). */
    ulexec_jump_guest(guest_sp, (void *)(uintptr_t)loaded.entry);
}
