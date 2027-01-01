/*
 * Instrumental memory-locking call counter for Guanxi #32 / #79.
 *
 * Emits NDJSON records atomically via O_APPEND + write() with `pid` and `ppid`:
 *   - `event: "start"` from constructor (visible even if killed later by SIGKILL)
 *   - `event: "call"` immediately on every intercepted call before invoking the
 *     real libc symbol (never lost on SIGKILL)
 *   - `event: "exit"` from destructor on clean exit
 *
 * Verification rule for a full `storage_profile` run (1 parent + 7 helpers):
 *   - Expect 8 distinct `pid` values with `event: "start"` (7 sharing `ppid` == parent pid)
 *   - Expect `event: "exit"` for the 6 cleanly exiting processes (the 2 `crash_*`
 *     helpers terminate via SIGKILL and therefore have `start` only)
 *   - Expect 0 lines with `event: "call"` and `0` for all `*_calls` counters
 *
 * Build & run on macOS (DYLD_INSERT_LIBRARIES + __DATA,__interpose):
 *   cc -dynamiclib -O2 -Wall -Wextra -o /tmp/libgx_mlock_probe.dylib bench/storage_mlock_probe.c
 *   GUANXI_MLOCK_LOG=/tmp/mlock_mac.ndjson \
 *     DYLD_INSERT_LIBRARIES=/tmp/libgx_mlock_probe.dylib \
 *     <path-to-storage_profile-test-binary> --test-threads=1
 *
 * Build & run on Linux (LD_PRELOAD + cached dlsym(RTLD_NEXT)):
 *   cc -shared -fPIC -O2 -Wall -Wextra -o /tmp/libgx_mlock_probe.so bench/storage_mlock_probe.c -ldl
 *   GUANXI_MLOCK_LOG=/tmp/mlock_linux.ndjson \
 *     LD_PRELOAD=/tmp/libgx_mlock_probe.so \
 *     <path-to-storage_profile-test-binary> --test-threads=1
 *
 * Note: Not active unless explicitly injected via DYLD_INSERT_LIBRARIES / LD_PRELOAD.
 *       Caches GUANXI_MLOCK_LOG in the constructor (never calls getenv per event)
 *       and caches dlsym(RTLD_NEXT, ...) lookups on Linux. Intercepts libc symbols
 *       mlock, munlock, mlockall, munlockall, plus Linux mlock2 and mmap(MAP_LOCKED)
 *       (not mmap64, not raw syscalls). Uses async-signal-safe stack formatting with
 *       no heap allocations. Fails loudly (stderr + _exit(98)) if GUANXI_MLOCK_LOG is
 *       too long or cannot be opened/written. Does not cover Windows VirtualLock;
 *       measure VirtualLock separately on Windows.
 */

#if defined(__APPLE__) || defined(__linux__)
#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <sys/syscall.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static _Atomic unsigned long long g_mlock_calls = 0;
static _Atomic unsigned long long g_munlock_calls = 0;
static _Atomic unsigned long long g_mlockall_calls = 0;
static _Atomic unsigned long long g_munlockall_calls = 0;
#if defined(__linux__)
static _Atomic unsigned long long g_mlock2_calls = 0;
static _Atomic unsigned long long g_mmap_locked_calls = 0;
#endif

/* 0 = uninit, 1 = initializing, 2 = stderr (unset/empty), 3 = cached file path */
static _Atomic int g_log_state = 0;
static char g_log_path[4096];

static int gx_write_all(int fd, const char *buf, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        ssize_t w = write(fd, buf + offset, len - offset);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        offset += (size_t)w;
    }
    return 0;
}

static int gx_append_str(char *buf, size_t cap, size_t *pos, const char *s) {
    while (*s != '\0') {
        if (*pos >= cap) {
            return 0;
        }
        buf[*pos] = *s;
        (*pos)++;
        s++;
    }
    return 1;
}

static int gx_append_u64(char *buf, size_t cap, size_t *pos, unsigned long long val) {
    char tmp[24];
    size_t n = 0;
    if (val == 0) {
        tmp[n++] = '0';
    } else {
        while (val > 0) {
            tmp[n++] = (char)('0' + (val % 10ULL));
            val /= 10ULL;
        }
    }
    if (*pos + n > cap) {
        return 0;
    }
    while (n > 0) {
        n--;
        buf[*pos] = tmp[n];
        (*pos)++;
    }
    return 1;
}

static int gx_append_pid(char *buf, size_t cap, size_t *pos, pid_t pid) {
    long long v = (long long)pid;
    unsigned long long u;
    if (v < 0) {
        if (!gx_append_str(buf, cap, pos, "-")) {
            return 0;
        }
        u = (unsigned long long)(-(v + 1)) + 1ULL;
    } else {
        u = (unsigned long long)v;
    }
    return gx_append_u64(buf, cap, pos, u);
}

static void gx_fail_errno(const char *msg, int err) {
    char buf[160];
    size_t pos = 0;
    if (gx_append_str(buf, sizeof(buf), &pos, msg) &&
        gx_append_str(buf, sizeof(buf), &pos, " (errno=") &&
        gx_append_u64(buf, sizeof(buf), &pos, (unsigned long long)(err >= 0 ? err : 0)) &&
        gx_append_str(buf, sizeof(buf), &pos, ")\n")) {
        (void)gx_write_all(STDERR_FILENO, buf, pos);
    }
    _exit(98);
}

static void gx_init_log_path(void) {
    int state = atomic_load_explicit(&g_log_state, memory_order_acquire);
    if (state >= 2) {
        return;
    }
    int expected = 0;
    if (atomic_compare_exchange_strong(&g_log_state, &expected, 1)) {
        const char *env = getenv("GUANXI_MLOCK_LOG");
        if (env != NULL && env[0] != '\0') {
            size_t i = 0;
            while (env[i] != '\0') {
                if (i + 1 >= sizeof(g_log_path)) {
                    gx_fail_errno("storage_mlock_probe: GUANXI_MLOCK_LOG path too long", ENAMETOOLONG);
                }
                g_log_path[i] = env[i];
                i++;
            }
            g_log_path[i] = '\0';
            atomic_store_explicit(&g_log_state, 3, memory_order_release);
        } else {
            atomic_store_explicit(&g_log_state, 2, memory_order_release);
        }
        return;
    }
    while (atomic_load_explicit(&g_log_state, memory_order_acquire) == 1) {
    }
}

static void gx_emit_event(
    const char *platform,
    const char *event,
    const char *call_name,
    unsigned long long m,
    unsigned long long u,
    unsigned long long m2,
    unsigned long long ma,
    unsigned long long ua,
    unsigned long long ml
) {
    int saved_errno = errno;
    char buf[512];
    size_t pos = 0;
    int ok = 1;

    gx_init_log_path();

    ok = ok && gx_append_str(buf, sizeof(buf), &pos, "{\"platform\":\"");
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, platform);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, "\",\"pid\":");
    ok = ok && gx_append_pid(buf, sizeof(buf), &pos, getpid());
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"ppid\":");
    ok = ok && gx_append_pid(buf, sizeof(buf), &pos, getppid());
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"event\":\"");
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, event);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, "\"");
    if (call_name != NULL) {
        ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"call\":\"");
        ok = ok && gx_append_str(buf, sizeof(buf), &pos, call_name);
        ok = ok && gx_append_str(buf, sizeof(buf), &pos, "\"");
    }
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"mlock_calls\":");
    ok = ok && gx_append_u64(buf, sizeof(buf), &pos, m);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"munlock_calls\":");
    ok = ok && gx_append_u64(buf, sizeof(buf), &pos, u);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"mlock2_calls\":");
    ok = ok && gx_append_u64(buf, sizeof(buf), &pos, m2);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"mlockall_calls\":");
    ok = ok && gx_append_u64(buf, sizeof(buf), &pos, ma);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"munlockall_calls\":");
    ok = ok && gx_append_u64(buf, sizeof(buf), &pos, ua);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, ",\"mmap_locked_calls\":");
    ok = ok && gx_append_u64(buf, sizeof(buf), &pos, ml);
    ok = ok && gx_append_str(buf, sizeof(buf), &pos, "}\n");
    if (!ok) {
        gx_fail_errno("storage_mlock_probe: NDJSON buffer overflow", EMSGSIZE);
    }

    int fd = STDERR_FILENO;
    int close_fd = 0;
    if (atomic_load_explicit(&g_log_state, memory_order_acquire) == 3) {
        do {
            fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) {
            gx_fail_errno("storage_mlock_probe: failed to open GUANXI_MLOCK_LOG", errno);
        }
        close_fd = 1;
    }

    if (gx_write_all(fd, buf, pos) < 0) {
        int write_err = errno;
        if (close_fd) {
            (void)close(fd);
            gx_fail_errno("storage_mlock_probe: failed to write GUANXI_MLOCK_LOG", write_err);
        }
    }

    if (close_fd) {
        (void)close(fd);
    }
    errno = saved_errno;
}

#if defined(__APPLE__)
static int gx_mlock(const void *addr, size_t len) {
    unsigned long long m = atomic_fetch_add(&g_mlock_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "macos",
        "call",
        "mlock",
        m,
        atomic_load(&g_munlock_calls),
        0ULL,
        atomic_load(&g_mlockall_calls),
        atomic_load(&g_munlockall_calls),
        0ULL
    );
    return mlock(addr, len);
}

static int gx_munlock(const void *addr, size_t len) {
    unsigned long long u = atomic_fetch_add(&g_munlock_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "macos",
        "call",
        "munlock",
        atomic_load(&g_mlock_calls),
        u,
        0ULL,
        atomic_load(&g_mlockall_calls),
        atomic_load(&g_munlockall_calls),
        0ULL
    );
    return munlock(addr, len);
}

static int gx_mlockall(int flags) {
    unsigned long long ma = atomic_fetch_add(&g_mlockall_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "macos",
        "call",
        "mlockall",
        atomic_load(&g_mlock_calls),
        atomic_load(&g_munlock_calls),
        0ULL,
        ma,
        atomic_load(&g_munlockall_calls),
        0ULL
    );
    return mlockall(flags);
}

static int gx_munlockall(void) {
    unsigned long long ua = atomic_fetch_add(&g_munlockall_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "macos",
        "call",
        "munlockall",
        atomic_load(&g_mlock_calls),
        atomic_load(&g_munlock_calls),
        0ULL,
        atomic_load(&g_mlockall_calls),
        ua,
        0ULL
    );
    return munlockall();
}

typedef struct gx_interpose {
    const void *replacement;
    const void *replacee;
} gx_interpose_t;

__attribute__((used, section("__DATA,__interpose")))
static const gx_interpose_t gx_interposers[] = {
    { (const void *)gx_mlock, (const void *)mlock },
    { (const void *)gx_munlock, (const void *)munlock },
    { (const void *)gx_mlockall, (const void *)mlockall },
    { (const void *)gx_munlockall, (const void *)munlockall },
};

__attribute__((constructor))
static void gx_report_start(void) {
    gx_init_log_path();
    gx_emit_event("macos", "start", NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL);
}

__attribute__((destructor))
static void gx_report_mlock(void) {
    gx_emit_event(
        "macos",
        "exit",
        NULL,
        atomic_load(&g_mlock_calls),
        atomic_load(&g_munlock_calls),
        0ULL,
        atomic_load(&g_mlockall_calls),
        atomic_load(&g_munlockall_calls),
        0ULL
    );
}
#else
static _Atomic(void *) g_real_mlock = NULL;
static _Atomic(void *) g_real_munlock = NULL;
static _Atomic(void *) g_real_mlock2 = NULL;
static _Atomic(void *) g_real_mlockall = NULL;
static _Atomic(void *) g_real_munlockall = NULL;
#ifdef MAP_LOCKED
static _Atomic(void *) g_real_mmap = NULL;
static _Thread_local int g_in_mmap = 0;
#endif

static void *gx_resolve_sym(_Atomic(void *) *slot, const char *name) {
    void *sym = atomic_load_explicit(slot, memory_order_acquire);
    if (sym == NULL) {
        sym = dlsym(RTLD_NEXT, name);
        if (sym != NULL) {
            atomic_store_explicit(slot, sym, memory_order_release);
        }
    }
    return sym;
}

static void gx_init_real_syms(void) {
    (void)gx_resolve_sym(&g_real_mlock, "mlock");
    (void)gx_resolve_sym(&g_real_munlock, "munlock");
    (void)gx_resolve_sym(&g_real_mlock2, "mlock2");
    (void)gx_resolve_sym(&g_real_mlockall, "mlockall");
    (void)gx_resolve_sym(&g_real_munlockall, "munlockall");
#ifdef MAP_LOCKED
    g_in_mmap = 1;
    (void)gx_resolve_sym(&g_real_mmap, "mmap");
    g_in_mmap = 0;
#endif
}

int mlock(const void *addr, size_t len) {
    int saved_errno = errno;
    unsigned long long m = atomic_fetch_add(&g_mlock_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "linux",
        "call",
        "mlock",
        m,
        atomic_load(&g_munlock_calls),
        atomic_load(&g_mlock2_calls),
        atomic_load(&g_mlockall_calls),
        atomic_load(&g_munlockall_calls),
        atomic_load(&g_mmap_locked_calls)
    );
    int (*real_mlock)(const void *, size_t) =
        (int (*)(const void *, size_t))gx_resolve_sym(&g_real_mlock, "mlock");
    if (!real_mlock) {
        errno = ENOSYS;
        return -1;
    }
    errno = saved_errno;
    return real_mlock(addr, len);
}

int munlock(const void *addr, size_t len) {
    int saved_errno = errno;
    unsigned long long u = atomic_fetch_add(&g_munlock_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "linux",
        "call",
        "munlock",
        atomic_load(&g_mlock_calls),
        u,
        atomic_load(&g_mlock2_calls),
        atomic_load(&g_mlockall_calls),
        atomic_load(&g_munlockall_calls),
        atomic_load(&g_mmap_locked_calls)
    );
    int (*real_munlock)(const void *, size_t) =
        (int (*)(const void *, size_t))gx_resolve_sym(&g_real_munlock, "munlock");
    if (!real_munlock) {
        errno = ENOSYS;
        return -1;
    }
    errno = saved_errno;
    return real_munlock(addr, len);
}

int mlock2(const void *addr, size_t len, unsigned int flags) {
    int saved_errno = errno;
    unsigned long long m2 = atomic_fetch_add(&g_mlock2_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "linux",
        "call",
        "mlock2",
        atomic_load(&g_mlock_calls),
        atomic_load(&g_munlock_calls),
        m2,
        atomic_load(&g_mlockall_calls),
        atomic_load(&g_munlockall_calls),
        atomic_load(&g_mmap_locked_calls)
    );
    int (*real_mlock2)(const void *, size_t, unsigned int) =
        (int (*)(const void *, size_t, unsigned int))gx_resolve_sym(&g_real_mlock2, "mlock2");
    if (!real_mlock2) {
        errno = ENOSYS;
        return -1;
    }
    errno = saved_errno;
    return real_mlock2(addr, len, flags);
}

int mlockall(int flags) {
    int saved_errno = errno;
    unsigned long long ma = atomic_fetch_add(&g_mlockall_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "linux",
        "call",
        "mlockall",
        atomic_load(&g_mlock_calls),
        atomic_load(&g_munlock_calls),
        atomic_load(&g_mlock2_calls),
        ma,
        atomic_load(&g_munlockall_calls),
        atomic_load(&g_mmap_locked_calls)
    );
    int (*real_mlockall)(int) =
        (int (*)(int))gx_resolve_sym(&g_real_mlockall, "mlockall");
    if (!real_mlockall) {
        errno = ENOSYS;
        return -1;
    }
    errno = saved_errno;
    return real_mlockall(flags);
}

int munlockall(void) {
    int saved_errno = errno;
    unsigned long long ua = atomic_fetch_add(&g_munlockall_calls, 1ULL) + 1ULL;
    gx_emit_event(
        "linux",
        "call",
        "munlockall",
        atomic_load(&g_mlock_calls),
        atomic_load(&g_munlock_calls),
        atomic_load(&g_mlock2_calls),
        atomic_load(&g_mlockall_calls),
        ua,
        atomic_load(&g_mmap_locked_calls)
    );
    int (*real_munlockall)(void) =
        (int (*)(void))gx_resolve_sym(&g_real_munlockall, "munlockall");
    if (!real_munlockall) {
        errno = ENOSYS;
        return -1;
    }
    errno = saved_errno;
    return real_munlockall();
}

#ifdef MAP_LOCKED
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
    int saved_errno = errno;
    if ((flags & MAP_LOCKED) != 0 && !g_in_mmap) {
        g_in_mmap = 1;
        unsigned long long ml = atomic_fetch_add(&g_mmap_locked_calls, 1ULL) + 1ULL;
        gx_emit_event(
            "linux",
            "call",
            "mmap(MAP_LOCKED)",
            atomic_load(&g_mlock_calls),
            atomic_load(&g_munlock_calls),
            atomic_load(&g_mlock2_calls),
            atomic_load(&g_mlockall_calls),
            atomic_load(&g_munlockall_calls),
            ml
        );
        g_in_mmap = 0;
    }
    void *(*real_mmap)(void *, size_t, int, int, int, off_t) =
        (void *(*)(void *, size_t, int, int, int, off_t))atomic_load_explicit(
            &g_real_mmap, memory_order_acquire
        );
    if (!real_mmap) {
        if (g_in_mmap) {
#if defined(SYS_mmap) && defined(__LP64__)
            errno = saved_errno;
            return (void *)syscall(SYS_mmap, addr, length, prot, flags, fd, offset);
#else
            errno = ENOSYS;
            return MAP_FAILED;
#endif
        }
        g_in_mmap = 1;
        void *sym = dlsym(RTLD_NEXT, "mmap");
        g_in_mmap = 0;
        if (!sym) {
            errno = ENOSYS;
            return MAP_FAILED;
        }
        atomic_store_explicit(&g_real_mmap, sym, memory_order_release);
        real_mmap = (void *(*)(void *, size_t, int, int, int, off_t))sym;
    }
    errno = saved_errno;
    return real_mmap(addr, length, prot, flags, fd, offset);
}
#endif

__attribute__((constructor))
static void gx_report_start(void) {
    gx_init_log_path();
    gx_init_real_syms();
    gx_emit_event("linux", "start", NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL);
}

__attribute__((destructor))
static void gx_report_mlock(void) {
    gx_emit_event(
        "linux",
        "exit",
        NULL,
        atomic_load(&g_mlock_calls),
        atomic_load(&g_munlock_calls),
        atomic_load(&g_mlock2_calls),
        atomic_load(&g_mlockall_calls),
        atomic_load(&g_munlockall_calls),
        atomic_load(&g_mmap_locked_calls)
    );
}
#endif
#else
#error "storage_mlock_probe.c supports macOS and Linux only; Windows VirtualLock requires a separate probe."
#endif
