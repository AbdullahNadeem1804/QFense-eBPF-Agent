/*
 * QFense CO-RE crypto agent.
 *
 * Phase 2 integrates the container-local OpenSSL discovery POC into the real
 * agent. The host libcrypto.so.3 attachment is preserved. A periodic /proc
 * scan discovers additional libcrypto.so.3 objects mapped by processes in
 * containers, verifies their (device, inode) identity through
 * /proc/<pid>/map_files, and attaches one uprobe set per unique library object.
 *
 * The attachment model is inode-wide (pid = -1) with one bpf_cookie per
 * library object. Deduplication by (device, inode) is therefore correct: one
 * link set covers every process mapping that exact inode. Separate links are
 * created for separate inodes, including identical library content in two
 * containers.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <limits.h>
#include <regex.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "probe.skel.h"
#include "probe.h"
#include "adapters/adapter.h"

#define MAX_LIBRARIES 256
#define MAX_SEEN_LIBRARIES 1024
#define MAX_PROCESS_CACHE 1024
#define MAX_REPORTS 128
#define DEFAULT_SCAN_INTERVAL_MS 3000
#define DEFAULT_GRACE_SECONDS 15
#define DEFAULT_MAX_LIBRARIES 128
#define PROCESS_CACHE_SECONDS 600
#define REPORT_REPEAT_SECONDS 60
#define START_TIME_TOLERANCE_NS 1000000000ULL
#define UNRESOLVED "UNRESOLVED"

static volatile bool exiting = false;

/* Phase 0/1 provenance. event_id is unique per emitted event. */
static unsigned long long event_seq = 0;
static char g_source[128] = "unknown";
static char g_node[256] = "unknown";
static char g_agent_instance[256] = "unknown";
static char g_event_prefix[64] = "agent";

/* Phase 4 target identity lives in adapters/adapter.h (struct qf_lib).
 * The loader keeps the registry, discovery and identity logic. */

struct process_identity {
    int pid;
    unsigned long long start_ns;
    bool valid;
    char container_id[128];
    char container_short[32];
    char pod_uid[64];
    time_t last_seen;
};

struct report_key {
    char key[1024];
    time_t last_seen;
};

static struct qf_lib g_libraries[MAX_LIBRARIES];
static uint32_t g_next_library_id = 1;
static int g_max_libraries = DEFAULT_MAX_LIBRARIES;
static bool g_have_host_identity = false;
static dev_t g_host_dev = 0;
static ino_t g_host_ino = 0;
static bool g_have_exclude_devino = false;
static dev_t g_exclude_dev = 0;
static ino_t g_exclude_ino = 0;
static struct process_identity g_process_cache[MAX_PROCESS_CACHE];
static struct report_key g_reports[MAX_REPORTS];

static regex_t g_container_regex;
static regex_t g_leaf_regex;
static regex_t g_pod_regex;
static bool g_regex_ready = false;

static void sig_handler(int sig) {
    (void)sig;
    exiting = true;
}

static void copy_env(const char *name, char *dst, size_t dst_sz,
                     const char *fallback) {
    const char *v = getenv(name);
    if (!v || v[0] == '\0') v = fallback;
    if (!v) v = "unknown";
    strncpy(dst, v, dst_sz - 1);
    dst[dst_sz - 1] = '\0';
}

static void sanitize_token(const char *src, char *dst, size_t dst_sz) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isalnum(c) || c == '-' || c == '_') dst[j++] = (char)c;
    }
    dst[j] = '\0';
    if (j == 0) snprintf(dst, dst_sz, "agent");
}

static void init_provenance(void) {
    char boot_id[64] = "";
    char boot8[9] = "noboot";
    FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (f) {
        if (fgets(boot_id, sizeof(boot_id), f)) {
            boot_id[strcspn(boot_id, "\r\n")] = '\0';
            if (strlen(boot_id) >= 8) {
                memcpy(boot8, boot_id, 8);
                boot8[8] = '\0';
            }
        }
        fclose(f);
    }
    char default_instance[128];
    snprintf(default_instance, sizeof(default_instance), "agent-%s-%d", boot8,
             (int)getpid());
    copy_env("QFENSE_AGENT_INSTANCE", g_agent_instance, sizeof(g_agent_instance),
             default_instance);
    copy_env("QFENSE_SOURCE", g_source, sizeof(g_source), "unknown");
    copy_env("QFENSE_NODE_NAME", g_node, sizeof(g_node), "unknown");
    sanitize_token(g_agent_instance, g_event_prefix, sizeof(g_event_prefix));
}

static void print_json_string(FILE *out, const char *s) {
    if (!s) s = "";
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        switch (*p) {
        case '"': fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\b': fputs("\\b", out); break;
        case '\f': fputs("\\f", out); break;
        case '\n': fputs("\\n", out); break;
        case '\r': fputs("\\r", out); break;
        case '\t': fputs("\\t", out); break;
        default:
            if (*p < 0x20) fprintf(out, "\\u%04x", *p);
            else fputc(*p, out);
        }
    }
    fputc('"', out);
}

/* ------------------------------------------------------------------ */
/* Rate-limited unsupported/error reporting                           */
/* ------------------------------------------------------------------ */

static bool should_report(const char *key) {
    time_t now = time(NULL);
    struct report_key *slot = NULL;
    struct report_key *oldest = NULL;
    for (int i = 0; i < MAX_REPORTS; i++) {
        if (g_reports[i].key[0] == '\0') {
            slot = &g_reports[i];
            break;
        }
        if (strcmp(g_reports[i].key, key) == 0) {
            slot = &g_reports[i];
            break;
        }
        if (!oldest || g_reports[i].last_seen < oldest->last_seen)
            oldest = &g_reports[i];
    }
    if (!slot) slot = oldest;
    if (!slot) return true;
    if (slot->last_seen != 0 && now - slot->last_seen < REPORT_REPEAT_SECONDS)
        return false;
    snprintf(slot->key, sizeof(slot->key), "%s", key);
    slot->last_seen = now;
    return true;
}

static void report_unsupported(const char *fmt, ...) {
    char detail[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(detail, sizeof(detail), fmt, args);
    va_end(args);
    if (!should_report(detail)) return;
    fprintf(stderr, "[unsupported] %s\n", detail);
    fflush(stderr);
}

void qf_report(const char *fmt, ...) {
    char detail[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(detail, sizeof(detail), fmt, args);
    va_end(args);
    report_unsupported("%s", detail);
}

/* ------------------------------------------------------------------ */
/* cgroup / process identity                                          */
/* ------------------------------------------------------------------ */

static void init_identity_regexes(void) {
    if (g_regex_ready) return;
    regcomp(&g_container_regex,
            "(docker|containerd|cri-containerd|cri-o)-([0-9a-fA-F]{64})",
            REG_EXTENDED | REG_NEWLINE);
    regcomp(&g_leaf_regex, "/([0-9a-fA-F]{64})(\\.scope)?([[:space:]]|$)",
            REG_EXTENDED | REG_NEWLINE);
    regcomp(&g_pod_regex,
            "pod([0-9a-fA-F]{8}[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{4}"
            "[-_][0-9a-fA-F]{4}[-_][0-9a-fA-F]{12})",
            REG_EXTENDED | REG_NEWLINE);
    g_regex_ready = true;
}

static void extract_container_id(const char *text, char *out, size_t out_sz) {
    regmatch_t match[3];
    snprintf(out, out_sz, "%s", UNRESOLVED);
    if (regexec(&g_container_regex, text, 3, match, 0) == 0 &&
        match[2].rm_so >= 0) {
        size_t len = (size_t)(match[2].rm_eo - match[2].rm_so);
        if (len >= out_sz) len = out_sz - 1;
        memcpy(out, text + match[2].rm_so, len);
        out[len] = '\0';
        return;
    }
    if (regexec(&g_leaf_regex, text, 3, match, 0) == 0 &&
        match[1].rm_so >= 0) {
        size_t len = (size_t)(match[1].rm_eo - match[1].rm_so);
        if (len >= out_sz) len = out_sz - 1;
        memcpy(out, text + match[1].rm_so, len);
        out[len] = '\0';
    }
}

static void extract_pod_uid(const char *text, char *out, size_t out_sz) {
    regmatch_t match[2];
    snprintf(out, out_sz, "%s", UNRESOLVED);
    if (regexec(&g_pod_regex, text, 2, match, 0) == 0 &&
        match[1].rm_so >= 0) {
        size_t len = (size_t)(match[1].rm_eo - match[1].rm_so);
        if (len >= out_sz) len = out_sz - 1;
        for (size_t i = 0; i < len; i++) {
            char c = text[match[1].rm_so + i];
            if (c == '_') c = '-';
            out[i] = (char)tolower((unsigned char)c);
        }
        out[len] = '\0';
    }
}

static bool looks_like_host_cgroup(const char *text) {
    static const char *host_prefixes[] = {
        "/system.slice", "/user.slice", "/init.scope", "/machine.slice",
    };
    for (size_t i = 0; i < sizeof(host_prefixes) / sizeof(host_prefixes[0]);
         i++) {
        if (strstr(text, host_prefixes[i])) return true;
    }
    return false;
}

static void fill_identity_from_cgroup(int pid, const char *text,
                                      struct process_identity *ident) {
    ident->pid = pid;
    extract_container_id(text, ident->container_id,
                         sizeof(ident->container_id));
    extract_pod_uid(text, ident->pod_uid, sizeof(ident->pod_uid));
    if (strcmp(ident->container_id, UNRESOLVED) != 0) {
        snprintf(ident->container_short, sizeof(ident->container_short), "%.12s",
                 ident->container_id);
    } else if (looks_like_host_cgroup(text)) {
        snprintf(ident->container_short, sizeof(ident->container_short),
                 "Host Process");
    } else {
        snprintf(ident->container_short, sizeof(ident->container_short), "%s",
                 UNRESOLVED);
    }
    ident->valid = true;
}

static int read_tgid(int pid, int *tgid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[512];
    int value = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "Tgid:", 5) == 0) {
            if (sscanf(line + 5, "%d", &value) != 1) value = -1;
            break;
        }
    }
    fclose(f);
    if (tgid) *tgid = value;
    return value > 0 ? 0 : -1;
}

static unsigned long long read_process_start_ns(int pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[4096];
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return 0;
    }
    fclose(f);

    char *end = strrchr(line, ')');
    if (!end) return 0;
    char *save = NULL;
    char *token = strtok_r(end + 1, " ", &save);
    int field = 2; /* pid and comm have been consumed */
    while (token) {
        field++;
        if (field == 22) {
            unsigned long long ticks = strtoull(token, NULL, 10);
            long hz = sysconf(_SC_CLK_TCK);
            if (hz <= 0) return 0;
            return ticks * 1000000000ULL / (unsigned long long)hz;
        }
        token = strtok_r(NULL, " ", &save);
    }
    return 0;
}

static int read_process_cgroup(int pid, char *out, size_t out_sz) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cgroup", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t used = fread(out, 1, out_sz - 1, f);
    out[used] = '\0';
    fclose(f);
    return 0;
}

static struct process_identity *cache_find(int pid) {
    for (int i = 0; i < MAX_PROCESS_CACHE; i++) {
        if (g_process_cache[i].valid && g_process_cache[i].pid == pid)
            return &g_process_cache[i];
    }
    return NULL;
}

static void cache_store(int pid, unsigned long long start_ns, const char *text) {
    if (pid <= 0 || start_ns == 0 || !text) return;
    struct process_identity *slot = cache_find(pid);
    if (!slot) {
        struct process_identity *oldest = NULL;
        for (int i = 0; i < MAX_PROCESS_CACHE; i++) {
            if (!g_process_cache[i].valid) {
                slot = &g_process_cache[i];
                break;
            }
            if (!oldest || g_process_cache[i].last_seen < oldest->last_seen)
                oldest = &g_process_cache[i];
        }
        if (!slot) slot = oldest;
    }
    if (!slot) return;
    memset(slot, 0, sizeof(*slot));
    slot->pid = pid;
    slot->start_ns = start_ns;
    fill_identity_from_cgroup(pid, text, slot);
    slot->last_seen = time(NULL);
}

static bool starts_match(unsigned long long a, unsigned long long b) {
    if (a == 0 || b == 0) return false;
    unsigned long long diff = a > b ? a - b : b - a;
    return diff <= START_TIME_TOLERANCE_NS;
}

static void unresolved_identity(int pid, struct process_identity *ident) {
    memset(ident, 0, sizeof(*ident));
    ident->pid = pid;
    snprintf(ident->container_id, sizeof(ident->container_id), "%s",
             UNRESOLVED);
    snprintf(ident->container_short, sizeof(ident->container_short), "%s",
             UNRESOLVED);
    snprintf(ident->pod_uid, sizeof(ident->pod_uid), "%s", UNRESOLVED);
}

static void resolve_process_identity(int pid, unsigned long long event_start_ns,
                                     struct process_identity *ident) {
    unresolved_identity(pid, ident);
    if (pid <= 0) return;

    unsigned long long live_start = read_process_start_ns(pid);
    if (live_start != 0 && starts_match(live_start, event_start_ns)) {
        char cgroup[4096];
        if (read_process_cgroup(pid, cgroup, sizeof(cgroup)) == 0) {
            fill_identity_from_cgroup(pid, cgroup, ident);
            ident->start_ns = event_start_ns;
            ident->last_seen = time(NULL);
            cache_store(pid, live_start, cgroup);
            return;
        }
    }

    struct process_identity *cached = cache_find(pid);
    if (cached && starts_match(cached->start_ns, event_start_ns)) {
        *ident = *cached;
        ident->last_seen = time(NULL);
        return;
    }

    /* A live process with a different start time is PID reuse. A missing
     * process is not evidence for any container; both stay UNRESOLVED. */
}

static void refresh_process_cache(int pid) {
    unsigned long long start = read_process_start_ns(pid);
    if (start == 0) return;
    char cgroup[4096];
    if (read_process_cgroup(pid, cgroup, sizeof(cgroup)) != 0) return;
    cache_store(pid, start, cgroup);
}

/* ------------------------------------------------------------------ */
/* ELF symbols and uprobes                                            */
/* ------------------------------------------------------------------ */

static struct bpf_link *attach_uprobe_checked(struct bpf_program *prog,
                                               bool retprobe, const char *path,
                                               size_t offset, uint64_t cookie,
                                               const char *label) {
    struct bpf_uprobe_opts opts = {
        .sz = sizeof(opts),
        .bpf_cookie = cookie,
        .retprobe = retprobe,
    };
    errno = 0;
    struct bpf_link *link =
        bpf_program__attach_uprobe_opts(prog, -1, path, offset, &opts);
    long err = libbpf_get_error(link);
    if (err) {
        report_unsupported(
            "attach %s failed path=%s offset=0x%zx cookie=%llu: %s", label,
            path, offset, (unsigned long long)cookie, strerror((int)-err));
        return NULL;
    }
    return link;
}

static void destroy_attachment(struct qf_lib *lib, const char *reason) {
    for (int i = 0; i < lib->link_count; i++) {
        if (lib->links[i]) bpf_link__destroy(lib->links[i]);
    }
    fprintf(stderr,
            "[detach] adapter=%s id=%u dev=%llu ino=%llu pid=%d path=%s "
            "mapped=%s host=%d reason=%s\n",
            lib->adapter ? lib->adapter->name : "?",
            lib->id, (unsigned long long)lib->dev,
            (unsigned long long)lib->ino, lib->representative_pid,
            lib->map_path, lib->mapped_name, lib->is_host ? 1 : 0,
            reason ? reason : "unknown");
    fflush(stderr);
    memset(lib, 0, sizeof(*lib));
}

/*
 * Registry/attachment helpers exposed to adapters. An adapter resolves the
 * symbols it can prove exist and calls qf_attach_probe() for each one; a
 * missing symbol makes attachment fail instead of being replaced with a
 * guessed offset.
 */
struct qf_lib *qf_registry_find(const struct qf_adapter *adapter, dev_t dev,
                                ino_t ino) {
    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (g_libraries[i].active && g_libraries[i].adapter == adapter &&
            g_libraries[i].dev == dev && g_libraries[i].ino == ino)
            return &g_libraries[i];
    }
    return NULL;
}

struct qf_lib *qf_registry_alloc(const struct qf_adapter *adapter) {
    for (int i = 0; i < g_max_libraries && i < MAX_LIBRARIES; i++) {
        if (!g_libraries[i].active) {
            memset(&g_libraries[i], 0, sizeof(g_libraries[i]));
            g_libraries[i].adapter = adapter;
            return &g_libraries[i];
        }
    }
    return NULL;
}

void qf_registry_destroy(struct qf_lib *lib, const char *reason) {
    destroy_attachment(lib, reason);
}

void qf_set_probe_name(struct qf_lib *lib, uint32_t index, const char *name) {
    if (index >= QF_MAX_PROBES) return;
    snprintf(lib->probe_names[index], QF_PROBE_NAME_LEN, "%s", name);
}

int qf_attach_probe_cookie(struct qf_lib *lib, struct bpf_program *program,
                           bool retprobe, const char *path, size_t offset,
                           uint64_t cookie, const char *label) {
    if (!lib || !program || lib->link_count >= QF_MAX_LINKS) return -1;
    struct bpf_link *link = attach_uprobe_checked(
        program, retprobe, path, offset, cookie, label);
    if (!link) return -1;
    lib->links[lib->link_count++] = link;
    return 0;
}

int qf_attach_probe(struct qf_lib *lib, struct bpf_program *program,
                    bool retprobe, const char *path, size_t offset,
                    uint32_t probe_index, const char *label) {
    uint64_t cookie = ((uint64_t)(probe_index & 0xffU) << 16) |
                      (uint64_t)(lib->id & 0xffffU);
    return qf_attach_probe_cookie(lib, program, retprobe, path, offset, cookie,
                                  label);
}

static int install_attachment(struct probe_bpf *skel,
                              const struct qf_adapter *adapter,
                              struct qf_lib *lib,
                              const struct qf_seen *seen, bool is_host) {
    uint32_t id = g_next_library_id++;
    if (id == 0) id = g_next_library_id++;

    lib->id = id;
    lib->dev = seen->dev;
    lib->ino = seen->ino;
    lib->size = seen->size;
    lib->mtime = seen->mtime;
    lib->representative_pid = seen->pid;
    lib->last_seen = time(NULL);
    lib->is_host = is_host;
    lib->adapter = adapter;
    snprintf(lib->map_path, sizeof(lib->map_path), "%s", seen->map_path);
    snprintf(lib->mapped_name, sizeof(lib->mapped_name), "%s",
             seen->mapped_name);

    int attach_rc;
    if (adapter == &qf_adapter_go)
        attach_rc = qf_go_attach(skel, lib, seen);
    else if (adapter->attach)
        attach_rc = adapter->attach(skel, lib, seen);
    else
        attach_rc = -1;
    if (attach_rc != 0) {
        destroy_attachment(lib, "attach_failed");
        return -1;
    }

    lib->active = true;
    fprintf(stderr,
            "[attach] adapter=%s id=%u dev=%llu ino=%llu pid=%d map_path=%s "
            "mapped=%s probes=%d host=%d\n",
            adapter->name, lib->id, (unsigned long long)lib->dev,
            (unsigned long long)lib->ino, lib->representative_pid,
            lib->map_path, lib->mapped_name, lib->link_count,
            is_host ? 1 : 0);
    fflush(stderr);
    return 0;
}

/* ------------------------------------------------------------------ */
/* /proc discovery                                                     */
/* ------------------------------------------------------------------ */

static int is_numeric_name(const char *s) {
    if (!*s) return 0;
    for (const char *p = s; *p; p++)
        if (!isdigit((unsigned char)*p)) return 0;
    return 1;
}

static int parse_maps_line(const char *line, unsigned long long *start,
                           unsigned long long *end, unsigned long long *inode,
                           unsigned int *maj, unsigned int *min, char *mapped,
                           size_t mapped_sz) {
    unsigned long long offset;
    char perms[8];
    int consumed = 0;
    if (sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %n", start, end, perms,
               &offset, maj, min, inode, &consumed) != 7 ||
        consumed <= 0)
        return -1;
    const char *path = line + consumed;
    while (*path == ' ') path++;
    if (*path == '\0') return -1;
    snprintf(mapped, mapped_sz, "%s", path);
    mapped[strcspn(mapped, "\r\n")] = '\0';
    return 0;
}

static int collect_seen(const char *libname, struct qf_seen *seen,
                        int max_seen) {
    int count = 0;
    DIR *proc = opendir("/proc");
    if (!proc) {
        report_unsupported("cannot scan /proc: %s", strerror(errno));
        return -1;
    }

    struct dirent *de;
    while ((de = readdir(proc)) != NULL && count < max_seen) {
        if (!is_numeric_name(de->d_name)) continue;
        int pid = atoi(de->d_name);
        int tgid = -1;
        if (read_tgid(pid, &tgid) != 0 || tgid != pid) continue;

        char maps_path[64];
        snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
        FILE *maps = fopen(maps_path, "r");
        if (!maps) {
            report_unsupported("pid=%d maps_unreadable: %s", pid,
                               strerror(errno));
            continue;
        }

        char line[PATH_MAX + 512];
        while (fgets(line, sizeof(line), maps) != NULL && count < max_seen) {
            if (!strstr(line, libname)) continue;
            unsigned long long start = 0, end = 0, inode = 0;
            unsigned int maj = 0, min = 0;
            char mapped[PATH_MAX];
            if (parse_maps_line(line, &start, &end, &inode, &maj, &min, mapped,
                                sizeof(mapped)) != 0)
                continue;
            if (inode == 0) continue;
            if (strstr(mapped, " (deleted)")) {
                report_unsupported("pid=%d mapped=%s deleted_mapping", pid,
                                   mapped);
                continue;
            }

            char map_file[128];
            snprintf(map_file, sizeof(map_file),
                     "/proc/%d/map_files/%llx-%llx", pid, start, end);
            struct stat st;
            if (stat(map_file, &st) != 0) {
                report_unsupported("pid=%d mapped=%s map_files_unreadable: %s",
                                   pid, mapped, strerror(errno));
                continue;
            }
            if (!S_ISREG(st.st_mode)) {
                report_unsupported("pid=%d mapped=%s not_regular_file", pid,
                                   mapped);
                continue;
            }
            if ((unsigned long long)st.st_ino != inode ||
                major(st.st_dev) != maj || minor(st.st_dev) != min) {
                report_unsupported(
                    "pid=%d mapped=%s identity_mismatch maps=%x:%x:%llu "
                    "stat=%x:%x:%llu",
                    pid, mapped, maj, min, inode, major(st.st_dev),
                    minor(st.st_dev), (unsigned long long)st.st_ino);
                continue;
            }
            if (g_have_host_identity && st.st_dev == g_host_dev &&
                st.st_ino == g_host_ino)
                continue;
            if (g_have_exclude_devino && st.st_dev == g_exclude_dev &&
                st.st_ino == g_exclude_ino)
                continue;

            bool duplicate = false;
            for (int i = 0; i < count; i++) {
                if (seen[i].dev == st.st_dev && seen[i].ino == st.st_ino) {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) continue;

            seen[count].dev = st.st_dev;
            seen[count].ino = st.st_ino;
            seen[count].size = st.st_size;
            seen[count].mtime = st.st_mtime;
            seen[count].pid = pid;
            snprintf(seen[count].map_path, sizeof(seen[count].map_path), "%s",
                     map_file);
            snprintf(seen[count].mapped_name, sizeof(seen[count].mapped_name),
                     "%s", mapped);
            count++;
        }
        fclose(maps);
        refresh_process_cache(pid);
    }
    closedir(proc);
    if (count >= max_seen)
        report_unsupported("seen library table full (%d objects)", max_seen);
    return count;
}

/* ------------------------------------------------------------------ */
/* Library registry and lifecycle                                     */
/* ------------------------------------------------------------------ */

static struct qf_lib *find_by_devino(const struct qf_adapter *adapter,
                                    dev_t dev, ino_t ino) {
    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (g_libraries[i].active && g_libraries[i].adapter == adapter &&
            g_libraries[i].dev == dev && g_libraries[i].ino == ino)
            return &g_libraries[i];
    }
    return NULL;
}

static struct qf_lib *find_by_id(uint32_t id) {
    if (id == 0) return NULL;
    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (g_libraries[i].active && g_libraries[i].id == id)
            return &g_libraries[i];
    }
    return NULL;
}

static void prune_process_cache(void) {
    time_t now = time(NULL);
    for (int i = 0; i < MAX_PROCESS_CACHE; i++) {
        if (g_process_cache[i].valid &&
            now - g_process_cache[i].last_seen > PROCESS_CACHE_SECONDS)
            memset(&g_process_cache[i], 0, sizeof(g_process_cache[i]));
    }
}

/* ------------------------------------------------------------------ */
/* Adapter selection                                                  */
/* ------------------------------------------------------------------ */

static const char *g_openssl_libname = "libcrypto.so.3";
static bool g_adapter_enabled_openssl = true;
static bool g_adapter_enabled_boringssl = true;
static bool g_adapter_enabled_gnutls = true;
static bool g_adapter_enabled_go = true;

static const struct qf_adapter *g_shared_adapters[] = {
    &qf_adapter_openssl,
    &qf_adapter_boringssl,
    &qf_adapter_gnutls,
};

static bool adapter_enabled(const struct qf_adapter *adapter) {
    if (adapter == &qf_adapter_openssl) return g_adapter_enabled_openssl;
    if (adapter == &qf_adapter_boringssl) return g_adapter_enabled_boringssl;
    if (adapter == &qf_adapter_gnutls) return g_adapter_enabled_gnutls;
    if (adapter == &qf_adapter_go) return g_adapter_enabled_go;
    return false;
}

/* ------------------------------------------------------------------ */
/* Shared-library adapter scan                                        */
/* ------------------------------------------------------------------ */

static void scan_adapter(struct probe_bpf *skel,
                         const struct qf_adapter *adapter,
                         int grace_seconds) {
    /* ~8 KiB per entry. Keep the discovery buffer out of the thread stack; a
     * large stack array would exceed the default 8 MiB limit. */
    static struct qf_seen seen[MAX_SEEN_LIBRARIES];
    const char *substr = (adapter == &qf_adapter_openssl)
                             ? g_openssl_libname
                             : adapter->lib_substr;
    int seen_count = collect_seen(substr, seen, MAX_SEEN_LIBRARIES);
    if (seen_count < 0) return;

    time_t now = time(NULL);
    for (int i = 0; i < seen_count; i++) {
        /* Path substring discovery can find another library with the same
         * prefix (for example libcrypto.so.3 for the BoringSSL adapter). The
         * adapter's own ELF inspection is the authority. */
        if (adapter->identify && !adapter->identify(seen[i].map_path))
            continue;

        struct qf_lib *lib = find_by_devino(adapter, seen[i].dev, seen[i].ino);
        if (lib && (lib->size != seen[i].size ||
                    lib->mtime != seen[i].mtime)) {
            /* Inode reuse or an in-place library replacement. The old
             * attachment was bound to a different object, so it must not be
             * reused just because the inode number matches. */
            destroy_attachment(lib, "library_object_changed");
            lib = NULL;
        }
        if (lib) {
            lib->last_seen = now;
            lib->representative_pid = seen[i].pid;
            continue;
        }
        struct qf_lib *slot = qf_registry_alloc(adapter);
        if (!slot) {
            report_unsupported("attachment table full (%d active)",
                               g_max_libraries);
            continue;
        }
        if (install_attachment(skel, adapter, slot, &seen[i], false) != 0) {
            slot->active = false;
        }
    }

    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (!g_libraries[i].active) continue;
        if (g_libraries[i].adapter != adapter) continue;
        /* The host library is attached explicitly at startup and is never part
         * of the /proc discovery set, so the container grace window must not
         * detach it. */
        if (g_libraries[i].is_host) {
            g_libraries[i].last_seen = now;
            continue;
        }
        if (now - g_libraries[i].last_seen > grace_seconds)
            destroy_attachment(&g_libraries[i], "not_seen_within_grace");
    }
    prune_process_cache();
}

/* ------------------------------------------------------------------ */
/* Go static-binary discovery                                         */
/* ------------------------------------------------------------------ */

#define GO_CACHE_SIZE 512
#define GO_CACHE_SECONDS 600

struct go_binary_cache {
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime;
    bool is_go;
    bool supported;
    bool reported;
    time_t last_seen;
};

static struct go_binary_cache g_go_cache[GO_CACHE_SIZE];

static struct go_binary_cache *go_cache_lookup(dev_t dev, ino_t ino,
                                                off_t size, time_t mtime) {
    struct go_binary_cache *oldest = NULL;
    for (int i = 0; i < GO_CACHE_SIZE; i++) {
        struct go_binary_cache *entry = &g_go_cache[i];
        if (entry->ino == ino && entry->dev == dev) {
            if (entry->size == size && entry->mtime == mtime) return entry;
            /* Same inode, different object: forget the cached verdict. */
            memset(entry, 0, sizeof(*entry));
            return NULL;
        }
        if (entry->ino == 0) return NULL;
        if (!oldest || entry->last_seen < oldest->last_seen) oldest = entry;
    }
    (void)oldest;
    return NULL;
}

static struct go_binary_cache *go_cache_store(dev_t dev, ino_t ino,
                                               off_t size, time_t mtime,
                                               bool is_go, bool supported) {
    struct go_binary_cache *oldest = NULL;
    struct go_binary_cache *slot = NULL;
    for (int i = 0; i < GO_CACHE_SIZE; i++) {
        if (g_go_cache[i].ino == 0) {
            slot = &g_go_cache[i];
            break;
        }
        if (!oldest || g_go_cache[i].last_seen < oldest->last_seen)
            oldest = &g_go_cache[i];
    }
    if (!slot) slot = oldest;
    if (!slot) return NULL;
    memset(slot, 0, sizeof(*slot));
    slot->dev = dev;
    slot->ino = ino;
    slot->size = size;
    slot->mtime = mtime;
    slot->is_go = is_go;
    slot->supported = supported;
    slot->last_seen = time(NULL);
    return slot;
}

static void go_cache_prune(time_t now) {
    for (int i = 0; i < GO_CACHE_SIZE; i++) {
        if (g_go_cache[i].ino != 0 &&
            now - g_go_cache[i].last_seen > GO_CACHE_SECONDS)
            memset(&g_go_cache[i], 0, sizeof(g_go_cache[i]));
    }
}

/*
 * A Go executable is identified by its ELF layout, not by a file name. Default
 * `go build` output contains .gopclntab; a binary built with -ldflags="-s -w"
 * still contains it, but has no .symtab, so symbol resolution below fails and
 * the adapter reports the binary as unsupported.
 */
static void scan_go(struct probe_bpf *skel, int grace_seconds) {
    static struct qf_seen seen[256];
    int count = 0;
    DIR *proc = opendir("/proc");
    if (!proc) {
        report_unsupported("go: cannot scan /proc: %s", strerror(errno));
        return;
    }

    struct dirent *de;
    while ((de = readdir(proc)) != NULL && count < 256) {
        if (!is_numeric_name(de->d_name)) continue;
        int pid = atoi(de->d_name);
        int tgid = -1;
        if (read_tgid(pid, &tgid) != 0 || tgid != pid) continue;

        char proc_exe[64];
        snprintf(proc_exe, sizeof(proc_exe), "/proc/%d/exe", pid);
        struct stat st;
        if (stat(proc_exe, &st) != 0 || !S_ISREG(st.st_mode)) continue;

        bool duplicate = false;
        for (int i = 0; i < count; i++) {
            if (seen[i].dev == st.st_dev && seen[i].ino == st.st_ino) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;

        struct go_binary_cache *cached =
            go_cache_lookup(st.st_dev, st.st_ino, st.st_size, st.st_mtime);
        if (!cached) {
            bool is_go = qf_elf_has_section(proc_exe, ".gopclntab") ||
                         qf_elf_has_section(proc_exe, ".go.buildinfo");
            bool supported = is_go && qf_go_supports_binary(proc_exe);
            cached = go_cache_store(st.st_dev, st.st_ino, st.st_size,
                                    st.st_mtime, is_go, supported);
        }
        if (!cached) continue;
        cached->last_seen = time(NULL);
        if (!cached->is_go || !cached->supported) {
            if (cached->is_go && !cached->supported && !cached->reported &&
                qf_go_looks_relevant(proc_exe)) {
                /* A stripped Go binary has .gopclntab but no symbol table.
                 * Report a relevant one once and never guess an offset.
                 * Unrelated Go binaries without any target function name are
                 * skipped silently. */
                cached->reported = true;
                char exe[PATH_MAX];
                if (!qf_readlink_exe(pid, exe, sizeof(exe)))
                    snprintf(exe, sizeof(exe), "/proc/%d/exe", pid);
                qf_report("go: relevant binary has no key-generation "
                          "symbols (stripped?) path=/proc/%d/exe exe=%s",
                          pid, exe);
            }
            refresh_process_cache(pid);
            continue;
        }

        char exe[PATH_MAX];
        if (!qf_readlink_exe(pid, exe, sizeof(exe)))
            snprintf(exe, sizeof(exe), "%s", proc_exe);

        seen[count].dev = st.st_dev;
        seen[count].ino = st.st_ino;
        seen[count].size = st.st_size;
        seen[count].mtime = st.st_mtime;
        seen[count].pid = pid;
        snprintf(seen[count].map_path, sizeof(seen[count].map_path), "%s",
                 proc_exe);
        snprintf(seen[count].mapped_name, sizeof(seen[count].mapped_name), "%s",
                 exe);
        count++;
        refresh_process_cache(pid);
    }
    closedir(proc);

    time_t now = time(NULL);
    for (int i = 0; i < count; i++) {
        struct qf_lib *lib =
            find_by_devino(&qf_adapter_go, seen[i].dev, seen[i].ino);
        if (lib && (lib->size != seen[i].size ||
                    lib->mtime != seen[i].mtime)) {
            destroy_attachment(lib, "binary_object_changed");
            lib = NULL;
        }
        if (lib) {
            lib->last_seen = now;
            lib->representative_pid = seen[i].pid;
            continue;
        }
        struct qf_lib *slot = qf_registry_alloc(&qf_adapter_go);
        if (!slot) {
            report_unsupported("attachment table full (%d active)",
                               g_max_libraries);
            continue;
        }
        if (install_attachment(skel, &qf_adapter_go, slot, &seen[i], false) !=
            0) {
            slot->active = false;
        }
    }

    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (!g_libraries[i].active) continue;
        if (g_libraries[i].adapter != &qf_adapter_go) continue;
        if (now - g_libraries[i].last_seen > grace_seconds)
            destroy_attachment(&g_libraries[i], "binary_not_running");
    }
    go_cache_prune(now);
}

static int attach_host_library(struct probe_bpf *skel, const char *host_path) {
    struct stat st;
    if (stat(host_path, &st) != 0) {
        report_unsupported("host library unavailable path=%s: %s", host_path,
                           strerror(errno));
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        report_unsupported("host library is not a regular file path=%s",
                           host_path);
        return -1;
    }

    g_host_dev = st.st_dev;
    g_host_ino = st.st_ino;
    g_have_host_identity = true;

    struct qf_seen seen = {
        .dev = st.st_dev,
        .ino = st.st_ino,
        .size = st.st_size,
        .mtime = st.st_mtime,
        .pid = 0,
    };
    snprintf(seen.map_path, sizeof(seen.map_path), "%s", host_path);
    const char *display = host_path;
    if (strncmp(display, "/host/", 6) == 0) display += 5;
    snprintf(seen.mapped_name, sizeof(seen.mapped_name), "%s", display);

    struct qf_lib *slot = qf_registry_alloc(&qf_adapter_openssl);
    if (!slot) {
        report_unsupported("attachment table full before host attach");
        return -1;
    }
    if (install_attachment(skel, &qf_adapter_openssl, slot, &seen, true) != 0)
        return -1;
    return 0;
}

static void destroy_all_libraries(void) {
    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (g_libraries[i].active)
            destroy_attachment(&g_libraries[i], "agent_shutdown");
    }
}

/* ------------------------------------------------------------------ */
/* Event output                                                       */
/* ------------------------------------------------------------------ */

static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    (void)data_sz;
    struct crypto_event_t *e = data;
    const char *action = "Context Created";
    if (e->event_type == 1) action = "Keygen Started";
    else if (e->event_type == 2) action = "Keygen Success";
    else if (e->event_type == 3) action = "Keygen Failed";

    char proc[sizeof(e->comm) + 1];
    char algo[sizeof(e->algo_name) + 1];
    memcpy(proc, e->comm, sizeof(e->comm));
    proc[sizeof(e->comm)] = '\0';
    memcpy(algo, e->algo_name, sizeof(e->algo_name));
    algo[sizeof(e->algo_name)] = '\0';
    if (algo[0] == '\0') snprintf(algo, sizeof(algo), "%s", "Unknown");

    struct qf_lib *lib = find_by_id(e->library_id);
    struct process_identity ident;
    resolve_process_identity((int)e->pid, e->process_start_time_ns, &ident);

    char process_identity[64];
    if (e->process_start_time_ns != 0)
        snprintf(process_identity, sizeof(process_identity), "%u:%llu", e->pid,
                 (unsigned long long)e->process_start_time_ns);
    else
        snprintf(process_identity, sizeof(process_identity), "%s",
                 UNRESOLVED);

    const char *library_path = UNRESOLVED;
    const char *implementation = UNRESOLVED;
    const char *probe = UNRESOLVED;
    unsigned long long library_dev = 0;
    unsigned long long library_ino = 0;
    if (lib) {
        /* mapped_name is the path of the object itself: the in-container path
         * for container-local libraries and the host path for the host
         * library. map_path is only the agent's attach handle. */
        library_path = lib->mapped_name;
        library_dev = (unsigned long long)lib->dev;
        library_ino = (unsigned long long)lib->ino;
        if (lib->adapter) implementation = lib->adapter->implementation;
        if (e->probe_id < QF_MAX_PROBES &&
            lib->probe_names[e->probe_id][0])
            probe = lib->probe_names[e->probe_id];
    }

    unsigned long long seq = __sync_fetch_and_add(&event_seq, 1);
    char event_id[192];
    snprintf(event_id, sizeof(event_id), "%s-%llu-%u-%llu", g_event_prefix,
             (unsigned long long)e->timestamp_ns, e->pid, seq);

    fputs("{\"schema_version\":\"1.2\",\"event_id\":", stdout);
    print_json_string(stdout, event_id);
    printf(",\"event_type\":%u,\"action\":", (unsigned int)e->event_type);
    print_json_string(stdout, action);
    printf(",\"pid\":%u,\"tgid\":%u,\"tid\":%u,\"proc\":", e->pid, e->pid,
           e->tid);
    print_json_string(stdout, proc);
    printf(",\"cgroup_id\":%llu,\"algo\":", e->cgroup_id);
    print_json_string(stdout, algo);
    printf(",\"timestamp_monotonic_ns\":%llu,"
           "\"clock_domain\":\"monotonic\",\"source\":",
           (unsigned long long)e->timestamp_ns);
    print_json_string(stdout, g_source);
    fputs(",\"node\":", stdout);
    print_json_string(stdout, g_node);
    fputs(",\"agent_instance\":", stdout);
    print_json_string(stdout, g_agent_instance);
    printf(",\"process_start_time_ns\":%llu,\"process_identity\":",
           (unsigned long long)e->process_start_time_ns);
    print_json_string(stdout, process_identity);
    printf(",\"library_id\":%u,\"library_path\":", e->library_id);
    print_json_string(stdout, library_path);
    printf(",\"library_dev\":%llu,\"library_ino\":%llu", library_dev,
           library_ino);
    fputs(",\"implementation\":", stdout);
    print_json_string(stdout, implementation);
    fputs(",\"probe\":", stdout);
    print_json_string(stdout, probe);
    fputs(",\"container\":", stdout);
    print_json_string(stdout, ident.container_short);
    fputs(",\"container_id\":", stdout);
    print_json_string(stdout, ident.container_id);
    fputs(",\"pod_uid\":", stdout);
    print_json_string(stdout, ident.pod_uid);
    fputs(",\"namespace\":\"UNRESOLVED\",\"pod_name\":\"UNRESOLVED\"}\n",
          stdout);
    fflush(stdout);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Runtime statistics                                                 */
/* ------------------------------------------------------------------ */

static void init_go_algo_names(struct probe_bpf *skel) {
    int fd = bpf_map__fd(skel->maps.go_algo_names);
    if (fd < 0) return;
    static const struct {
        __u32 id;
        const char *name;
    } names[] = {
        {QF_GO_ALGO_RSA, "RSA"},
        {QF_GO_ALGO_ECDSA, "ECDSA"},
        {QF_GO_ALGO_ED25519, "Ed25519"},
        {QF_GO_ALGO_ECDH, "ECDH"},
        {QF_GO_ALGO_X25519, "X25519"},
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char value[32] = {0};
        snprintf(value, sizeof(value), "%s", names[i].name);
        if (bpf_map_update_elem(fd, &names[i].id, value, BPF_ANY) != 0)
            report_unsupported("go: cannot initialise algorithm name id=%u",
                               names[i].id);
    }
}

static void dump_stats(struct probe_bpf *skel) {
    int fd = bpf_map__fd(skel->maps.stats);
    int ncpu = libbpf_num_possible_cpus();
    if (fd < 0 || ncpu <= 0) return;
    __u64 *percpu = calloc((size_t)ncpu, sizeof(__u64));
    if (!percpu) return;

    unsigned long long total[STAT_MAX] = {0};
    for (__u32 index = 0; index < STAT_MAX; index++) {
        if (bpf_map_lookup_elem(fd, &index, percpu) != 0) continue;
        for (int cpu = 0; cpu < ncpu; cpu++) total[index] += percpu[cpu];
    }
    fprintf(stderr,
            "[stats] events_openssl=%llu events_boringssl=%llu "
            "events_gnutls=%llu events_go=%llu ringbuf_drops=%llu\n",
            total[STAT_EV_OPENSSL], total[STAT_EV_BORINGSSL],
            total[STAT_EV_GNUTLS], total[STAT_EV_GO],
            total[STAT_RINGBUF_DROPS]);
    fflush(stderr);
    free(percpu);
}

/* ------------------------------------------------------------------ */
/* Main                                                               */
/* ------------------------------------------------------------------ */

static void usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [--scan-interval-ms N] [--grace-seconds N] "
            "[--libname NAME] [--host-lib PATH] [--max-libraries N] "
            "[--exclude-dev-ino DEV:INO] [--no-container-local] "
            "[--disable-adapter NAME] [--list-adapters] [--classify PATH] "
            "[--scan-once]\n",
            prog);
}

int main(int argc, char **argv) {
    int scan_interval_ms = DEFAULT_SCAN_INTERVAL_MS;
    int grace_seconds = DEFAULT_GRACE_SECONDS;
    bool container_local = true;
    bool scan_once = false;
    const char *libname = "libcrypto.so.3";
    const char *host_lib = "/host/lib/x86_64-linux-gnu/libcrypto.so.3";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scan-interval-ms") == 0 && i + 1 < argc) {
            scan_interval_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--grace-seconds") == 0 && i + 1 < argc) {
            grace_seconds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--libname") == 0 && i + 1 < argc) {
            libname = argv[++i];
            g_openssl_libname = libname;
        } else if (strcmp(argv[i], "--host-lib") == 0 && i + 1 < argc) {
            host_lib = argv[++i];
        } else if (strcmp(argv[i], "--max-libraries") == 0 && i + 1 < argc) {
            g_max_libraries = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--exclude-dev-ino") == 0 && i + 1 < argc) {
            unsigned long long dev = 0, ino = 0;
            if (sscanf(argv[++i], "%llu:%llu", &dev, &ino) != 2) {
                fprintf(stderr,
                        "invalid --exclude-dev-ino (expected DEV:INO)\n");
                return 2;
            }
            g_have_exclude_devino = true;
            g_exclude_dev = (dev_t)dev;
            g_exclude_ino = (ino_t)ino;
        } else if (strcmp(argv[i], "--disable-adapter") == 0 && i + 1 < argc) {
            const char *name = argv[++i];
            if (strcmp(name, "openssl") == 0) g_adapter_enabled_openssl = false;
            else if (strcmp(name, "boringssl") == 0)
                g_adapter_enabled_boringssl = false;
            else if (strcmp(name, "gnutls") == 0)
                g_adapter_enabled_gnutls = false;
            else if (strcmp(name, "go") == 0) g_adapter_enabled_go = false;
            else {
                fprintf(stderr, "unknown adapter: %s\n", name);
                return 2;
            }
        } else if (strcmp(argv[i], "--list-adapters") == 0) {
            printf("openssl\nboringssl\ngnutls\ngo\n");
            return 0;
        } else if (strcmp(argv[i], "--classify") == 0 && i + 1 < argc) {
            const char *path = argv[++i];
            int matches = 0;
            for (size_t a = 0;
                 a < sizeof(g_shared_adapters) / sizeof(g_shared_adapters[0]);
                 a++) {
                if (g_shared_adapters[a]->identify &&
                    g_shared_adapters[a]->identify(path)) {
                    printf("%s\n", g_shared_adapters[a]->name);
                    matches++;
                }
            }
            if (qf_go_supports_binary(path)) {
                printf("go\n");
                matches++;
            }
            if (!matches) printf("unsupported\n");
            return 0;
        } else if (strcmp(argv[i], "--no-container-local") == 0) {
            container_local = false;
        } else if (strcmp(argv[i], "--scan-once") == 0) {
            scan_once = true;
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (g_max_libraries <= 0) g_max_libraries = 1;
    if (g_max_libraries > MAX_LIBRARIES) g_max_libraries = MAX_LIBRARIES;
    if (scan_interval_ms < 100) scan_interval_ms = 100;
    if (grace_seconds < 0) grace_seconds = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    init_provenance();
    init_identity_regexes();

    fprintf(stderr,
            "[*] QFense CO-RE agent: source=%s node=%s agent_instance=%s "
            "host_lib=%s libname=%s container_local=%d scan=%dms grace=%ds "
            "max_libraries=%d adapters=openssl:%d,boringssl:%d,gnutls:%d,go:%d\n",
            g_source, g_node, g_agent_instance, host_lib, libname,
            container_local ? 1 : 0, scan_interval_ms, grace_seconds,
            g_max_libraries, g_adapter_enabled_openssl ? 1 : 0,
            g_adapter_enabled_boringssl ? 1 : 0,
            g_adapter_enabled_gnutls ? 1 : 0, g_adapter_enabled_go ? 1 : 0);

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    struct probe_bpf *skel = probe_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "[FATAL] failed to open/load BPF skeleton\n");
        return 1;
    }

    init_go_algo_names(skel);

    struct ring_buffer *rb =
        ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "[FATAL] failed to create ring buffer\n");
        probe_bpf__destroy(skel);
        return 1;
    }

    if (g_adapter_enabled_openssl &&
        attach_host_library(skel, host_lib) != 0) {
        fprintf(stderr, "[FATAL] host OpenSSL attachment failed\n");
        ring_buffer__free(rb);
        probe_bpf__destroy(skel);
        return 1;
    }

    if (container_local) {
        for (size_t i = 0;
             i < sizeof(g_shared_adapters) / sizeof(g_shared_adapters[0]); i++) {
            if (adapter_enabled(g_shared_adapters[i]))
                scan_adapter(skel, g_shared_adapters[i], grace_seconds);
        }
        if (g_adapter_enabled_go) scan_go(skel, grace_seconds);
    }
    if (scan_once) {
        dump_stats(skel);
        destroy_all_libraries();
        ring_buffer__free(rb);
        probe_bpf__destroy(skel);
        return 0;
    }

    struct timespec last_scan;
    clock_gettime(CLOCK_MONOTONIC, &last_scan);

    while (!exiting) {
        int err = ring_buffer__poll(rb, 100);
        if (err == -EINTR) continue;
        if (err < 0) {
            fprintf(stderr, "[FATAL] ring buffer poll failed: %d\n", err);
            break;
        }

        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed_ms = (now.tv_sec - last_scan.tv_sec) * 1000 +
                          (now.tv_nsec - last_scan.tv_nsec) / 1000000;
        if (elapsed_ms >= scan_interval_ms) {
            if (container_local) {
                for (size_t i = 0;
                     i < sizeof(g_shared_adapters) /
                             sizeof(g_shared_adapters[0]);
                     i++) {
                    if (adapter_enabled(g_shared_adapters[i]))
                        scan_adapter(skel, g_shared_adapters[i],
                                     grace_seconds);
                }
                if (g_adapter_enabled_go) scan_go(skel, grace_seconds);
            }
            last_scan = now;
        }
    }

    /* Drain events that were submitted between the last poll and shutdown.
     * Without this, a quiet agent can report a received count lower than the
     * kernel-side emitted counter purely because of exit timing. */
    while (ring_buffer__consume(rb) > 0) {
    }

    dump_stats(skel);
    destroy_all_libraries();
    ring_buffer__free(rb);
    probe_bpf__destroy(skel);
    return 0;
}
