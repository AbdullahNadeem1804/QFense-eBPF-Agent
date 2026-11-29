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

struct library_identity {
    uint32_t id;
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime;
    char map_path[PATH_MAX];
    char mapped_name[PATH_MAX];
    int representative_pid;
    time_t last_seen;
    bool active;
    bool is_host;
    struct bpf_link *link_ctx;
    struct bpf_link *link_entry;
    struct bpf_link *link_ret;
};

struct seen_library {
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime;
    int pid;
    char map_path[PATH_MAX];
    char mapped_name[PATH_MAX];
};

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

static struct library_identity g_libraries[MAX_LIBRARIES];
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

static size_t get_symbol_offset(const char *binary_path,
                                const char *symbol_name) {
    if (elf_version(EV_CURRENT) == EV_NONE) return 0;
    int fd = open(binary_path, O_RDONLY);
    if (fd < 0) return 0;

    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) {
        close(fd);
        return 0;
    }

    size_t offset = 0;
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        if (!gelf_getshdr(scn, &shdr)) continue;
        if (shdr.sh_type != SHT_SYMTAB && shdr.sh_type != SHT_DYNSYM) continue;
        Elf_Data *data = elf_getdata(scn, NULL);
        if (!data) continue;
        int count = shdr.sh_entsize ? (int)(shdr.sh_size / shdr.sh_entsize) : 0;
        for (int i = 0; i < count; i++) {
            GElf_Sym sym;
            if (!gelf_getsym(data, i, &sym)) continue;
            const char *name = elf_strptr(elf, shdr.sh_link, sym.st_name);
            if (name && strcmp(name, symbol_name) == 0) {
                offset = sym.st_value;
                goto done;
            }
        }
    }
done:
    elf_end(elf);
    close(fd);
    return offset;
}

static struct bpf_link *attach_uprobe_checked(struct bpf_program *prog,
                                               bool retprobe, const char *path,
                                               size_t offset, uint32_t cookie,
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
            "attach %s failed path=%s offset=0x%zx library_id=%u: %s", label,
            path, offset, cookie, strerror((int)-err));
        return NULL;
    }
    return link;
}

static void destroy_attachment(struct library_identity *lib,
                               const char *reason) {
    if (lib->link_ctx) bpf_link__destroy(lib->link_ctx);
    if (lib->link_entry) bpf_link__destroy(lib->link_entry);
    if (lib->link_ret) bpf_link__destroy(lib->link_ret);
    fprintf(stderr,
            "[detach] id=%u dev=%llu ino=%llu pid=%d path=%s mapped=%s "
            "host=%d reason=%s\n",
            lib->id, (unsigned long long)lib->dev,
            (unsigned long long)lib->ino, lib->representative_pid,
            lib->map_path, lib->mapped_name, lib->is_host ? 1 : 0,
            reason ? reason : "unknown");
    fflush(stderr);
    memset(lib, 0, sizeof(*lib));
}

static int install_attachment(struct probe_bpf *skel,
                              struct library_identity *lib,
                              const struct seen_library *seen, bool is_host) {
    size_t off_ctx =
        get_symbol_offset(seen->map_path, "EVP_PKEY_CTX_new_from_name");
    size_t off_gen = get_symbol_offset(seen->map_path, "EVP_PKEY_generate");
    if (!off_ctx || !off_gen) {
        report_unsupported(
            "dev=%llu ino=%llu path=%s mapped=%s missing_symbols "
            "ctx=0x%zx keygen=0x%zx",
            (unsigned long long)seen->dev, (unsigned long long)seen->ino,
            seen->map_path, seen->mapped_name, off_ctx, off_gen);
        return -1;
    }

    uint32_t id = g_next_library_id++;
    if (id == 0) id = g_next_library_id++;

    lib->link_ctx = attach_uprobe_checked(skel->progs.probe_evp_context, false,
                                          seen->map_path, off_ctx, id,
                                          "EVP_PKEY_CTX_new_from_name");
    lib->link_entry = attach_uprobe_checked(
        skel->progs.probe_evp_keygen_entry, false, seen->map_path, off_gen, id,
        "EVP_PKEY_generate");
    lib->link_ret = attach_uprobe_checked(
        skel->progs.probe_evp_keygen_return, true, seen->map_path, off_gen, id,
        "EVP_PKEY_generate(return)");
    if (!lib->link_ctx || !lib->link_entry || !lib->link_ret) {
        lib->active = false;
        destroy_attachment(lib, "partial_attach_failure");
        return -1;
    }

    lib->id = id;
    lib->dev = seen->dev;
    lib->ino = seen->ino;
    lib->size = seen->size;
    lib->mtime = seen->mtime;
    lib->representative_pid = seen->pid;
    lib->last_seen = time(NULL);
    lib->active = true;
    lib->is_host = is_host;
    snprintf(lib->map_path, sizeof(lib->map_path), "%s", seen->map_path);
    snprintf(lib->mapped_name, sizeof(lib->mapped_name), "%s",
             seen->mapped_name);
    fprintf(stderr,
            "[attach] id=%u dev=%llu ino=%llu pid=%d map_path=%s mapped=%s "
            "ctx=0x%zx keygen=0x%zx host=%d\n",
            lib->id, (unsigned long long)lib->dev,
            (unsigned long long)lib->ino, lib->representative_pid,
            lib->map_path, lib->mapped_name, off_ctx, off_gen,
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

static int collect_seen(const char *libname, struct seen_library *seen,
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

static struct library_identity *find_by_devino(dev_t dev, ino_t ino) {
    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (g_libraries[i].active && g_libraries[i].dev == dev &&
            g_libraries[i].ino == ino)
            return &g_libraries[i];
    }
    return NULL;
}

static struct library_identity *find_by_id(uint32_t id) {
    if (id == 0) return NULL;
    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (g_libraries[i].active && g_libraries[i].id == id)
            return &g_libraries[i];
    }
    return NULL;
}

static struct library_identity *free_slot(void) {
    for (int i = 0; i < g_max_libraries && i < MAX_LIBRARIES; i++) {
        if (!g_libraries[i].active) return &g_libraries[i];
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

static void scan_libraries(struct probe_bpf *skel, const char *libname,
                           int grace_seconds) {
    /* ~8 KiB per entry. Keep the discovery buffer out of the thread stack;
     * a 1024-entry stack array would exceed the default 8 MiB limit. */
    static struct seen_library seen[MAX_SEEN_LIBRARIES];
    int seen_count = collect_seen(libname, seen, MAX_SEEN_LIBRARIES);
    if (seen_count < 0) return;

    time_t now = time(NULL);
    for (int i = 0; i < seen_count; i++) {
        struct library_identity *lib =
            find_by_devino(seen[i].dev, seen[i].ino);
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
        struct library_identity *slot = free_slot();
        if (!slot) {
            report_unsupported("attachment table full (%d active)",
                               g_max_libraries);
            continue;
        }
        if (install_attachment(skel, slot, &seen[i], false) != 0) {
            slot->active = false;
        }
    }

    for (int i = 0; i < MAX_LIBRARIES; i++) {
        if (!g_libraries[i].active) continue;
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

    struct seen_library seen = {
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

    struct library_identity *slot = free_slot();
    if (!slot) {
        report_unsupported("attachment table full before host attach");
        return -1;
    }
    if (install_attachment(skel, slot, &seen, true) != 0) return -1;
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

    struct library_identity *lib = find_by_id(e->library_id);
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
    unsigned long long library_dev = 0;
    unsigned long long library_ino = 0;
    if (lib) {
        /* mapped_name is the path of the object itself: the in-container path
         * for container-local libraries and the host path for the host
         * library. map_path is only the agent's attach handle. */
        library_path = lib->mapped_name;
        library_dev = (unsigned long long)lib->dev;
        library_ino = (unsigned long long)lib->ino;
    }

    unsigned long long seq = __sync_fetch_and_add(&event_seq, 1);
    char event_id[192];
    snprintf(event_id, sizeof(event_id), "%s-%llu-%u-%llu", g_event_prefix,
             (unsigned long long)e->timestamp_ns, e->pid, seq);

    fputs("{\"schema_version\":\"1.1\",\"event_id\":", stdout);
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
/* Main                                                               */
/* ------------------------------------------------------------------ */

static void usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [--scan-interval-ms N] [--grace-seconds N] "
            "[--libname NAME] [--host-lib PATH] [--max-libraries N] "
            "[--exclude-dev-ino DEV:INO] [--no-container-local] "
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
            "max_libraries=%d\n",
            g_source, g_node, g_agent_instance, host_lib, libname,
            container_local ? 1 : 0, scan_interval_ms, grace_seconds,
            g_max_libraries);

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    struct probe_bpf *skel = probe_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "[FATAL] failed to open/load BPF skeleton\n");
        return 1;
    }

    struct ring_buffer *rb =
        ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "[FATAL] failed to create ring buffer\n");
        probe_bpf__destroy(skel);
        return 1;
    }

    if (attach_host_library(skel, host_lib) != 0) {
        fprintf(stderr, "[FATAL] host OpenSSL attachment failed\n");
        ring_buffer__free(rb);
        probe_bpf__destroy(skel);
        return 1;
    }

    if (container_local) scan_libraries(skel, libname, grace_seconds);
    if (scan_once) {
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
            if (container_local) scan_libraries(skel, libname, grace_seconds);
            last_scan = now;
        }
    }

    destroy_all_libraries();
    ring_buffer__free(rb);
    probe_bpf__destroy(skel);
    return 0;
}
