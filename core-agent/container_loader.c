/*
 * QFense container-local OpenSSL library discovery (Phase 1 follow-up POC).
 *
 * The Phase 1 loader attaches one uprobe set to the host libcrypto.so.3 inode.
 * A process that maps a different libcrypto instance (for example a container
 * image's own copy) is invisible to that inode-based attachment.
 *
 * This loader scans /proc/<pid>/maps for libcrypto.so.3, resolves each mapped
 * instance through /proc/<pid>/map_files, verifies its device+inode identity,
 * and attaches one uprobe set per unique instance. The host inode is excluded
 * by default because the deployed DaemonSet already instruments it, which keeps
 * the proof free of duplicate events.
 *
 * The attachment is still OpenSSL-only and uses the same probe.bpf.c programs.
 * It is a bounded proof of concept, not the Phase 2 manager.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "probe.skel.h"
#include "probe.h"

#define MAX_ATTACHMENTS 64
#define MAX_SEEN 256
#define DEFAULT_SCAN_INTERVAL_MS 1000
#define DEFAULT_GRACE_SECONDS 15

static volatile bool exiting = false;
static unsigned long long event_seq = 0;
static bool g_have_exclude_devino = false;
static unsigned long long g_exclude_dev = 0;
static unsigned long long g_exclude_ino = 0;
static char g_source[128] = "unknown";
static char g_node[256] = "unknown";
static char g_agent_instance[256] = "unknown";
static char g_event_prefix[64] = "agent";

struct attachment {
    dev_t dev;
    ino_t ino;
    char map_path[PATH_MAX];
    char mapped_name[PATH_MAX];
    int representative_pid;
    time_t last_seen;
    bool active;
    struct bpf_link *link_ctx;
    struct bpf_link *link_entry;
    struct bpf_link *link_ret;
};

struct seen_library {
    dev_t dev;
    ino_t ino;
    int pid;
    char map_path[PATH_MAX];
    char mapped_name[PATH_MAX];
};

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
    snprintf(default_instance, sizeof(default_instance), "clib-%s-%d", boot8,
             (int)getpid());
    copy_env("QFENSE_AGENT_INSTANCE", g_agent_instance, sizeof(g_agent_instance),
             default_instance);
    copy_env("QFENSE_SOURCE", g_source, sizeof(g_source),
             "container-library-poc");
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

    unsigned long long seq = __sync_fetch_and_add(&event_seq, 1);
    char event_id[192];
    snprintf(event_id, sizeof(event_id), "%s-%llu-%u-%llu", g_event_prefix,
             (unsigned long long)e->timestamp_ns, e->pid, seq);

    fputs("{\"schema_version\":\"1.0\",\"event_id\":", stdout);
    print_json_string(stdout, event_id);
    printf(",\"event_type\":%u,\"action\":", (unsigned int)e->event_type);
    print_json_string(stdout, action);
    printf(",\"pid\":%u,\"proc\":", e->pid);
    print_json_string(stdout, proc);
    printf(",\"cgroup_id\":%llu,\"algo\":", e->cgroup_id);
    print_json_string(stdout, algo);
    printf(",\"timestamp_monotonic_ns\":%llu,\"clock_domain\":\"monotonic\",\"source\":",
           (unsigned long long)e->timestamp_ns);
    print_json_string(stdout, g_source);
    fputs(",\"node\":", stdout);
    print_json_string(stdout, g_node);
    fputs(",\"agent_instance\":", stdout);
    print_json_string(stdout, g_agent_instance);
    fputs("}\n", stdout);
    fflush(stdout);
    return 0;
}

static size_t get_symbol_offset(const char *binary_path, const char *symbol_name) {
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
                                               bool retprobe, int pid,
                                               const char *path, size_t offset,
                                               const char *label) {
    errno = 0;
    struct bpf_link *link =
        bpf_program__attach_uprobe(prog, retprobe, pid, path, offset);
    long err = libbpf_get_error(link);
    if (err) {
        fprintf(stderr,
                "[unsupported] attach %s failed path=%s offset=0x%zx pid=%d: %s\n",
                label, path, offset, pid, strerror((int)-err));
        return NULL;
    }
    return link;
}

static void destroy_attachment(struct attachment *a) {
    if (a->link_ctx) bpf_link__destroy(a->link_ctx);
    if (a->link_entry) bpf_link__destroy(a->link_entry);
    if (a->link_ret) bpf_link__destroy(a->link_ret);
    fprintf(stderr,
            "[detach] dev=%llu ino=%llu path=%s mapped=%s\n",
            (unsigned long long)a->dev, (unsigned long long)a->ino, a->map_path,
            a->mapped_name);
    memset(a, 0, sizeof(*a));
}

static int install_attachment(struct probe_bpf *skel, struct attachment *a,
                              const struct seen_library *lib) {
    size_t off_ctx = get_symbol_offset(lib->map_path, "EVP_PKEY_CTX_new_from_name");
    size_t off_gen = get_symbol_offset(lib->map_path, "EVP_PKEY_generate");
    if (!off_ctx || !off_gen) {
        fprintf(stderr,
                "[unsupported] dev=%llu ino=%llu path=%s mapped=%s "
                "missing_symbols ctx=0x%zx gen=0x%zx\n",
                (unsigned long long)lib->dev, (unsigned long long)lib->ino,
                lib->map_path, lib->mapped_name, off_ctx, off_gen);
        return -1;
    }

    /* pid=-1 attaches by inode; one link set covers every process mapping this
     * exact file instance. The (dev, ino) registry prevents a second set. */
    a->link_ctx = attach_uprobe_checked(skel->progs.probe_evp_context, false, -1,
                                        lib->map_path, off_ctx,
                                        "EVP_PKEY_CTX_new_from_name");
    a->link_entry = attach_uprobe_checked(skel->progs.probe_evp_keygen_entry,
                                          false, -1, lib->map_path, off_gen,
                                          "EVP_PKEY_generate");
    a->link_ret = attach_uprobe_checked(skel->progs.probe_evp_keygen_return, true,
                                        -1, lib->map_path, off_gen,
                                        "EVP_PKEY_generate(return)");
    if (!a->link_ctx || !a->link_entry || !a->link_ret) {
        a->active = false;
        destroy_attachment(a);
        return -1;
    }

    a->dev = lib->dev;
    a->ino = lib->ino;
    a->representative_pid = lib->pid;
    a->last_seen = time(NULL);
    a->active = true;
    snprintf(a->map_path, sizeof(a->map_path), "%s", lib->map_path);
    snprintf(a->mapped_name, sizeof(a->mapped_name), "%s", lib->mapped_name);
    fprintf(stderr,
            "[attach] dev=%llu ino=%llu pid=%d map_path=%s mapped=%s "
            "ctx=0x%zx keygen=0x%zx\n",
            (unsigned long long)a->dev, (unsigned long long)a->ino,
            a->representative_pid, a->map_path, a->mapped_name, off_ctx,
            off_gen);
    return 0;
}

static int is_numeric_name(const char *s) {
    if (!*s) return 0;
    for (const char *p = s; *p; p++)
        if (!isdigit((unsigned char)*p)) return 0;
    return 1;
}

static int parse_maps_line(const char *line, unsigned long long *start,
                           unsigned long long *inode, char *mapped,
                           size_t mapped_sz) {
    unsigned int maj, min;
    unsigned long long end, offset;
    char perms[8];
    int consumed = 0;
    if (sscanf(line, "%llx-%llx %7s %llx %x:%x %llu %n", start, &end, perms,
               &offset, &maj, &min, inode, &consumed) != 7 ||
        consumed <= 0)
        return -1;
    const char *path = line + consumed;
    while (*path == ' ') path++;
    if (*path == '\0') return -1;
    snprintf(mapped, mapped_sz, "%s", path);
    mapped[strcspn(mapped, "\r\n")] = '\0';
    return 0;
}

static int collect_seen(const char *libname, const char *exclude_path,
                        struct seen_library *seen, int max_seen) {
    int count = 0;
    struct stat exclude_st;
    bool have_exclude = (exclude_path && stat(exclude_path, &exclude_st) == 0);
    DIR *proc = opendir("/proc");
    if (!proc) return -1;
    struct dirent *de;
    while ((de = readdir(proc)) != NULL && count < max_seen) {
        if (!is_numeric_name(de->d_name)) continue;
        int pid = atoi(de->d_name);
        char maps_path[64];
        snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
        FILE *maps = fopen(maps_path, "r");
        if (!maps) continue;
        char line[PATH_MAX + 256];
        while (fgets(line, sizeof(line), maps) != NULL && count < max_seen) {
            if (!strstr(line, libname)) continue;
            unsigned long long start = 0, inode = 0;
            char mapped[PATH_MAX];
            if (parse_maps_line(line, &start, &inode, mapped, sizeof(mapped)) != 0)
                continue;
            if (inode == 0) continue;
            if (strstr(mapped, " (deleted)")) {
                /* map_files may still resolve a deleted mapping, but the
                 * symbol table cannot be reopened reliably; report instead of
                 * guessing. */
                fprintf(stderr,
                        "[unsupported] pid=%d mapped=%s deleted_mapping\n", pid,
                        mapped);
                continue;
            }
            unsigned long long s2, e2;
            if (sscanf(line, "%llx-%llx", &s2, &e2) != 2) continue;
            char map_file[128];
            snprintf(map_file, sizeof(map_file), "/proc/%d/map_files/%llx-%llx",
                     pid, s2, e2);

            struct stat st;
            if (stat(map_file, &st) != 0) {
                fprintf(stderr,
                        "[unsupported] pid=%d mapped=%s map_files_unreadable: %s\n",
                        pid, mapped, strerror(errno));
                continue;
            }
            if ((unsigned long long)st.st_ino != inode) {
                fprintf(stderr,
                        "[unsupported] pid=%d mapped=%s inode_mismatch maps=%llu stat=%llu\n",
                        pid, mapped, inode, (unsigned long long)st.st_ino);
                continue;
            }
            if (have_exclude && st.st_dev == exclude_st.st_dev &&
                st.st_ino == exclude_st.st_ino)
                continue;
            if (g_have_exclude_devino &&
                (unsigned long long)st.st_dev == g_exclude_dev &&
                (unsigned long long)st.st_ino == g_exclude_ino)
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
            seen[count].pid = pid;
            snprintf(seen[count].map_path, sizeof(seen[count].map_path), "%s",
                     map_file);
            snprintf(seen[count].mapped_name, sizeof(seen[count].mapped_name),
                     "%s", mapped);
            count++;
        }
        fclose(maps);
    }
    closedir(proc);
    return count;
}

static struct attachment *find_attachment(struct attachment *atts, int n,
                                          dev_t dev, ino_t ino) {
    for (int i = 0; i < n; i++)
        if (atts[i].active && atts[i].dev == dev && atts[i].ino == ino)
            return &atts[i];
    return NULL;
}

static struct attachment *free_slot(struct attachment *atts, int n) {
    for (int i = 0; i < n; i++)
        if (!atts[i].active) return &atts[i];
    return NULL;
}

static void scan_once(struct probe_bpf *skel, struct attachment *atts, int n,
                      const char *libname, const char *exclude_path,
                      int grace_seconds) {
    struct seen_library seen[MAX_SEEN];
    int seen_count = collect_seen(libname, exclude_path, seen, MAX_SEEN);
    if (seen_count < 0) {
        fprintf(stderr, "[unsupported] cannot scan /proc: %s\n", strerror(errno));
        return;
    }

    time_t now = time(NULL);
    for (int i = 0; i < seen_count; i++) {
        struct attachment *a = find_attachment(atts, n, seen[i].dev, seen[i].ino);
        if (a) {
            a->last_seen = now;
            continue;
        }
        struct attachment *slot = free_slot(atts, n);
        if (!slot) {
            fprintf(stderr, "[unsupported] attachment table full (%d)\n", n);
            continue;
        }
        if (install_attachment(skel, slot, &seen[i]) != 0) {
            /* Keep the slot inactive; the next scan retries. */
            slot->active = false;
        }
    }

    for (int i = 0; i < n; i++) {
        if (!atts[i].active) continue;
        if (now - atts[i].last_seen > grace_seconds) {
            destroy_attachment(&atts[i]);
        }
    }
}

int main(int argc, char **argv) {
    int scan_interval_ms = DEFAULT_SCAN_INTERVAL_MS;
    int grace_seconds = DEFAULT_GRACE_SECONDS;
    int once = 0;
    const char *libname = "libcrypto.so.3";
    const char *exclude_path = "/lib/x86_64-linux-gnu/libcrypto.so.3";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scan-interval-ms") == 0 && i + 1 < argc) {
            scan_interval_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--grace-seconds") == 0 && i + 1 < argc) {
            grace_seconds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--libname") == 0 && i + 1 < argc) {
            libname = argv[++i];
        } else if (strcmp(argv[i], "--exclude-host") == 0 && i + 1 < argc) {
            exclude_path = argv[++i];
        } else if (strcmp(argv[i], "--exclude-dev-ino") == 0 && i + 1 < argc) {
            unsigned long long dev = 0, ino = 0;
            if (sscanf(argv[++i], "%llu:%llu", &dev, &ino) != 2) {
                fprintf(stderr, "invalid --exclude-dev-ino (expected DEV:INO)\n");
                return 2;
            }
            g_have_exclude_devino = true;
            g_exclude_dev = dev;
            g_exclude_ino = ino;
        } else if (strcmp(argv[i], "--once") == 0) {
            once = 1;
        } else {
            fprintf(stderr,
                    "usage: %s [--scan-interval-ms N] [--grace-seconds N] "
                    "[--libname NAME] [--exclude-host PATH] "
                    "[--exclude-dev-ino DEV:INO] [--once]\n",
                    argv[0]);
            return 2;
        }
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    init_provenance();
    fprintf(stderr,
            "[*] Container-local library loader: source=%s node=%s "
            "agent_instance=%s libname=%s exclude=%s\n",
            g_source, g_node, g_agent_instance, libname, exclude_path);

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

    struct attachment atts[MAX_ATTACHMENTS];
    memset(atts, 0, sizeof(atts));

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
            scan_once(skel, atts, MAX_ATTACHMENTS, libname, exclude_path,
                      grace_seconds);
            last_scan = now;
        }
        if (once) break;
    }

    for (int i = 0; i < MAX_ATTACHMENTS; i++)
        if (atts[i].active) destroy_attachment(&atts[i]);
    ring_buffer__free(rb);
    probe_bpf__destroy(skel);
    return 0;
}
