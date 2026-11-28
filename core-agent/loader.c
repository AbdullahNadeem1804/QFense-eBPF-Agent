#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <ctype.h>
#include <gelf.h>
#include <libelf.h>
#include <bpf/libbpf.h>
#include "probe.skel.h"
#include "probe.h"

static volatile bool exiting = false;

/* Phase 0 provenance. event_id is unique per emitted event. */
static unsigned long long event_seq = 0;
static char g_source[128] = "unknown";
static char g_node[256] = "unknown";
static char g_agent_instance[256] = "unknown";
static char g_event_prefix[64] = "agent";

static void sig_handler(int sig) {
    exiting = true;
}

static void copy_env(const char *name, char *dst, size_t dst_sz, const char *fallback) {
    const char *v = getenv(name);
    if (!v || v[0] == '\0') v = fallback;
    if (!v) v = "unknown";
    strncpy(dst, v, dst_sz - 1);
    dst[dst_sz - 1] = '\0';
}

static int read_boot_id(char *out, size_t out_sz) {
    FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");
    if (!f) return -1;
    if (!fgets(out, (int)out_sz, f)) { fclose(f); return -1; }
    fclose(f);
    out[strcspn(out, "\r\n")] = '\0';
    return 0;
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
    if (read_boot_id(boot_id, sizeof(boot_id)) == 0 && strlen(boot_id) >= 8) {
        memcpy(boot8, boot_id, 8);
        boot8[8] = '\0';
    }
    char default_instance[128];
    snprintf(default_instance, sizeof(default_instance), "agent-%s-%d", boot8, (int)getpid());
    copy_env("QFENSE_AGENT_INSTANCE", g_agent_instance, sizeof(g_agent_instance), default_instance);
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

static int handle_event(void *ctx, void *data, size_t data_sz) {
    (void)ctx;
    (void)data_sz;
    struct crypto_event_t *e = data;
    const char *action = "Context Created";
    if (e->event_type == 1) action = "Keygen Started";
    else if (e->event_type == 2) action = "Keygen Success";
    else if (e->event_type == 3) action = "Keygen Failed";

    /* BPF strings are fixed-size and may not be NUL-terminated. */
    char proc[sizeof(e->comm) + 1];
    char algo[sizeof(e->algo_name) + 1];
    memcpy(proc, e->comm, sizeof(e->comm));
    proc[sizeof(e->comm)] = '\0';
    memcpy(algo, e->algo_name, sizeof(e->algo_name));
    algo[sizeof(e->algo_name)] = '\0';

    unsigned long long seq = __sync_fetch_and_add(&event_seq, 1);
    char event_id[192];
    snprintf(event_id, sizeof(event_id), "%s-%llu-%u-%llu",
             g_event_prefix, (unsigned long long)e->timestamp_ns, e->pid, seq);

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

// Helper function to find the exact offset of a function in a .so file
size_t get_symbol_offset(const char *binary_path, const char *symbol_name) {
    if (elf_version(EV_CURRENT) == EV_NONE) return 0;
    int fd = open(binary_path, O_RDONLY);
    if (fd < 0) return 0;
    
    Elf *elf = elf_begin(fd, ELF_C_READ, NULL);
    if (!elf) { close(fd); return 0; }
    
    size_t offset = 0;
    Elf_Scn *scn = NULL;
    while ((scn = elf_nextscn(elf, scn)) != NULL) {
        GElf_Shdr shdr;
        gelf_getshdr(scn, &shdr);
        if (shdr.sh_type == SHT_SYMTAB || shdr.sh_type == SHT_DYNSYM) {
            Elf_Data *data = elf_getdata(scn, NULL);
            int count = shdr.sh_size / shdr.sh_entsize;
            for (int i = 0; i < count; i++) {
                GElf_Sym sym;
                gelf_getsym(data, i, &sym);
                const char *name = elf_strptr(elf, shdr.sh_link, sym.st_name);
                if (name && strcmp(name, symbol_name) == 0) {
                    offset = sym.st_value;
                    goto done;
                }
            }
        }
    }
done:
    elf_end(elf);
    close(fd);
    return offset;
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    init_provenance();
    printf("[*] Provenance: source=%s node=%s agent_instance=%s\n",
           g_source, g_node, g_agent_instance);
    printf("[*] Event clock domain: monotonic (bpf_ktime_get_ns, nanoseconds since boot)\n");

    struct probe_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    int err = 0;

    // Initialize pointers to NULL to fix compiler warnings
    struct bpf_link *link_ctx = NULL;
    struct bpf_link *link_entry = NULL;
    struct bpf_link *link_ret = NULL;

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    skel = probe_bpf__open_and_load();
    if (!skel) { fprintf(stderr, "Failed to open and load BPF skeleton\n"); return 1; }

    const char *lib_path = "/host/lib/x86_64-linux-gnu/libcrypto.so.3";

    size_t off_ctx = get_symbol_offset(lib_path, "EVP_PKEY_CTX_new_from_name");
    size_t off_keygen = get_symbol_offset(lib_path, "EVP_PKEY_generate");

    if (off_ctx == 0 || off_keygen == 0) {
        fprintf(stderr, "Failed to find symbols in %s\n", lib_path);
        err = -1;
        goto cleanup;
    }

    printf("[*] Found EVP_PKEY_CTX_new_from_name at offset: 0x%lx\n", off_ctx);
    printf("[*] Found EVP_PKEY_generate at offset: 0x%lx\n", off_keygen);

    link_ctx = bpf_program__attach_uprobe(skel->progs.probe_evp_context, false, -1, lib_path, off_ctx);
    link_entry = bpf_program__attach_uprobe(skel->progs.probe_evp_keygen_entry, false, -1, lib_path, off_keygen);
    link_ret = bpf_program__attach_uprobe(skel->progs.probe_evp_keygen_return, true, -1, lib_path, off_keygen);

    if (!link_ctx || !link_entry || !link_ret) {
        fprintf(stderr, "Failed to manually attach uprobes.\n");
        err = -1;
        goto cleanup;
    }
    printf("[*] eBPF uprobes manually attached successfully using offsets!\n");

    rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, NULL, NULL);
    if (!rb) { err = -1; fprintf(stderr, "Failed to create ring buffer\n"); goto cleanup; }

    printf("QFense CO-RE Agent running. Press Ctrl+C to exit.\n");

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);
        if (err == -EINTR) { err = 0; break; }
        if (err < 0) { printf("Error polling ring buffer: %d\n", err); break; }
    }

cleanup:
    if (link_ctx) bpf_link__destroy(link_ctx);
    if (link_entry) bpf_link__destroy(link_entry);
    if (link_ret) bpf_link__destroy(link_ret);
    if (rb) ring_buffer__free(rb);
    if (skel) probe_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}
