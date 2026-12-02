#ifndef QFENSE_ADAPTER_H
#define QFENSE_ADAPTER_H

/*
 * Phase 4 instrumentation adapter interface.
 *
 * Each adapter is responsible for one observation source:
 *
 *   openssl    libcrypto.so.3  EVP_PKEY_CTX_new_from_name / EVP_PKEY_generate
 *   boringssl  libcrypto.so    EVP_PKEY_CTX_new_id / EVP_PKEY_keygen
 *   gnutls     libgnutls.so.30 gnutls_privkey_generate2
 *   go         static Go exe   crypto/{ecdsa,rsa,ed25519,ecdh}.GenerateKey
 *
 * The shared loader owns discovery, the target registry, identity resolution
 * and event emission. An adapter only identifies its target and resolves and
 * attaches the probes it can prove exist in that exact object. No adapter is
 * allowed to attach a placeholder symbol or assume a fixed offset.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>
#include <limits.h>

#include <bpf/libbpf.h>

#define QF_MAX_LINKS 8
#define QF_MAX_PROBES 8
#define QF_PROBE_NAME_LEN 160

struct probe_bpf;

struct qf_adapter;

struct qf_lib {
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
    const struct qf_adapter *adapter;
    struct bpf_link *links[QF_MAX_LINKS];
    int link_count;
    char probe_names[QF_MAX_PROBES][QF_PROBE_NAME_LEN];
};

struct qf_seen {
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t mtime;
    int pid;
    char map_path[PATH_MAX];
    char mapped_name[PATH_MAX];
    bool is_host;
};

struct qf_adapter {
    const char *name;            /* CLI/diagnostic name */
    const char *implementation;  /* event implementation value */
    const char *lib_substr;      /* /proc/<pid>/maps path substring, NULL for static Go */
    bool static_go;              /* discovered from /proc/<pid>/exe instead of maps */
    /* Extra check for a mapped object; NULL means the path substring is enough. */
    bool (*identify)(const char *path);
    /* Resolve and attach this adapter's probes. Returns 0 on success. */
    int (*attach)(struct probe_bpf *skel, struct qf_lib *lib,
                  const struct qf_seen *seen);
};

extern const struct qf_adapter qf_adapter_openssl;
extern const struct qf_adapter qf_adapter_boringssl;
extern const struct qf_adapter qf_adapter_gnutls;
extern const struct qf_adapter qf_adapter_go;

/* Shared ELF helpers (adapters/common.c). */
size_t qf_symbol_offset(const char *path, const char *symbol);
size_t qf_symbol_file_offset(const char *path, const char *symbol);
bool qf_elf_has_symbol(const char *path, const char *symbol);
bool qf_elf_has_section(const char *path, const char *section);
bool qf_elf_contains_string(const char *path, const char *needle);
bool qf_readlink_exe(int pid, char *out, size_t out_sz);

/* Registry and attachment helpers (loader.c). */
void qf_report(const char *fmt, ...);
struct qf_lib *qf_registry_find(const struct qf_adapter *adapter, dev_t dev,
                                ino_t ino);
struct qf_lib *qf_registry_alloc(const struct qf_adapter *adapter);
void qf_registry_destroy(struct qf_lib *lib, const char *reason);
int qf_attach_probe(struct qf_lib *lib, struct bpf_program *program,
                    bool retprobe, const char *path, size_t offset,
                    uint32_t probe_index, const char *label);
int qf_attach_probe_cookie(struct qf_lib *lib, struct bpf_program *program,
                           bool retprobe, const char *path, size_t offset,
                           uint64_t cookie, const char *label);
void qf_set_probe_name(struct qf_lib *lib, uint32_t index, const char *name);
int qf_go_attach(struct probe_bpf *skel, struct qf_lib *lib,
                 const struct qf_seen *seen);
bool qf_go_supports_binary(const char *path);
bool qf_go_looks_relevant(const char *path);

#endif /* QFENSE_ADAPTER_H */
