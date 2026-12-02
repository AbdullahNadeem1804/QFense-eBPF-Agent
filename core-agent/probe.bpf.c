#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "probe.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} rb SEC(".maps");

/*
 * The key includes the process start time, not only the PID. A reused PID
 * therefore cannot inherit another process's context/algorithm state.
 */
struct tracked_key {
    __u32 pid;
    __u32 pad;
    __u64 start_time_ns;
};

/* OpenSSL 3 context identity.
 *
 * BoringSSL has no name-based EVP context. Its context is identified by a
 * pointer whose type comes from EVP_PKEY_CTX_new_id(). The two maps below
 * carry that id from new_id() to keygen() without reading any internal
 * EVP_PKEY_CTX layout, so they remain valid across BoringSSL versions.
 */
struct ctx_key {
    __u32 pid;
    __u32 pad;
    __u64 start_time_ns;
    __u64 ctx;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct tracked_key);
    __type(value, __u32);
    __uint(max_entries, 4096);
} pending_pkey_id SEC(".maps");

/* The first argument of a return probe is not guaranteed to still hold the
 * callee's original argument register. The entry probe therefore records the
 * context pointer per thread, and the return probe reads it back from here. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct tracked_key);
    __type(value, __u64);
    __uint(max_entries, 8192);
} active_ctx SEC(".maps");

struct {
    /* Shared by BoringSSL (EVP_PKEY id) and GnuTLS (gnutls_pk_algorithm_t).
     * The value is interpreted according to the probe that reads it. */
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct ctx_key);
    __type(value, __u32);
    __uint(max_entries, 8192);
} ctx_algo SEC(".maps");

/* OpenSSL 3 context -> algorithm name.
 *
 * The name argument of EVP_PKEY_CTX_new_from_name() belongs to the caller.
 * It can live in a page that has not been faulted in yet, and
 * bpf_probe_read_user_str() is a nofault read: the first call in a process can
 * fail even though the name pointer is valid. The entry probe therefore saves
 * only the pointer, and the return probe reads the string after the library
 * itself has dereferenced it. One process can own several contexts with
 * different algorithms at the same time, so the key is the context pointer,
 * never the PID: a per-process slot lets a concurrent EC keygen inherit the
 * RSA context's name (and vice versa).
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct tracked_key);
    __type(value, __u64);
    __uint(max_entries, 8192);
} pending_openssl_name SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct ctx_key);
    __type(value, char[32]);
    __uint(max_entries, 8192);
} openssl_ctx_algo SEC(".maps");

/* Go static binaries carry no algorithm argument. The uprobe attachment
 * cookie selects an id, and userspace fills this array with the family name. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, char[32]);
    __uint(max_entries, QF_GO_ALGO_MAX + 1);
} go_algo_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, STAT_MAX);
} stats SEC(".maps");

const volatile int target_pid = -1;

static __always_inline void count_stat(__u32 index) {
    __u64 *value = bpf_map_lookup_elem(&stats, &index);
    if (value) __sync_fetch_and_add(value, 1);
}

static __always_inline __u64 current_start_time_ns(void) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task) return 0;
    /* start_boottime is per task. A worker thread has its own creation time,
     * so using the current thread would split one process into several
     * identities as soon as it uses more than one OS thread. The thread-group
     * leader's start time is the process identity. */
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader) leader = task;
    return BPF_CORE_READ(leader, start_boottime);
}

/* Entry/return pairing for one call must be per thread, not per process.
 * Two threads of the same process may be inside the same function at once. */
static __always_inline void make_thread_key(struct tracked_key *key) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    key->pid = (__u32)pid_tgid;
    key->pad = 0;
    key->start_time_ns = current_start_time_ns();
}

static __always_inline void make_ctx_key(struct ctx_key *key, __u64 ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    key->pid = pid_tgid >> 32;
    key->pad = 0;
    key->start_time_ns = current_start_time_ns();
    key->ctx = ctx;
}

static __always_inline void fill_event(struct pt_regs *ctx,
                                       struct crypto_event_t *evt,
                                       __u8 event_type,
                                       const char *algo) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 cookie = bpf_get_attach_cookie(ctx);
    evt->cgroup_id = bpf_get_current_cgroup_id();
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->pid = pid_tgid >> 32;
    evt->tid = (__u32)pid_tgid;
    evt->process_start_time_ns = current_start_time_ns();
    evt->library_id = QF_COOKIE_LIB(cookie);
    evt->probe_id = (unsigned char)QF_COOKIE_PROBE(cookie);
    evt->event_type = event_type;
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    __builtin_memset(evt->algo_name, 0, sizeof(evt->algo_name));
    if (algo)
        __builtin_memcpy(evt->algo_name, algo, sizeof(evt->algo_name));
}

#define SET_ALGO(evt, literal)                                             \
    do {                                                                   \
        __builtin_memset((evt)->algo_name, 0, sizeof((evt)->algo_name));   \
        __builtin_memcpy((evt)->algo_name, (literal), sizeof(literal) - 1);\
    } while (0)

/* Same, for a plain char[32] buffer (e.g. a map value or a local name). */
#define SET_ALGO_NAME(buf, literal)                                        \
    do {                                                                   \
        __builtin_memset((buf), 0, sizeof(buf));                           \
        __builtin_memcpy((buf), (literal), sizeof(literal) - 1);           \
    } while (0)

static __always_inline void set_evp_id_name(struct crypto_event_t *evt,
                                            __u32 id) {
    switch (id) {
    /* Values are the public NID constants shipped in the library's headers.
     * BoringSSL and OpenSSL disagree for the modern curves (BoringSSL
     * X25519=948, OpenSSL=1034), so both sets are recognised. */
    case 6:    SET_ALGO(evt, "RSA"); break;
    case 28:   SET_ALGO(evt, "DH"); break;
    case 116:  SET_ALGO(evt, "DSA"); break;
    case 408:  SET_ALGO(evt, "EC"); break;
    case 948:  SET_ALGO(evt, "X25519"); break;
    case 949:  SET_ALGO(evt, "Ed25519"); break;
    case 960:  SET_ALGO(evt, "Ed448"); break;
    case 961:  SET_ALGO(evt, "X448"); break;
    case 1034: SET_ALGO(evt, "X25519"); break;
    case 1087: SET_ALGO(evt, "Ed25519"); break;
    case 1088: SET_ALGO(evt, "Ed448"); break;
    default:   SET_ALGO(evt, "Unknown"); break;
    }
}

static __always_inline void set_gnutls_algo_name(struct crypto_event_t *evt,
                                                 __u32 algo) {
    switch (algo) {
    case 1:  SET_ALGO(evt, "RSA"); break;
    case 2:  SET_ALGO(evt, "DSA"); break;
    case 3:  SET_ALGO(evt, "DH"); break;
    case 4:  SET_ALGO(evt, "ECDSA"); break;
    case 5:  SET_ALGO(evt, "X25519"); break;
    case 6:  SET_ALGO(evt, "RSA-PSS"); break;
    case 7:  SET_ALGO(evt, "Ed25519"); break;
    case 8:  SET_ALGO(evt, "GOST-01"); break;
    case 9:  SET_ALGO(evt, "GOST-12-256"); break;
    case 10: SET_ALGO(evt, "GOST-12-512"); break;
    case 11: SET_ALGO(evt, "X448"); break;
    case 12: SET_ALGO(evt, "Ed448"); break;
    default: SET_ALGO(evt, "Unknown"); break;
    }
}

static __always_inline struct crypto_event_t *reserve_event(void) {
    struct crypto_event_t *evt = bpf_ringbuf_reserve(&rb, sizeof(*evt), 0);
    if (!evt) count_stat(STAT_RINGBUF_DROPS);
    return evt;
}

static __always_inline void submit_event(struct crypto_event_t *evt,
                                         __u32 stat_index) {
    bpf_ringbuf_submit(evt, 0);
    count_stat(stat_index);
}

/* ------------------------------------------------------------------ */
/* OpenSSL 3 (reference adapter)                                      */
/* ------------------------------------------------------------------ */

SEC("uprobe/openssl_context")
int probe_evp_context(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    /* Save only the caller's name pointer. Reading it here can fail on a
     * not-yet-resident page; the return probe reads it after libcrypto has
     * used it. The key is per thread, so two threads creating contexts at
     * the same time cannot overwrite each other's pending name. */
    struct tracked_key key = {};
    make_thread_key(&key);
    __u64 name_ptr = (__u64)PT_REGS_PARM2(ctx);
    bpf_map_update_elem(&pending_openssl_name, &key, &name_ptr, BPF_ANY);
    return 0;
}

SEC("uretprobe/openssl_context")
int probe_evp_context_return(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    struct tracked_key key = {};
    make_thread_key(&key);
    __u64 *name_ptr = bpf_map_lookup_elem(&pending_openssl_name, &key);
    bpf_map_delete_elem(&pending_openssl_name, &key);

    __u64 ctxp = (__u64)PT_REGS_RC(ctx);
    if (!ctxp) return 0;

    char algo[32] = {};
    if (name_ptr && *name_ptr &&
        bpf_probe_read_user_str(&algo, sizeof(algo), (void *)*name_ptr) < 0)
        SET_ALGO_NAME(algo, "Unknown");

    struct ctx_key ckey = {};
    make_ctx_key(&ckey, ctxp);
    bpf_map_update_elem(&openssl_ctx_algo, &ckey, &algo, BPF_ANY);

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt, EVENT_CONTEXT_CREATED, algo);
    submit_event(evt, STAT_EV_OPENSSL);
    return 0;
}

SEC("uprobe/openssl_keygen_entry")
int probe_evp_keygen_entry(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    /* EVP_PKEY_generate(ctx, &pkey): the context pointer is the first
     * argument. It selects the algorithm recorded by the constructor. */
    __u64 ctxp = (__u64)PT_REGS_PARM1(ctx);
    struct ctx_key ckey = {};
    make_ctx_key(&ckey, ctxp);
    char *algo = bpf_map_lookup_elem(&openssl_ctx_algo, &ckey);
    if (!algo) return 0;

    struct tracked_key tkey = {};
    make_thread_key(&tkey);
    bpf_map_update_elem(&active_ctx, &tkey, &ctxp, BPF_ANY);

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt, EVENT_KEYGEN_ATTEMPT, algo);
    submit_event(evt, STAT_EV_OPENSSL);
    return 0;
}

SEC("uretprobe/openssl_keygen_return")
int probe_evp_keygen_return(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    struct tracked_key tkey = {};
    make_thread_key(&tkey);
    __u64 *ctxp = bpf_map_lookup_elem(&active_ctx, &tkey);
    if (!ctxp) return 0;

    struct ctx_key ckey = {};
    make_ctx_key(&ckey, *ctxp);
    char *algo = bpf_map_lookup_elem(&openssl_ctx_algo, &ckey);
    bpf_map_delete_elem(&active_ctx, &tkey);
    if (!algo) return 0;

    long ret = PT_REGS_RC(ctx);

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt,
               (ret == 1) ? EVENT_KEYGEN_SUCCESS : EVENT_KEYGEN_FAILURE, algo);
    submit_event(evt, STAT_EV_OPENSSL);
    return 0;
}

/* ------------------------------------------------------------------ */
/* BoringSSL                                                          */
/*                                                                    */
/* BoringSSL has no provider-style EVP_PKEY_CTX_new_from_name(). A key */
/* type is selected with EVP_PKEY_CTX_new_id(id) and generated with    */
/* EVP_PKEY_keygen(ctx, &pkey). The adapter resolves both symbols from */
/* the mapped object; no struct offsets are read.                     */
/* ------------------------------------------------------------------ */

SEC("uprobe/boringssl_new_id_entry")
int probe_bssl_new_id_entry(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    struct tracked_key key = {};
    make_thread_key(&key);
    __u32 id = (__u32)PT_REGS_PARM1(ctx);
    bpf_map_update_elem(&pending_pkey_id, &key, &id, BPF_ANY);
    return 0;
}

SEC("uretprobe/boringssl_new_id_return")
int probe_bssl_new_id_return(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    __u64 ctxp = (__u64)PT_REGS_RC(ctx);
    if (!ctxp) return 0;

    struct tracked_key key = {};
    make_thread_key(&key);
    __u32 *id = bpf_map_lookup_elem(&pending_pkey_id, &key);
    if (!id) return 0;

    struct ctx_key ckey = {};
    make_ctx_key(&ckey, ctxp);
    bpf_map_update_elem(&ctx_algo, &ckey, id, BPF_ANY);
    bpf_map_delete_elem(&pending_pkey_id, &key);

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt, EVENT_CONTEXT_CREATED, NULL);
    set_evp_id_name(evt, *id);
    submit_event(evt, STAT_EV_BORINGSSL);
    return 0;
}

SEC("uprobe/boringssl_keygen_entry")
int probe_bssl_keygen_entry(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    __u64 ctxp = (__u64)PT_REGS_PARM1(ctx);
    struct tracked_key tkey = {};
    make_thread_key(&tkey);
    bpf_map_update_elem(&active_ctx, &tkey, &ctxp, BPF_ANY);

    struct ctx_key ckey = {};
    make_ctx_key(&ckey, ctxp);
    __u32 *id = bpf_map_lookup_elem(&ctx_algo, &ckey);
    if (!id) return 0;

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt, EVENT_KEYGEN_ATTEMPT, NULL);
    set_evp_id_name(evt, *id);
    submit_event(evt, STAT_EV_BORINGSSL);
    return 0;
}

SEC("uretprobe/boringssl_keygen_return")
int probe_bssl_keygen_return(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    struct tracked_key tkey = {};
    make_thread_key(&tkey);
    __u64 *ctxp = bpf_map_lookup_elem(&active_ctx, &tkey);
    if (!ctxp) return 0;
    struct ctx_key ckey = {};
    make_ctx_key(&ckey, *ctxp);
    __u32 *id = bpf_map_lookup_elem(&ctx_algo, &ckey);
    bpf_map_delete_elem(&active_ctx, &tkey);
    if (!id) return 0;

    long ret = PT_REGS_RC(ctx);

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt,
               (ret == 1) ? EVENT_KEYGEN_SUCCESS : EVENT_KEYGEN_FAILURE, NULL);
    set_evp_id_name(evt, *id);
    submit_event(evt, STAT_EV_BORINGSSL);
    return 0;
}

/* ------------------------------------------------------------------ */
/* GnuTLS                                                             */
/*                                                                    */
/* gnutls_privkey_generate2(key, algo, bits, flags, data, size) takes  */
/* the algorithm as a public enum argument, so no context tracking is  */
/* needed. GnuTLS returns 0 (GNUTLS_E_SUCCESS) on success.            */
/* ------------------------------------------------------------------ */

SEC("uprobe/gnutls_generate_entry")
int probe_gnutls_generate_entry(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    __u64 keyp = (__u64)PT_REGS_PARM1(ctx);
    __u32 algo = (__u32)PT_REGS_PARM2(ctx);

    if (keyp) {
        struct tracked_key tkey = {};
        make_thread_key(&tkey);
        bpf_map_update_elem(&active_ctx, &tkey, &keyp, BPF_ANY);
        struct ctx_key ckey = {};
        make_ctx_key(&ckey, keyp);
        bpf_map_update_elem(&ctx_algo, &ckey, &algo, BPF_ANY);
    }

    struct crypto_event_t *evt = reserve_event();
    if (evt) {
        fill_event(ctx, evt, EVENT_CONTEXT_CREATED, NULL);
        set_gnutls_algo_name(evt, algo);
        submit_event(evt, STAT_EV_GNUTLS);
    }

    evt = reserve_event();
    if (!evt) return 0;
    fill_event(ctx, evt, EVENT_KEYGEN_ATTEMPT, NULL);
    set_gnutls_algo_name(evt, algo);
    submit_event(evt, STAT_EV_GNUTLS);
    return 0;
}

SEC("uretprobe/gnutls_generate_return")
int probe_gnutls_generate_return(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    struct tracked_key tkey = {};
    make_thread_key(&tkey);
    __u64 *keyp = bpf_map_lookup_elem(&active_ctx, &tkey);
    if (!keyp) return 0;
    struct ctx_key ckey = {};
    make_ctx_key(&ckey, *keyp);
    __u32 *algo = bpf_map_lookup_elem(&ctx_algo, &ckey);
    bpf_map_delete_elem(&active_ctx, &tkey);
    if (!algo) return 0;

    long ret = PT_REGS_RC(ctx);

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt,
               (ret == 0) ? EVENT_KEYGEN_SUCCESS : EVENT_KEYGEN_FAILURE, NULL);
    set_gnutls_algo_name(evt, *algo);
    submit_event(evt, STAT_EV_GNUTLS);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Go static binaries                                                 */
/*                                                                    */
/* Go does not use libcrypto.so. The adapter resolves Go function      */
/* symbols in the executable itself. Only entry probes are used:       */
/* Go's goroutine stacks move, which makes uretprobes unsafe and       */
/* unreliable, so the adapter never claims an outcome. The recorded    */
/* observation is therefore "Keygen Started" with the resolved family. */
/* ------------------------------------------------------------------ */

SEC("uprobe/go_keygen_entry")
int probe_go_keygen_entry(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    __u64 cookie = bpf_get_attach_cookie(ctx);
    __u32 algo_id = QF_COOKIE_ALGO(cookie);
    char *name = bpf_map_lookup_elem(&go_algo_names, &algo_id);

    struct crypto_event_t *evt = reserve_event();
    if (!evt) return 0;

    fill_event(ctx, evt, EVENT_KEYGEN_ATTEMPT, name);
    if (!name) SET_ALGO(evt, "Unknown");
    submit_event(evt, STAT_EV_GO);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
