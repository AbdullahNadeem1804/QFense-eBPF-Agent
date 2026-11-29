#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "probe.h"

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} rb SEC(".maps");

/*
 * The key includes the process start time, not only the PID. A reused PID
 * therefore cannot inherit another process's OpenSSL context/algorithm state.
 */
struct tracked_key {
    __u32 pid;
    __u32 pad;
    __u64 start_time_ns;
};

struct {
    /* LRU keeps bounded memory on a long-running node. The key includes the
     * process start time, so eviction or reuse can never transfer algorithm
     * state to a different process. */
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct tracked_key);
    __type(value, char[32]);
    __uint(max_entries, 10240);
} tracked_pids SEC(".maps");

const volatile int target_pid = -1;

static __always_inline __u64 current_start_time_ns(void) {
    struct task_struct *task = bpf_get_current_task_btf();
    if (!task) return 0;
    return BPF_CORE_READ(task, start_boottime);
}

static __always_inline void make_key(struct tracked_key *key) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    key->pid = pid_tgid >> 32;
    key->pad = 0;
    key->start_time_ns = current_start_time_ns();
}

static __always_inline void fill_event(struct pt_regs *ctx,
                                       struct crypto_event_t *evt,
                                       __u8 event_type,
                                       const char *algo) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    evt->cgroup_id = bpf_get_current_cgroup_id();
    evt->timestamp_ns = bpf_ktime_get_ns();
    evt->pid = pid_tgid >> 32;
    evt->tid = (__u32)pid_tgid;
    evt->process_start_time_ns = current_start_time_ns();
    evt->library_id = (__u32)bpf_get_attach_cookie(ctx);
    evt->event_type = event_type;
    bpf_get_current_comm(&evt->comm, sizeof(evt->comm));
    __builtin_memset(evt->algo_name, 0, sizeof(evt->algo_name));
    if (algo)
        __builtin_memcpy(evt->algo_name, algo, sizeof(evt->algo_name));
}

SEC("uprobe/context")
int probe_evp_context(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    char algo[32] = {};
    const char *name_ptr = (const char *)PT_REGS_PARM2(ctx);
    if (name_ptr) {
        bpf_probe_read_user_str(&algo, sizeof(algo), name_ptr);
        struct tracked_key key = {};
        make_key(&key);
        bpf_map_update_elem(&tracked_pids, &key, &algo, BPF_ANY);
    }

    struct crypto_event_t *evt;
    evt = bpf_ringbuf_reserve(&rb, sizeof(*evt), 0);
    if (!evt) return 0;

    fill_event(ctx, evt, EVENT_CONTEXT_CREATED, algo);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("uprobe/keygen_entry")
int probe_evp_keygen_entry(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    struct tracked_key key = {};
    make_key(&key);
    char *algo = bpf_map_lookup_elem(&tracked_pids, &key);
    if (!algo) return 0;

    struct crypto_event_t *evt;
    evt = bpf_ringbuf_reserve(&rb, sizeof(*evt), 0);
    if (!evt) return 0;

    fill_event(ctx, evt, EVENT_KEYGEN_ATTEMPT, algo);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

SEC("uretprobe/keygen_return")
int probe_evp_keygen_return(struct pt_regs *ctx) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (target_pid != -1 && pid != target_pid) return 0;

    struct tracked_key key = {};
    make_key(&key);
    char *algo = bpf_map_lookup_elem(&tracked_pids, &key);
    if (!algo) return 0;

    long ret = PT_REGS_RC(ctx);

    struct crypto_event_t *evt;
    evt = bpf_ringbuf_reserve(&rb, sizeof(*evt), 0);
    if (!evt) return 0;

    fill_event(ctx, evt,
               (ret == 1) ? EVENT_KEYGEN_SUCCESS : EVENT_KEYGEN_FAILURE, algo);
    bpf_ringbuf_submit(evt, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
