#ifndef __PROBE_H
#define __PROBE_H

#define EVENT_CONTEXT_CREATED 0
#define EVENT_KEYGEN_ATTEMPT  1
#define EVENT_KEYGEN_SUCCESS  2
#define EVENT_KEYGEN_FAILURE  3

/*
 * Attachment cookie layout (Phase 4).
 *
 *   bits  0..15  library/object id within the agent
 *   bits 16..23  probe/symbol index within that object
 *   bits 32..63  optional algorithm id (used by the Go static-binary adapter)
 *
 * Keeping the library id in the low 16 bits means the OpenSSL adapter's
 * historical cookie semantics (cookie == library id) are unchanged.
 */
#define QF_COOKIE_LIB(c)   ((__u32)((c) & 0xffffU))
#define QF_COOKIE_PROBE(c) ((__u32)(((c) >> 16) & 0xffU))
#define QF_COOKIE_ALGO(c)  ((__u32)(((c) >> 32) & 0xffffffffU))

/* Algorithm ids for the Go adapter's array map. 0 is reserved for "unknown". */
#define QF_GO_ALGO_UNKNOWN 0
#define QF_GO_ALGO_RSA     1
#define QF_GO_ALGO_ECDSA   2
#define QF_GO_ALGO_ED25519 3
#define QF_GO_ALGO_ECDH    4
#define QF_GO_ALGO_X25519  5
#define QF_GO_ALGO_MAX     7

/* Per-CPU diagnostic counters (bpftool map name: stats). */
enum {
    STAT_RINGBUF_DROPS = 0,
    STAT_EV_OPENSSL,
    STAT_EV_BORINGSSL,
    STAT_EV_GNUTLS,
    STAT_EV_GO,
    STAT_MAX,
};

struct crypto_event_t {
    unsigned long long cgroup_id;
    unsigned long long timestamp_ns;   /* bpf_ktime_get_ns(): monotonic since boot, not UTC */
    unsigned int pid;                  /* thread-group ID (TGID) */
    unsigned int tid;                  /* thread ID */
    unsigned long long process_start_time_ns; /* task->start_boottime, 0 if unknown */
    unsigned int library_id;           /* uprobe attachment cookie library id, 0 if unknown */
    unsigned char event_type;
    unsigned char probe_id;            /* symbol index within the attached object */
    char comm[16];
    char algo_name[32];
};

#endif /* __PROBE_H */
