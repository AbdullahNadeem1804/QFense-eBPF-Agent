/* Go static-binary adapter.
 *
 * Go's crypto packages are compiled into the executable. They do not call
 * libcrypto.so, so an OpenSSL/BoringSSL/GnuTLS probe can never see them. The
 * adapter resolves Go function symbols from the executable itself and attaches
 * a uprobe at the resolved file offset. Symbol names and offsets are never
 * assumed: they are read from the ELF that is actually running, and a build
 * without the expected symbols is reported instead of patched with a guessed
 * offset.
 *
 * Only entry probes are used. Go's goroutine stacks can move, which makes
 * kernel uretprobes unsafe and unreliable (a copied return address can fire
 * for the wrong goroutine). The adapter therefore records Keygen Started for
 * the resolved family and never claims success or failure. The risk engine
 * sees an incomplete lifecycle, which is the accurate state of the evidence.
 *
 * A uprobe at the very first instruction double-counts a call whose prologue
 * grows the goroutine stack: runtime.morestack jumps back to that instruction,
 * so the probe fires again for the same call. The attach offset is therefore
 * moved past a verified stack-guard prologue. If the bytes do not match the
 * known Go pattern, the entry offset is kept and the residual limitation is
 * explicit rather than hidden.
 */

#include "adapter.h"
#include "../probe.skel.h"
#include "../probe.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct go_symbol {
    const char *symbol;
    uint32_t algo_id;
};

static const struct go_symbol GO_SYMBOLS[] = {
    {"crypto/ecdsa.GenerateKey", QF_GO_ALGO_ECDSA},
    {"crypto/rsa.GenerateKey", QF_GO_ALGO_RSA},
    {"crypto/ed25519.GenerateKey", QF_GO_ALGO_ED25519},
    {"crypto/ecdh.(*nistCurve).GenerateKey", QF_GO_ALGO_ECDH},
    {"crypto/ecdh.(*x25519Curve).GenerateKey", QF_GO_ALGO_X25519},
};

#define GO_SYMBOL_COUNT ((int)(sizeof(GO_SYMBOLS) / sizeof(GO_SYMBOLS[0])))

/*
 * Go functions begin with a stack-guard check that branches to
 * runtime.morestack_noctxt. After growing the stack, morestack jumps back to
 * the function's first instruction, so a uprobe at the symbol address fires
 * twice for one logical call. The second entry is real kernel activity, but it
 * is not a second key generation.
 *
 * The fix is to attach after the verified stack-check prologue. That offset is
 * not guessed: the exact instruction pattern is read from the object being
 * instrumented. Only when the pattern is present is the offset moved; a
 * function without it keeps the entry probe, and any residual double count is
 * reported rather than hidden.
 *
 *   cmp 0x10(%r14),%rsp       49 3b 66 10
 *   cmp 0x10(%r14),%r12       4d 3b 66 10   (after lea disp32(%rsp),%r12)
 *   jcc rel32                 0f 8x xx xx xx xx
 */
static size_t go_after_stackcheck(const char *path, size_t symbol_offset) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return symbol_offset;
    unsigned char buf[32];
    ssize_t n = pread(fd, buf, sizeof(buf), (off_t)symbol_offset);
    close(fd);
    if (n < 10) return symbol_offset;

    size_t i = 0;
    if (n >= 8 && buf[0] == 0x4c && buf[1] == 0x8d && buf[2] == 0xa4 &&
        buf[3] == 0x24)
        i = 8; /* lea disp32(%rsp),%r12 */
    if ((size_t)n < i + 10) return symbol_offset;
    bool cmp_sp = buf[i] == 0x49 && buf[i + 1] == 0x3b &&
                  buf[i + 2] == 0x66 && buf[i + 3] == 0x10;
    bool cmp_r12 = buf[i] == 0x4d && buf[i + 1] == 0x3b &&
                   buf[i + 2] == 0x66 && buf[i + 3] == 0x10;
    if (!cmp_sp && !cmp_r12) return symbol_offset;
    if (buf[i + 4] != 0x0f || (buf[i + 5] & 0xf0) != 0x80)
        return symbol_offset;

    int32_t rel;
    memcpy(&rel, &buf[i + 6], sizeof(rel));
    long target = (long)(i + 10) + rel;
    /* The branch must go forward to a plausible morestack stub; otherwise the
     * bytes only look like a stack check and the entry offset is kept. */
    if (target <= (long)(i + 10) + 0x40 || target >= 0x10000)
        return symbol_offset;
    return symbol_offset + i + 10;
}

/* A cheap verdict used by discovery so a stripped Go binary is not retried on
 * every scan. Attachment still resolves each symbol again from the live ELF. */
bool qf_go_supports_binary(const char *path) {
    for (int i = 0; i < GO_SYMBOL_COUNT; i++) {
        if (qf_elf_has_symbol(path, GO_SYMBOLS[i].symbol)) return true;
    }
    return false;
}

/* A stripped binary has no symbol table, but Go keeps function names in
 * .gopclntab/.rodata. If one of the symbols the adapter understands is still
 * present as a string, the binary is relevant and its lack of symbols is worth
 * reporting. An arbitrary stripped Go binary without these names is silently
 * skipped instead of flooding the log. */
bool qf_go_looks_relevant(const char *path) {
    for (int i = 0; i < GO_SYMBOL_COUNT; i++) {
        if (qf_elf_contains_string(path, GO_SYMBOLS[i].symbol)) return true;
    }
    return false;
}

int qf_go_attach(struct probe_bpf *skel, struct qf_lib *lib,
                 const struct qf_seen *seen) {
    int attached = 0;
    for (int i = 0; i < GO_SYMBOL_COUNT; i++) {
        size_t off =
            qf_symbol_file_offset(seen->map_path, GO_SYMBOLS[i].symbol);
        if (!off) {
            /* Go versions and build flags change the symbol set. A missing
             * symbol is reported and skipped; it is never replaced by an
             * offset from another build. */
            qf_report("go: symbol absent path=%s symbol=%s",
                      seen->mapped_name, GO_SYMBOLS[i].symbol);
            continue;
        }
        qf_set_probe_name(lib, (uint32_t)i, GO_SYMBOLS[i].symbol);
        size_t probe_off = go_after_stackcheck(seen->map_path, off);
        if (probe_off != off) {
            fprintf(stderr,
                    "[info] go: probe after stack check symbol=%s "
                    "entry=0x%zx probe=0x%zx delta=%zu\n",
                    GO_SYMBOLS[i].symbol, off, probe_off,
                    probe_off - off);
            fflush(stderr);
        } else {
            fprintf(stderr,
                    "[info] go: no stack-guard prologue symbol=%s "
                    "entry=0x%zx (entry probe kept)\n",
                    GO_SYMBOLS[i].symbol, off);
            fflush(stderr);
        }
        uint64_t cookie = ((uint64_t)GO_SYMBOLS[i].algo_id << 32) |
                          ((uint64_t)i << 16) | (lib->id & 0xffffU);
        if (qf_attach_probe_cookie(lib, skel->progs.probe_go_keygen_entry,
                                   false, seen->map_path, probe_off, cookie,
                                   GO_SYMBOLS[i].symbol) != 0)
            continue;
        attached++;
    }
    if (attached == 0) {
        qf_report("go: no supported key-generation symbols path=%s",
                  seen->mapped_name);
        return -1;
    }
    return 0;
}

const struct qf_adapter qf_adapter_go = {
    .name = "go",
    .implementation = "go",
    .lib_substr = NULL,
    .static_go = true,
    .identify = NULL,
    .attach = NULL, /* discovery calls qf_go_attach directly */
};
