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
 */

#include "adapter.h"
#include "../probe.skel.h"
#include "../probe.h"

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
        uint64_t cookie = ((uint64_t)GO_SYMBOLS[i].algo_id << 32) |
                          ((uint64_t)i << 16) | (lib->id & 0xffffU);
        if (qf_attach_probe_cookie(lib, skel->progs.probe_go_keygen_entry,
                                   false, seen->map_path, off, cookie,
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
