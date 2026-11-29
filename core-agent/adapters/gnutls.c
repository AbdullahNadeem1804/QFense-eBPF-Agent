/* GnuTLS adapter.
 *
 * gnutls_privkey_generate2() selects the public-key algorithm with a public
 * enum argument, so unlike OpenSSL/BoringSSL there is no name or id to carry
 * across calls. The adapter reads that argument directly.
 */

#include "adapter.h"
#include "../probe.skel.h"
#include "../probe.h"

static bool identify_gnutls(const char *path) {
    return qf_elf_has_symbol(path, "gnutls_privkey_generate2");
}

static int attach_gnutls(struct probe_bpf *skel, struct qf_lib *lib,
                         const struct qf_seen *seen) {
    size_t off = qf_symbol_file_offset(seen->map_path,
                                       "gnutls_privkey_generate2");
    if (!off) {
        qf_report("gnutls: missing gnutls_privkey_generate2 path=%s",
                  seen->mapped_name);
        return -1;
    }

    qf_set_probe_name(lib, 0, "gnutls_privkey_generate2");

    if (qf_attach_probe(lib, skel->progs.probe_gnutls_generate_entry, false,
                        seen->map_path, off, 0,
                        "gnutls_privkey_generate2") != 0)
        return -1;
    if (qf_attach_probe(lib, skel->progs.probe_gnutls_generate_return, true,
                        seen->map_path, off, 0,
                        "gnutls_privkey_generate2(return)") != 0)
        return -1;
    return 0;
}

const struct qf_adapter qf_adapter_gnutls = {
    .name = "gnutls",
    .implementation = "gnutls",
    .lib_substr = "libgnutls.so",
    .static_go = false,
    .identify = identify_gnutls,
    .attach = attach_gnutls,
};
