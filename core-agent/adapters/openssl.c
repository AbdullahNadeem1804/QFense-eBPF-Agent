/* OpenSSL 3 reference adapter. This preserves the validated Phase 0-3
 * instrumentation: EVP_PKEY_CTX_new_from_name supplies the algorithm name and
 * EVP_PKEY_generate supplies the outcome. */

#include "adapter.h"
#include "../probe.skel.h"
#include "../probe.h"

static bool identify_openssl(const char *path) {
    return qf_elf_has_symbol(path, "EVP_PKEY_CTX_new_from_name") &&
           qf_elf_has_symbol(path, "EVP_PKEY_generate");
}

static int attach_openssl(struct probe_bpf *skel, struct qf_lib *lib,
                          const struct qf_seen *seen) {
    size_t off_ctx =
        qf_symbol_file_offset(seen->map_path, "EVP_PKEY_CTX_new_from_name");
    size_t off_gen = qf_symbol_file_offset(seen->map_path, "EVP_PKEY_generate");
    if (!off_ctx || !off_gen) {
        qf_report("openssl: missing symbols path=%s ctx=0x%zx keygen=0x%zx "
                  "(OpenSSL 3 provider API required)",
                  seen->mapped_name, off_ctx, off_gen);
        return -1;
    }

    qf_set_probe_name(lib, 0, "EVP_PKEY_CTX_new_from_name");
    qf_set_probe_name(lib, 1, "EVP_PKEY_generate");
    qf_set_probe_name(lib, 2, "EVP_PKEY_generate");

    if (qf_attach_probe(lib, skel->progs.probe_evp_context, false,
                        seen->map_path, off_ctx, 0,
                        "EVP_PKEY_CTX_new_from_name") != 0)
        return -1;
    if (qf_attach_probe(lib, skel->progs.probe_evp_context_return, true,
                        seen->map_path, off_ctx, 0,
                        "EVP_PKEY_CTX_new_from_name(return)") != 0)
        return -1;
    if (qf_attach_probe(lib, skel->progs.probe_evp_keygen_entry, false,
                        seen->map_path, off_gen, 1, "EVP_PKEY_generate") != 0)
        return -1;
    if (qf_attach_probe(lib, skel->progs.probe_evp_keygen_return, true,
                        seen->map_path, off_gen, 2,
                        "EVP_PKEY_generate(return)") != 0)
        return -1;
    return 0;
}

const struct qf_adapter qf_adapter_openssl = {
    .name = "openssl",
    .implementation = "openssl",
    .lib_substr = "libcrypto.so.3",
    .static_go = false,
    .identify = identify_openssl,
    .attach = attach_openssl,
};
