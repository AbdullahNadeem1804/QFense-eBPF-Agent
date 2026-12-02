/* BoringSSL adapter.
 *
 * BoringSSL deliberately does not implement the OpenSSL 3 provider API, so
 * EVP_PKEY_CTX_new_from_name does not exist. Keys are selected with
 * EVP_PKEY_CTX_new_id() and generated with EVP_PKEY_keygen(). The id is carried
 * from new_id() to keygen() through a BPF map keyed by the context pointer; the
 * adapter never reads BoringSSL's private EVP_PKEY_CTX layout, so a layout
 * change does not silently produce a wrong algorithm.
 */

#include "adapter.h"
#include "../probe.skel.h"
#include "../probe.h"

static bool identify_boringssl(const char *path) {
    /* CBS_get_asn1 is a real exported BoringSSL primitive (CBS_init is an
     * inline function, not a symbol). OpenSSL does not export any CBS_*
     * symbol. The absence of the provider-style constructor and presence of
     * the id-based one complete the distinction. This prevents an OpenSSL
     * 1.1.1 library (which also has new_id/keygen but no new_from_name) from
     * being misclassified as BoringSSL. */
    return qf_elf_has_symbol(path, "CBS_get_asn1") &&
           qf_elf_has_symbol(path, "EVP_PKEY_CTX_new_id") &&
           qf_elf_has_symbol(path, "EVP_PKEY_keygen") &&
           !qf_elf_has_symbol(path, "EVP_PKEY_CTX_new_from_name");
}

static int attach_boringssl(struct probe_bpf *skel, struct qf_lib *lib,
                            const struct qf_seen *seen) {
    size_t off_new =
        qf_symbol_file_offset(seen->map_path, "EVP_PKEY_CTX_new_id");
    size_t off_gen = qf_symbol_file_offset(seen->map_path, "EVP_PKEY_keygen");
    if (!off_new || !off_gen) {
        qf_report("boringssl: missing symbols path=%s new_id=0x%zx "
                  "keygen=0x%zx",
                  seen->mapped_name, off_new, off_gen);
        return -1;
    }

    qf_set_probe_name(lib, 0, "EVP_PKEY_CTX_new_id");
    qf_set_probe_name(lib, 1, "EVP_PKEY_keygen");

    if (qf_attach_probe(lib, skel->progs.probe_bssl_new_id_entry, false,
                        seen->map_path, off_new, 0,
                        "EVP_PKEY_CTX_new_id") != 0)
        return -1;
    if (qf_attach_probe(lib, skel->progs.probe_bssl_new_id_return, true,
                        seen->map_path, off_new, 0,
                        "EVP_PKEY_CTX_new_id(return)") != 0)
        return -1;
    if (qf_attach_probe(lib, skel->progs.probe_bssl_keygen_entry, false,
                        seen->map_path, off_gen, 1, "EVP_PKEY_keygen") != 0)
        return -1;
    if (qf_attach_probe(lib, skel->progs.probe_bssl_keygen_return, true,
                        seen->map_path, off_gen, 1,
                        "EVP_PKEY_keygen(return)") != 0)
        return -1;
    return 0;
}

const struct qf_adapter qf_adapter_boringssl = {
    .name = "boringssl",
    .implementation = "boringssl",
    .lib_substr = "libcrypto",
    .static_go = false,
    .identify = identify_boringssl,
    .attach = attach_boringssl,
};
