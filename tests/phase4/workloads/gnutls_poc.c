/* Real GnuTLS workload: private-key generation through the public API.
 * gnutls_privkey_generate2 takes the algorithm as an enum argument, so the
 * adapter reads it directly instead of tracking a context. */
#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <stdio.h>

static int gen(gnutls_pk_algorithm_t algo, const char *name, unsigned bits) {
    gnutls_privkey_t key = NULL;
    int rc = gnutls_privkey_init(&key);
    if (rc < 0) {
        fprintf(stderr, "gnutls: init %s failed: %s\n", name,
                gnutls_strerror(rc));
        return 1;
    }
    rc = gnutls_privkey_generate2(key, algo, bits, 0, NULL, 0);
    if (rc < 0) {
        fprintf(stderr, "gnutls: generate %s failed: %s\n", name,
                gnutls_strerror(rc));
        gnutls_privkey_deinit(key);
        return 1;
    }
    printf("gnutls keygen ok: %s (%u bits)\n", name, bits);
    gnutls_privkey_deinit(key);
    return 0;
}

int main(int argc, char **argv) {
    int rounds = 1;
    if (argc > 1) sscanf(argv[1], "%d", &rounds);
    if (gnutls_global_init() < 0) {
        fprintf(stderr, "gnutls: global_init failed\n");
        return 1;
    }
    int rc = 0;
    for (int i = 0; i < rounds; i++) {
        rc |= gen(GNUTLS_PK_RSA, "RSA", 2048);
        rc |= gen(GNUTLS_PK_ECDSA, "ECDSA-P256", 256);
        rc |= gen(GNUTLS_PK_ECDH_X25519, "X25519", 256);
        rc |= gen(GNUTLS_PK_EDDSA_ED25519, "Ed25519", 256);
    }
    printf("gnutls poc complete rounds=%d rc=%d\n", rounds, rc);
    gnutls_global_deinit();
    return rc;
}
