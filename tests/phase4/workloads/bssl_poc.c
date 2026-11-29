/* Real BoringSSL workload: key generation through the public EVP API.
 * BoringSSL has no EVP_PKEY_CTX_new_from_name, so this selects each key type
 * with EVP_PKEY_CTX_new_id and generates with EVP_PKEY_keygen. */
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <string.h>

static int gen(int type, const char *name, int bits, int curve_nid) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(type, NULL);
    if (!ctx) {
        fprintf(stderr, "bssl: new_id %s failed\n", name);
        return 1;
    }
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        fprintf(stderr, "bssl: keygen_init %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    if (bits > 0 && type == EVP_PKEY_RSA &&
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
        fprintf(stderr, "bssl: set bits %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    if (curve_nid != 0 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, curve_nid) <= 0) {
        fprintf(stderr, "bssl: set curve %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    EVP_PKEY *pkey = NULL;
    int rc = EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    if (rc <= 0 || !pkey) {
        fprintf(stderr, "bssl: keygen %s failed\n", name);
        return 1;
    }
    printf("bssl keygen ok: %s\n", name);
    EVP_PKEY_free(pkey);
    return 0;
}

/* BoringSSL assigns its own NIDs to the modern curves; these are not the
 * OpenSSL values. The constants are spelled out so the workload can be built
 * against OpenSSL headers while still exercising BoringSSL's numbering. */
#ifndef BSSL_NID_X25519
#define BSSL_NID_X25519 948
#endif
#ifndef BSSL_NID_ED25519
#define BSSL_NID_ED25519 949
#endif

int main(int argc, char **argv) {
    int rounds = 1;
    if (argc > 1) sscanf(argv[1], "%d", &rounds);
    int rc = 0;
    for (int i = 0; i < rounds; i++) {
        rc |= gen(EVP_PKEY_RSA, "RSA", 2048, 0);
        rc |= gen(EVP_PKEY_EC, "EC-P256", 0, NID_X9_62_prime256v1);
        rc |= gen(BSSL_NID_X25519, "X25519", 0, 0);
        rc |= gen(BSSL_NID_ED25519, "Ed25519", 0, 0);
    }
    printf("bssl poc complete rounds=%d rc=%d\n", rounds, rc);
    return rc;
}
