/* OpenSSL 3 real workload: provider name-based context plus EVP_PKEY_generate.
 * This is the exact API pair the reference adapter instruments. */
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int gen(const char *name, const char *group, int rsa_bits) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (!ctx) {
        fprintf(stderr, "ossl: new_from_name %s failed\n", name);
        return 1;
    }
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        fprintf(stderr, "ossl: keygen_init %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    if (group && EVP_PKEY_CTX_set_group_name(ctx, group) <= 0) {
        fprintf(stderr, "ossl: set_group %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    if (rsa_bits > 0 &&
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, rsa_bits) <= 0) {
        fprintf(stderr, "ossl: set_rsa_bits %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_generate(ctx, &pkey) <= 0 || !pkey) {
        fprintf(stderr, "ossl: generate %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    printf("openssl keygen ok: %s\n", name);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return 0;
}

int main(int argc, char **argv) {
    int rounds = 1;
    if (argc > 1) sscanf(argv[1], "%d", &rounds);
    for (int i = 0; i < rounds; i++) {
        if (gen("RSA", NULL, 2048)) return 1;
        if (gen("EC", "prime256v1", 0)) return 1;
        if (gen("X25519", NULL, 0)) return 1;
        if (gen("ED25519", NULL, 0)) return 1;
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 100000000};
        nanosleep(&ts, NULL);
    }
    printf("openssl3 workload complete rounds=%d\n", rounds);
    return 0;
}
