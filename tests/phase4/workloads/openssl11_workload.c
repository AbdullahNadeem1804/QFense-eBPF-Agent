/* OpenSSL 1.1.1 workload. It only uses the pre-provider API, so it is a valid
 * real workload that the Phase 4 OpenSSL 3 adapter must reject, not guess. */
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <time.h>

static int gen(int type, const char *name) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(type, NULL);
    if (!ctx) return 1;
    if (EVP_PKEY_keygen_init(ctx) <= 0) { EVP_PKEY_CTX_free(ctx); return 1; }
    EVP_PKEY *pkey = NULL;
    int rc = EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    if (rc <= 0 || !pkey) return 1;
    printf("openssl-1.1 keygen ok: %s\n", name);
    EVP_PKEY_free(pkey);
    return 0;
}

int main(int argc, char **argv) {
    int rounds = 1;
    if (argc > 1) sscanf(argv[1], "%d", &rounds);
    for (int i = 0; i < rounds; i++) {
        if (gen(EVP_PKEY_RSA, "RSA")) return 1;
        struct timespec ts = {.tv_sec = 0, .tv_nsec = 100000000};
        nanosleep(&ts, NULL);
    }
    printf("openssl1.1 workload complete rounds=%d\n", rounds);
    return 0;
}
