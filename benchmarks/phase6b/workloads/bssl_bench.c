/*
 * Phase 6B BoringSSL benchmark workload.
 *
 * The default "full" mode exercises one RSA-2048, EC P-256, X25519 and
 * Ed25519 key generation per round, matching the Phase 4 BoringSSL PoC.
 * "fast" mode omits RSA so a dense event stream can be produced without
 * letting RSA prime search dominate the measurement.
 *
 * Every generated key emits exactly three QFense events (Context Created,
 * Keygen Started, Keygen Success), which makes the expected count exact.
 *
 * Build (against a BoringSSL include/ directory):
 *   gcc -O2 -Wall -I<bssl>/include bssl_bench.c -o bssl-bench \
 *       -L<bssl> -lcrypto
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#ifndef NID_X9_62_prime256v1
#define NID_X9_62_prime256v1 415
#endif

/* BoringSSL uses its own NIDs for the modern curves. */
#ifndef BSSL_NID_X25519
#define BSSL_NID_X25519 948
#endif
#ifndef BSSL_NID_ED25519
#define BSSL_NID_ED25519 949
#endif

static long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static double rusage_seconds(struct timeval value) {
    return (double)value.tv_sec + (double)value.tv_usec / 1000000.0;
}

static int gen(int type, const char *name, int bits, int curve_nid) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(type, NULL);
    if (ctx == NULL) {
        fprintf(stderr, "bssl-bench: new_id %s failed\n", name);
        return 1;
    }
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        fprintf(stderr, "bssl-bench: keygen_init %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    if (bits > 0 && type == EVP_PKEY_RSA &&
        EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
        fprintf(stderr, "bssl-bench: set bits %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    if (curve_nid != 0 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, curve_nid) <= 0) {
        fprintf(stderr, "bssl-bench: set curve %s failed\n", name);
        EVP_PKEY_CTX_free(ctx);
        return 1;
    }
    EVP_PKEY *pkey = NULL;
    int rc = EVP_PKEY_keygen(ctx, &pkey);
    EVP_PKEY_CTX_free(ctx);
    if (rc <= 0 || pkey == NULL) {
        fprintf(stderr, "bssl-bench: keygen %s failed\n", name);
        return 1;
    }
    EVP_PKEY_free(pkey);
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "usage: %s [rounds] [--fast] [--hold SECONDS]\n", prog);
}

int main(int argc, char **argv) {
    int rounds = 1;
    int fast = 0;
    int hold = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--fast") == 0) {
            fast = 1;
        } else if (strcmp(argv[i], "--hold") == 0 && i + 1 < argc) {
            hold = atoi(argv[++i]);
        } else if (strncmp(argv[i], "--", 2) != 0) {
            rounds = atoi(argv[i]);
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (rounds < 0 || hold < 0) {
        usage(argv[0]);
        return 2;
    }
    if (hold > 0) {
        struct timespec delay = {.tv_sec = hold, .tv_nsec = 0};
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
        }
        return 0;
    }

    struct rusage before, after;
    if (getrusage(RUSAGE_SELF, &before) != 0) return 1;
    long long started = now_ns();
    int rc = 0;
    for (int i = 0; i < rounds && rc == 0; i++) {
        if (!fast) rc |= gen(EVP_PKEY_RSA, "RSA", 2048, 0);
        rc |= gen(EVP_PKEY_EC, "EC-P256", 0, NID_X9_62_prime256v1);
        rc |= gen(BSSL_NID_X25519, "X25519", 0, 0);
        rc |= gen(BSSL_NID_ED25519, "Ed25519", 0, 0);
    }
    long long finished = now_ns();
    if (getrusage(RUSAGE_SELF, &after) != 0) return 1;

    printf(
        "{\"label\":\"bssl\",\"mode\":\"%s\",\"rounds\":%d,"
        "\"elapsed_ns\":%lld,\"cpu_user_s\":%.6f,\"cpu_sys_s\":%.6f,"
        "\"maxrss_kb\":%ld}\n",
        fast ? "fast" : "full", rounds, finished - started,
        rusage_seconds(after.ru_utime) - rusage_seconds(before.ru_utime),
        rusage_seconds(after.ru_stime) - rusage_seconds(before.ru_stime),
        after.ru_maxrss);
    return rc;
}
