/*
 * Phase 6A controlled OpenSSL workload.
 *
 * One process performs a fixed number of cryptographic operations and reports
 * its own elapsed time, CPU time and peak RSS as a single JSON line. Keeping
 * the loop in one process removes process-startup noise from the measurement
 * and makes the expected QFense event count exact:
 *
 *   RSA/EC keygen: 3 events per iteration
 *     EVP_PKEY_CTX_new_from_name -> Context Created
 *     EVP_PKEY_generate         -> Keygen Started / Keygen Success
 *
 *   sha256: 0 events
 *
 * The OpenSSL declarations are written locally instead of including the
 * libssl-dev headers. Only the runtime libcrypto.so.3 development headers are
 * absent on the benchmark VM; the ABI is stable for the functions used here.
 *
 * Build:
 *   gcc -O2 -Wall -o bench-workload bench_workload.c -lcrypto
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

/* Opaque OpenSSL 3.0 types. */
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;

/* Opaque-argument prototypes for the instrumented and control paths. */
extern EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *libctx,
                                                const char *name,
                                                const char *propquery);
extern int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx);
extern int EVP_PKEY_CTX_set_rsa_keygen_bits(EVP_PKEY_CTX *ctx, int bits);
extern int EVP_PKEY_CTX_set_group_name(EVP_PKEY_CTX *ctx, const char *name);
extern int EVP_PKEY_generate(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey);
extern void EVP_PKEY_free(EVP_PKEY *pkey);
extern void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx);

extern EVP_MD_CTX *EVP_MD_CTX_new(void);
extern void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
extern const EVP_MD *EVP_sha256(void);
extern int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, void *engine);
extern int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t count);
extern int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *md,
                              unsigned int *s);

static long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static double rusage_seconds(struct timeval value) {
    return (double)value.tv_sec + (double)value.tv_usec / 1000000.0;
}

static int generate_rsa(int iterations, int bits) {
    for (int i = 0; i < iterations; i++) {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        if (ctx == NULL) {
            fprintf(stderr, "EVP_PKEY_CTX_new_from_name(RSA) failed\n");
            return 1;
        }
        if (EVP_PKEY_keygen_init(ctx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
            fprintf(stderr, "RSA keygen init failed\n");
            EVP_PKEY_CTX_free(ctx);
            return 1;
        }
        EVP_PKEY *key = NULL;
        if (EVP_PKEY_generate(ctx, &key) <= 0) {
            fprintf(stderr, "RSA EVP_PKEY_generate failed\n");
            EVP_PKEY_CTX_free(ctx);
            return 1;
        }
        EVP_PKEY_free(key);
        EVP_PKEY_CTX_free(ctx);
    }
    return 0;
}

static int generate_ec(int iterations, const char *curve) {
    for (int i = 0; i < iterations; i++) {
        EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (ctx == NULL) {
            fprintf(stderr, "EVP_PKEY_CTX_new_from_name(EC) failed\n");
            return 1;
        }
        if (EVP_PKEY_keygen_init(ctx) <= 0 ||
            EVP_PKEY_CTX_set_group_name(ctx, curve) <= 0) {
            fprintf(stderr, "EC keygen init failed for curve %s\n", curve);
            EVP_PKEY_CTX_free(ctx);
            return 1;
        }
        EVP_PKEY *key = NULL;
        if (EVP_PKEY_generate(ctx, &key) <= 0) {
            fprintf(stderr, "EC EVP_PKEY_generate failed\n");
            EVP_PKEY_CTX_free(ctx);
            return 1;
        }
        EVP_PKEY_free(key);
        EVP_PKEY_CTX_free(ctx);
    }
    return 0;
}

static int digest_sha256(int iterations, int bytes) {
    unsigned char *buffer = malloc((size_t)bytes);
    if (buffer == NULL) {
        fprintf(stderr, "buffer allocation failed\n");
        return 1;
    }
    for (int i = 0; i < bytes; i++) {
        buffer[i] = (unsigned char)(i * 31 + 7);
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        fprintf(stderr, "EVP_MD_CTX_new failed\n");
        free(buffer);
        return 1;
    }
    unsigned char out[64];
    unsigned int out_len = 0;
    for (int i = 0; i < iterations; i++) {
        if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) <= 0 ||
            EVP_DigestUpdate(ctx, buffer, (size_t)bytes) <= 0 ||
            EVP_DigestFinal_ex(ctx, out, &out_len) <= 0) {
            fprintf(stderr, "SHA-256 digest failed\n");
            EVP_MD_CTX_free(ctx);
            free(buffer);
            return 1;
        }
    }
    EVP_MD_CTX_free(ctx);
    free(buffer);
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "usage: %s --algo rsa|ec|sha256|hold --iterations N "
            "[--bits 2048] [--curve prime256v1] [--bytes 1048576] "
            "[--label NAME]\n",
            prog);
}

int main(int argc, char **argv) {
    const char *algo = NULL;
    const char *curve = "prime256v1";
    const char *label = "";
    int iterations = 0;
    int bits = 2048;
    int bytes = 1048576;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--algo") == 0 && i + 1 < argc) {
            algo = argv[++i];
        } else if (strcmp(argv[i], "--iterations") == 0 && i + 1 < argc) {
            iterations = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--bits") == 0 && i + 1 < argc) {
            bits = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--curve") == 0 && i + 1 < argc) {
            curve = argv[++i];
        } else if (strcmp(argv[i], "--bytes") == 0 && i + 1 < argc) {
            bytes = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc) {
            label = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 ||
                   strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (algo == NULL || iterations <= 0) {
        usage(argv[0]);
        return 2;
    }

    struct rusage before;
    struct rusage after;
    if (getrusage(RUSAGE_SELF, &before) != 0) {
        fprintf(stderr, "getrusage before failed\n");
        return 1;
    }

    long long started = now_ns();
    int rc;
    if (strcmp(algo, "rsa") == 0) {
        rc = generate_rsa(iterations, bits);
    } else if (strcmp(algo, "ec") == 0) {
        rc = generate_ec(iterations, curve);
    } else if (strcmp(algo, "sha256") == 0) {
        rc = digest_sha256(iterations, bytes);
    } else if (strcmp(algo, "hold") == 0) {
        /* Keep the process (and its libcrypto mapping) alive so the
         * container-local library scanner can attach to the inode. */
        struct timespec delay = {.tv_sec = iterations, .tv_nsec = 0};
        while (nanosleep(&delay, &delay) != 0) {
            if (errno != EINTR) break;
        }
        rc = 0;
    } else {
        fprintf(stderr, "unknown algorithm: %s\n", algo);
        return 2;
    }
    long long finished = now_ns();

    if (getrusage(RUSAGE_SELF, &after) != 0) {
        fprintf(stderr, "getrusage after failed\n");
        return 1;
    }

    double user_s = rusage_seconds(after.ru_utime) -
                    rusage_seconds(before.ru_utime);
    double sys_s = rusage_seconds(after.ru_stime) - rusage_seconds(before.ru_stime);

    printf(
        "{\"label\":\"%s\",\"algo\":\"%s\",\"iterations\":%d,"
        "\"elapsed_ns\":%lld,\"cpu_user_s\":%.6f,\"cpu_sys_s\":%.6f,"
        "\"maxrss_kb\":%ld}\n",
        label, algo, iterations, finished - started, user_s, sys_s,
        after.ru_maxrss);
    fflush(stdout);
    return rc;
}
