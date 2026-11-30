/*
 * Phase 6B GnuTLS benchmark workload.
 *
 * "full" mode generates RSA-2048, ECDSA P-256, X25519 and Ed25519 keys per
 * round. "fast" mode omits RSA for a dense event stream. GnuTLS performs
 * context setup and generation in one call, so each key still produces three
 * QFense events.
 *
 * Build:
 *   gcc -O2 -Wall gnutls_bench.c -o gnutls-bench -lgnutls
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include <gnutls/abstract.h>
#include <gnutls/gnutls.h>

static long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static double rusage_seconds(struct timeval value) {
    return (double)value.tv_sec + (double)value.tv_usec / 1000000.0;
}

static int gen(gnutls_pk_algorithm_t algo, const char *name, unsigned bits) {
    gnutls_privkey_t key = NULL;
    int rc = gnutls_privkey_init(&key);
    if (rc < 0) {
        fprintf(stderr, "gnutls-bench: init %s failed: %s\n", name,
                gnutls_strerror(rc));
        return 1;
    }
    rc = gnutls_privkey_generate2(key, algo, bits, 0, NULL, 0);
    if (rc < 0) {
        fprintf(stderr, "gnutls-bench: generate %s failed: %s\n", name,
                gnutls_strerror(rc));
        gnutls_privkey_deinit(key);
        return 1;
    }
    gnutls_privkey_deinit(key);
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
    if (gnutls_global_init() < 0) {
        fprintf(stderr, "gnutls-bench: global_init failed\n");
        return 1;
    }
    if (hold > 0) {
        struct timespec delay = {.tv_sec = hold, .tv_nsec = 0};
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
        }
        gnutls_global_deinit();
        return 0;
    }

    struct rusage before, after;
    if (getrusage(RUSAGE_SELF, &before) != 0) return 1;
    long long started = now_ns();
    int rc = 0;
    for (int i = 0; i < rounds && rc == 0; i++) {
        if (!fast) rc |= gen(GNUTLS_PK_RSA, "RSA", 2048);
        rc |= gen(GNUTLS_PK_ECDSA, "ECDSA-P256", 256);
        rc |= gen(GNUTLS_PK_ECDH_X25519, "X25519", 256);
        rc |= gen(GNUTLS_PK_EDDSA_ED25519, "Ed25519", 256);
    }
    long long finished = now_ns();
    if (getrusage(RUSAGE_SELF, &after) != 0) return 1;

    printf(
        "{\"label\":\"gnutls\",\"mode\":\"%s\",\"rounds\":%d,"
        "\"elapsed_ns\":%lld,\"cpu_user_s\":%.6f,\"cpu_sys_s\":%.6f,"
        "\"maxrss_kb\":%ld}\n",
        fast ? "fast" : "full", rounds, finished - started,
        rusage_seconds(after.ru_utime) - rusage_seconds(before.ru_utime),
        rusage_seconds(after.ru_stime) - rusage_seconds(before.ru_stime),
        after.ru_maxrss);
    gnutls_global_deinit();
    return rc;
}
