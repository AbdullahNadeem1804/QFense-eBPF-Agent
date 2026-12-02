/*
 * Pre-Phase 7 concurrency probe for the OpenSSL adapter.
 *
 * Three threads each create their own EVP_PKEY_CTX and then generate keys
 * concurrently. The algorithms are RSA, EC (P-256) and ED25519. Each thread
 * reports how many keys it generated; the parent prints one JSON line.
 *
 * The point is attribution, not speed: a correct adapter must report every
 * keygen with the algorithm of the context owned by the calling thread.
 */

#define _GNU_SOURCE

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;

extern EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *libctx,
                                                const char *name,
                                                const char *propquery);
extern int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx);
extern int EVP_PKEY_CTX_set_rsa_keygen_bits(EVP_PKEY_CTX *ctx, int bits);
extern int EVP_PKEY_CTX_set_group_name(EVP_PKEY_CTX *ctx, const char *name);
extern int EVP_PKEY_generate(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey);
extern void EVP_PKEY_free(EVP_PKEY *pkey);
extern void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx);

struct job {
    const char *algo;
    const char *param;
    int iterations;
    int generated;
    int failed;
};

static pthread_barrier_t barrier;

static void *run(void *arg) {
    struct job *job = arg;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, job->algo, NULL);
    if (!ctx) {
        job->failed = 1;
        return NULL;
    }
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        job->failed = 1;
        return NULL;
    }
    if (strcmp(job->algo, "RSA") == 0) {
        if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, atoi(job->param)) <= 0) {
            job->failed = 1;
            return NULL;
        }
    } else if (strcmp(job->algo, "EC") == 0) {
        if (EVP_PKEY_CTX_set_group_name(ctx, job->param) <= 0) {
            job->failed = 1;
            return NULL;
        }
    }
    /* All three contexts exist before any keygen starts. */
    pthread_barrier_wait(&barrier);
    for (int i = 0; i < job->iterations; i++) {
        EVP_PKEY *key = NULL;
        if (EVP_PKEY_generate(ctx, &key) <= 0) {
            job->failed = 1;
            break;
        }
        job->generated++;
        EVP_PKEY_free(key);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int iterations = 40;
    if (argc > 1) iterations = atoi(argv[1]);
    if (iterations <= 0) iterations = 40;

    struct job jobs[3] = {
        {.algo = "RSA", .param = "1024", .iterations = iterations},
        {.algo = "EC", .param = "prime256v1", .iterations = iterations},
        {.algo = "ED25519", .param = "", .iterations = iterations},
    };
    pthread_t threads[3];
    pthread_barrier_init(&barrier, NULL, 3);
    for (int i = 0; i < 3; i++) {
        if (pthread_create(&threads[i], NULL, run, &jobs[i]) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            return 1;
        }
    }
    for (int i = 0; i < 3; i++) pthread_join(threads[i], NULL);

    int total = 0, failed = 0;
    for (int i = 0; i < 3; i++) {
        total += jobs[i].generated;
        failed += jobs[i].failed;
    }
    printf("{\"iterations\":%d,\"generated\":%d,\"failed\":%d,"
           "\"rsa\":%d,\"ec\":%d,\"ed25519\":%d}\n",
           iterations, total, failed, jobs[0].generated, jobs[1].generated,
           jobs[2].generated);
    return failed ? 1 : 0;
}
