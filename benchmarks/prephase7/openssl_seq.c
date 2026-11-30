#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
extern EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *, const char *, const char *);
extern int EVP_PKEY_keygen_init(EVP_PKEY_CTX *);
extern int EVP_PKEY_CTX_set_rsa_keygen_bits(EVP_PKEY_CTX *, int);
extern int EVP_PKEY_CTX_set_group_name(EVP_PKEY_CTX *, const char *);
extern int EVP_PKEY_generate(EVP_PKEY_CTX *, EVP_PKEY **);
extern void EVP_PKEY_free(EVP_PKEY *);
extern void EVP_PKEY_CTX_free(EVP_PKEY_CTX *);
static int one(const char *name, const char *param) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    if (!ctx) { fprintf(stderr, "ctx %s failed\n", name); return 1; }
    if (EVP_PKEY_keygen_init(ctx) <= 0) return 1;
    if (!strcmp(name, "RSA")) EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024);
    if (!strcmp(name, "EC")) EVP_PKEY_CTX_set_group_name(ctx, param);
    EVP_PKEY *key = NULL;
    int rc = EVP_PKEY_generate(ctx, &key) > 0 ? 0 : 1;
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}
int main(void) {
    int rc = 0;
    rc |= one("RSA", "1024");
    rc |= one("EC", "prime256v1");
    rc |= one("ED25519", "");
    printf("{\"done\":%d}\n", rc);
    return rc;
}
