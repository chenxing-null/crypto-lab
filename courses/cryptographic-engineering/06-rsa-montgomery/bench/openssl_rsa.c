/*
 * openssl_rsa.c -- 实验六：与 OpenSSL 的 RSA-2048 私钥运算对比
 *
 * 口径：生成一把 2048 位 RSA 密钥，用 EVP_PKEY_decrypt + RSA_NO_PADDING
 * 对 256 字节密文反复解密，测 ms/op。同时测一次带 SHA-256 的签名（含填充）
 * 与 openssl speed rsa2048 的口径一致。
 */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/provider.h>
#include <openssl/err.h>

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(void)
{
    EVP_PKEY_CTX *kctx = NULL, *dctx = NULL, *sctx = NULL;
    EVP_PKEY *pkey = NULL;
    unsigned char in[256], out[512];
    size_t outlen = sizeof(out);
    const int ROUNDS = 50;
    double t0, t1;

    OSSL_PROVIDER_load(NULL, "default");

    kctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (kctx == NULL || EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0
        || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        fprintf(stderr, "keygen failed\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }
    printf("generated RSA-2048 key\n");

    memset(in, 0x01, sizeof(in));   /* 任意 < n 的密文，仅用于计时 */

    dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (dctx == NULL || EVP_PKEY_decrypt_init(dctx) <= 0
        || EVP_PKEY_CTX_set_rsa_padding(dctx, RSA_NO_PADDING) <= 0) {
        fprintf(stderr, "decrypt init failed\n");
        return 1;
    }

    /* warm-up */
    outlen = sizeof(out);
    EVP_PKEY_decrypt(dctx, out, &outlen, in, sizeof(in));

    t0 = now_ms();
    for (int i = 0; i < ROUNDS; i++) {
        outlen = sizeof(out);
        if (EVP_PKEY_decrypt(dctx, out, &outlen, in, sizeof(in)) <= 0) {
            fprintf(stderr, "decrypt failed at %d\n", i);
            ERR_print_errors_fp(stderr);
            return 1;
        }
    }
    t1 = now_ms();
    printf("OpenSSL RSA-2048 raw private op : %8.3f ms/op\n", (t1 - t0) / ROUNDS);

    /* 带 SHA-256 的签名（PKCS#1 v1.5），与 openssl speed rsa2048 口径接近 */
    sctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (sctx != NULL && EVP_PKEY_sign_init(sctx) > 0)
        EVP_PKEY_CTX_set_rsa_padding(sctx, RSA_PKCS1_PADDING);
    {
        unsigned char md[32];
        size_t slen = sizeof(out);
        memset(md, 0x5a, sizeof(md));
        EVP_PKEY_sign(sctx, out, &slen, md, sizeof(md));   /* warm-up */
        t0 = now_ms();
        for (int i = 0; i < ROUNDS; i++)
            EVP_PKEY_sign(sctx, out, &slen, md, sizeof(md));
        t1 = now_ms();
        printf("OpenSSL RSA-2048 sign (v1.5)    : %8.3f ms/op\n", (t1 - t0) / ROUNDS);
    }

    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(pkey);
    return 0;
}
