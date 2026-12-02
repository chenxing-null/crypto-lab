/*
 * modexp_check.c -- 实验六 Provider 正确性验证与基准
 *
 * 用 OpenSSL BN_mod_exp 作标准答案，验证 provider 的普通模幂与 CRT 模式，
 * 并比较三者的单次耗时。
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/bn.h>
#include <openssl/param_build.h>
#include <openssl/err.h>

#include "../src/rsa_key.h"

static unsigned char buf_n[256], buf_m[256], buf_d[256], buf_c[256];
static unsigned char buf_p[128], buf_q[128], buf_dp[128], buf_dq[128], buf_qinv[128];

static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int do_derive(EVP_KDF *kdf, OSSL_PARAM *params,
                     unsigned char *out, size_t *outlen)
{
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    if (ctx == NULL)
        return 0;
    if (!EVP_KDF_CTX_set_params(ctx, params)) {
        fprintf(stderr, "set_params failed\n");
        ERR_print_errors_fp(stderr);
        EVP_KDF_CTX_free(ctx);
        return 0;
    }
    if (EVP_KDF_derive(ctx, out, 256, NULL) <= 0) {
        fprintf(stderr, "derive failed\n");
        ERR_print_errors_fp(stderr);
        EVP_KDF_CTX_free(ctx);
        return 0;
    }
    EVP_KDF_CTX_free(ctx);
    *outlen = 256;
    return 1;
}

int main(void)
{
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *N = NULL, *E = NULL, *D = NULL, *P = NULL, *Q = NULL;
    BIGNUM *DP = NULL, *DQ = NULL, *QINV = NULL, *M = NULL, *C = NULL, *R = NULL;
    unsigned char exp[256], got[256], got_crt[256];
    size_t gotlen = 0, gotcrtlen = 0;
    EVP_KDF *kdf;
    OSSL_PARAM *p_plain, *p_crt;
    OSSL_PARAM_BLD *b1, *b2;

    BN_hex2bn(&N, N_HEX + 2);
    BN_hex2bn(&E, E_HEX + 2);
    BN_hex2bn(&D, D_HEX + 2);
    BN_hex2bn(&P, P_HEX + 2);
    BN_hex2bn(&Q, Q_HEX + 2);
    BN_hex2bn(&DP, DP_HEX + 2);
    BN_hex2bn(&DQ, DQ_HEX + 2);
    BN_hex2bn(&QINV, QINV_HEX + 2);
    M = BN_new(); C = BN_new(); R = BN_new();
    BN_hex2bn(&M, "55556666777788881111222233334444fedcba98765432100123456789abcdef");
    BN_mod_exp(C, M, E, N, ctx);

    BN_bn2binpad(N, buf_n, 256);
    BN_bn2binpad(M, buf_m, 256);
    BN_bn2binpad(D, buf_d, 256);
    BN_bn2binpad(C, buf_c, 256);
    BN_bn2binpad(P, buf_p, 128);
    BN_bn2binpad(Q, buf_q, 128);
    BN_bn2binpad(DP, buf_dp, 128);
    BN_bn2binpad(DQ, buf_dq, 128);
    BN_bn2binpad(QINV, buf_qinv, 128);

    OSSL_PROVIDER_load(NULL, "default");
    if (OSSL_PROVIDER_load(NULL, "modexp_prov") == NULL) {
        fprintf(stderr, "无法加载 modexp_prov\n");
        return 2;
    }
    kdf = EVP_KDF_fetch(NULL, "MONT-MODEXP", NULL);
    if (kdf == NULL) {
        fprintf(stderr, "无法取得 MONT-MODEXP\n");
        return 2;
    }

    b1 = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_octet_string(b1, "mod", buf_n, 256);
    OSSL_PARAM_BLD_push_octet_string(b1, "base", buf_m, 256);
    OSSL_PARAM_BLD_push_octet_string(b1, "exp", buf_d, 256);
    p_plain = OSSL_PARAM_BLD_to_param(b1);

    b2 = OSSL_PARAM_BLD_new();
    OSSL_PARAM_BLD_push_octet_string(b2, "mod", buf_n, 256);
    OSSL_PARAM_BLD_push_octet_string(b2, "base", buf_c, 256);
    OSSL_PARAM_BLD_push_octet_string(b2, "p", buf_p, 128);
    OSSL_PARAM_BLD_push_octet_string(b2, "q", buf_q, 128);
    OSSL_PARAM_BLD_push_octet_string(b2, "dp", buf_dp, 128);
    OSSL_PARAM_BLD_push_octet_string(b2, "dq", buf_dq, 128);
    OSSL_PARAM_BLD_push_octet_string(b2, "qinv", buf_qinv, 128);
    p_crt = OSSL_PARAM_BLD_to_param(b2);

    /* 1) 普通模幂 */
    BN_mod_exp(R, M, D, N, ctx);
    BN_bn2binpad(R, exp, 256);
    if (!do_derive(kdf, p_plain, got, &gotlen) || memcmp(got, exp, 256) != 0) {
        printf("[FAIL] provider 普通模幂与 BN_mod_exp 不一致\n");
        return 1;
    }
    printf("[ OK ] provider 普通模幂与 BN_mod_exp 一致\n");

    /* 2) CRT 解密 */
    BN_bn2binpad(M, exp, 256);
    if (!do_derive(kdf, p_crt, got_crt, &gotcrtlen) || memcmp(got_crt, exp, 256) != 0) {
        printf("[FAIL] provider CRT 结果与明文不一致\n");
        return 1;
    }
    printf("[ OK ] provider CRT 解密还原明文\n\n");

    /* 3) 基准 */
    {
        const int ROUNDS = 20;
        double t0, t1;

        t0 = now_ms();
        for (int i = 0; i < ROUNDS; i++) BN_mod_exp(R, M, D, N, ctx);
        t1 = now_ms();
        printf("BN_mod_exp        : %8.2f ms/op\n", (t1 - t0) / ROUNDS);

        t0 = now_ms();
        for (int i = 0; i < ROUNDS; i++) do_derive(kdf, p_plain, got, &gotlen);
        t1 = now_ms();
        printf("provider 普通模幂 : %8.2f ms/op\n", (t1 - t0) / ROUNDS);

        t0 = now_ms();
        for (int i = 0; i < ROUNDS; i++) do_derive(kdf, p_crt, got_crt, &gotcrtlen);
        t1 = now_ms();
        printf("provider CRT      : %8.2f ms/op\n", (t1 - t0) / ROUNDS);
    }

    OSSL_PARAM_free(p_plain);
    OSSL_PARAM_free(p_crt);
    OSSL_PARAM_BLD_free(b1);
    OSSL_PARAM_BLD_free(b2);
    EVP_KDF_free(kdf);
    BN_free(N); BN_free(E); BN_free(D); BN_free(P); BN_free(Q);
    BN_free(DP); BN_free(DQ); BN_free(QINV); BN_free(M); BN_free(C); BN_free(R);
    BN_CTX_free(ctx);
    return 0;
}
