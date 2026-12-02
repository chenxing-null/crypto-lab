/*
 * bench_des.c -- 实验二吞吐基准
 *
 * 对 4 个自研 DES-CBC 变体与 OpenSSL 的 legacy DES-CBC 使用完全相同的 EVP 调用序列，
 * 测同一缓冲区大小的加密吞吐（MB/s），避免 openssl speed 对非原生 provider 的兼容问题。
 *
 * 用法: bench_des.exe [seconds]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/provider.h>
#include <openssl/evp.h>

static const unsigned char KEY[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
static const unsigned char IV[8]  = { 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

struct item { const char *name; const char *propq; };

int main(int argc, char **argv)
{
    static const struct item items[] = {
        { "DES-CBC-SW",    NULL },
        { "DES-CBC-T",     NULL },
        { "DES-CBC-TPRO",  NULL },
        { "DES-CBC-FINAL", NULL },
        { "DES-CBC",       "provider=legacy" }
    };
    static const size_t sizes[] = { 1024, 1048576, 8388608 };
    double seconds = (argc > 1) ? atof(argv[1]) : 2.0;
    size_t i, s;

    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "legacy");
    OSSL_PROVIDER_load(NULL, "des_sw");
    OSSL_PROVIDER_load(NULL, "des_t");
    OSSL_PROVIDER_load(NULL, "des_tpro");
    OSSL_PROVIDER_load(NULL, "des_final");

    printf("%-16s %10s %12s\n", "cipher", "bytes", "MB/s");

    for (i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, items[i].name, items[i].propq);
        if (c == NULL) {
            printf("%-16s  fetch failed\n", items[i].name);
            continue;
        }
        for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
            size_t n = sizes[s];
            unsigned char *buf = malloc(n + 16);
            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
            int outl = 0;
            long iters = 0;
            double t0, t1, mb;

            if (buf == NULL || ctx == NULL)
                return 2;
            memset(buf, 0x5a, n + 16);
            EVP_CipherInit_ex2(ctx, c, KEY, IV, 1, NULL);
            EVP_CIPHER_CTX_set_padding(ctx, 0);
            EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)n);   /* warm-up */

            t0 = now();
            do {
                EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)n);
                iters++;
            } while (now() - t0 < seconds);
            t1 = now();

            mb = (double)n * iters / (t1 - t0) / 1e6;
            printf("%-16s %10zu %12.2f\n", items[i].name, n, mb);

            EVP_CIPHER_CTX_free(ctx);
            free(buf);
        }
        EVP_CIPHER_free(c);
    }
    return 0;
}
