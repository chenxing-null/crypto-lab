/* 在进程内测量 provider 吞吐：避免进程启动/文件 IO 干扰 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/provider.h>
#include <openssl/evp.h>

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    const char *algs[] = { "AES-128-CTR-SW", "AES-128-CTR-NI",
                           "AES-128-CTR-OMP", "AES-128-CTR-NIOMP" };
    size_t N = (argc > 1) ? (size_t)atol(argv[1]) : 1048576;
    int iters = (argc > 2) ? atoi(argv[2]) : 20;
    unsigned char key[16] = {0}, iv[16] = {0};
    unsigned char *buf = malloc(N + 64);
    int i, k;

    if (!buf) return 1;
    memset(buf, 0x5a, N + 64);

    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "aesctr_sw");
    OSSL_PROVIDER_load(NULL, "aesctr_ni");
    OSSL_PROVIDER_load(NULL, "aesctr_omp");
    OSSL_PROVIDER_load(NULL, "aesctr_niomp");

    for (k = 0; k < 4; k++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, algs[k], NULL);
        EVP_CIPHER_CTX *ctx;
        int outl = 0;
        double t0, t1, mb;

        if (c == NULL) { printf("%s: fetch failed\n", algs[k]); continue; }
        ctx = EVP_CIPHER_CTX_new();
        if (!EVP_CipherInit_ex2(ctx, c, key, iv, 1, NULL)) { printf("init fail\n"); continue; }
        if (!EVP_CipherUpdate(ctx, buf, &outl, buf, (int)N)) { printf("update fail\n"); continue; }
        EVP_CIPHER_CTX_free(ctx);

        ctx = EVP_CIPHER_CTX_new();
        EVP_CipherInit_ex2(ctx, c, key, iv, 1, NULL);
        t0 = now();
        for (i = 0; i < iters; i++)
            EVP_CipherUpdate(ctx, buf, &outl, buf, (int)N);
        t1 = now();
        mb = (double)N * iters / (t1 - t0) / 1e6;
        printf("%-18s N=%-8zu %6.2f MB/s  (%.2f ms/call)\n",
               algs[k], N, mb, (t1 - t0) * 1000.0 / iters);
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(c);
    }
    free(buf);
    return 0;
}
