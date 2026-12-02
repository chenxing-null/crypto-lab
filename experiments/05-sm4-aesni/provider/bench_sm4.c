/* bench_sm4.c -- 实验五 SM4 变体与 OpenSSL SM4-ECB 的同构吞吐基准 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static const unsigned char KEY[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    static const char *names[] = { "SM4-ECB-REF", "SM4-ECB-AESNI", "SM4-ECB-FINAL", "SM4-ECB" };
    static const size_t sizes[] = { 1024, 1048576, 8388608 };
    double seconds = (argc > 1) ? atof(argv[1]) : 2.0;
    size_t i, s;

    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "sm4_ref_prov");
    OSSL_PROVIDER_load(NULL, "sm4_aesni_prov");
    OSSL_PROVIDER_load(NULL, "sm4_final_prov");

    printf("%-16s %10s %12s\n", "cipher", "bytes", "MB/s");
    for (i = 0; i < 4; i++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[i], NULL);
        if (c == NULL) { printf("%-16s fetch failed\n", names[i]); continue; }
        for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
            size_t n = sizes[s];
            unsigned char *buf = malloc(n + 32);
            EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
            int outl = 0;
            long iters = 0;
            double t0, t1, mb;

            if (buf == NULL || ctx == NULL)
                return 2;
            RAND_bytes(buf, (int)n);
            if (!EVP_CipherInit_ex2(ctx, c, KEY, NULL, 1, NULL))
                return 2;
            EVP_CIPHER_CTX_set_padding(ctx, 0);
            EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)n);

            t0 = now();
            do {
                EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)n);
                iters++;
            } while (now() - t0 < seconds);
            t1 = now();

            mb = (double)n * iters / (t1 - t0) / 1e6;
            printf("%-16s %10zu %12.2f\n", names[i], n, mb);

            EVP_CIPHER_CTX_free(ctx);
            free(buf);
        }
        EVP_CIPHER_free(c);
    }
    return 0;
}
