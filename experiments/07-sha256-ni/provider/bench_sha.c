/* bench_sha.c -- 实验七 SHA-256 吞吐基准（软件 / SHA-NI / OpenSSL 内置） */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    static const char *names[] = { "SHA256-SW", "SHA256-NI", "SHA2-256" };
    static const size_t sizes[] = { 1024, 1048576, 8388608 };
    double seconds = (argc > 1) ? atof(argv[1]) : 2.0;
    size_t i, s;

    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "sha_sw_prov");
    OSSL_PROVIDER_load(NULL, "sha_ni_prov");

    printf("%-10s %10s %12s\n", "digest", "bytes", "MB/s");
    for (i = 0; i < 3; i++) {
        EVP_MD *md = EVP_MD_fetch(NULL, names[i], NULL);
        if (md == NULL) { printf("%-10s fetch failed\n", names[i]); continue; }
        for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
            size_t n = sizes[s];
            unsigned char *buf = malloc(n);
            EVP_MD_CTX *ctx = EVP_MD_CTX_new();
            unsigned char out[64];
            unsigned int outl = 0;
            long iters = 0;
            double t0, t1, mb;

            if (!buf || !ctx)
                return 2;
            RAND_bytes(buf, (int)n);
            EVP_DigestInit_ex2(ctx, md, NULL);
            EVP_DigestUpdate(ctx, buf, n);
            EVP_DigestFinal_ex(ctx, out, &outl);

            t0 = now();
            do {
                EVP_DigestInit_ex2(ctx, md, NULL);
                EVP_DigestUpdate(ctx, buf, n);
                EVP_DigestFinal_ex(ctx, out, &outl);
                iters++;
            } while (now() - t0 < seconds);
            t1 = now();

            mb = (double)n * iters / (t1 - t0) / 1e6;
            printf("%-10s %10zu %12.2f\n", names[i], n, mb);

            EVP_MD_CTX_free(ctx);
            free(buf);
        }
        EVP_MD_free(md);
    }
    return 0;
}
