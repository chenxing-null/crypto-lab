/* digest_tool.c -- 用指定 provider 算法计算文件 SHA-256 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>

int main(int argc, char **argv)
{
    const char *providers[] = { "default", "sha_sw_prov", "sha_ni_prov" };
    unsigned char buf[65536];
    unsigned char md[64];
    unsigned int mdlen = 0;
    EVP_MD *alg = NULL;
    EVP_MD_CTX *ctx = NULL;
    FILE *f = NULL;
    int ok = 0;
    size_t n, i;

    if (argc != 3) {
        fprintf(stderr, "用法: %s <算法名> <文件>\n", argv[0]);
        return 2;
    }
    for (i = 0; i < sizeof(providers) / sizeof(providers[0]); i++)
        OSSL_PROVIDER_load(NULL, providers[i]);

    alg = EVP_MD_fetch(NULL, argv[1], NULL);
    if (alg == NULL) {
        fprintf(stderr, "找不到算法 %s\n", argv[1]);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    f = fopen(argv[2], "rb");
    if (f == NULL) { perror("打开文件"); return 1; }

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL || !EVP_DigestInit_ex2(ctx, alg, NULL))
        goto done;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
        if (!EVP_DigestUpdate(ctx, buf, n))
            goto done;
    if (!EVP_DigestFinal_ex(ctx, md, &mdlen))
        goto done;

    for (i = 0; i < mdlen; i++)
        printf("%02x", md[i]);
    printf("\n");
    ok = 1;
done:
    if (!ok)
        ERR_print_errors_fp(stderr);
    EVP_MD_CTX_free(ctx);
    EVP_MD_free(alg);
    if (f) fclose(f);
    return ok ? 0 : 1;
}
