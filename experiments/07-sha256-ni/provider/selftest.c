/*
 * selftest.c -- 实验七 provider 正确性自检
 * SHA256-SW / SHA256-NI 与 OpenSSL 内置 SHA2-256 逐字节比对
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>

static int digest(EVP_MD *md, const unsigned char *in, size_t inl,
                  unsigned char *out, size_t chunk)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int outl = 0;
    size_t off = 0;
    int ok = 0;

    if (ctx == NULL)
        return 0;
    if (!EVP_DigestInit_ex2(ctx, md, NULL))
        goto done;
    while (off < inl) {
        size_t n = (chunk == 0) ? (inl - off) : chunk;
        if (n > inl - off)
            n = inl - off;
        if (!EVP_DigestUpdate(ctx, in + off, n))
            goto done;
        off += n;
    }
    if (!EVP_DigestFinal_ex(ctx, out, &outl) || outl != 32)
        goto done;
    ok = 1;
done:
    EVP_MD_CTX_free(ctx);
    return ok;
}

int main(void)
{
    static const char *names[] = { "SHA256-SW", "SHA256-NI" };
    static const size_t sizes[] = { 0, 1, 55, 56, 63, 64, 65, 128, 1000, 65536 };
    const size_t nsizes = sizeof(sizes) / sizeof(sizes[0]);
    unsigned char *pt = malloc(70000);
    unsigned char a[32], b[32];
    EVP_MD *ref, *md;
    int failures = 0, checks = 0;
    size_t i, s, k;

    if (!pt)
        return 2;
    for (i = 0; i < 70000; i++)
        pt[i] = (unsigned char)((i * 37 + 11) & 0xFF);

    OSSL_PROVIDER_load(NULL, "default");
    if (OSSL_PROVIDER_load(NULL, "sha_sw_prov") == NULL
        || OSSL_PROVIDER_load(NULL, "sha_ni_prov") == NULL) {
        fprintf(stderr, "无法加载 provider\n");
        return 2;
    }
    ref = EVP_MD_fetch(NULL, "SHA2-256", NULL);
    if (ref == NULL) {
        fprintf(stderr, "无法取得 SHA2-256\n");
        return 2;
    }

    for (i = 0; i < 2; i++) {
        md = EVP_MD_fetch(NULL, names[i], NULL);
        if (md == NULL) {
            printf("[FAIL] 无法取得 %s\n", names[i]);
            failures++;
            continue;
        }
        for (s = 0; s < nsizes; s++) {
            size_t n = sizes[s];
            size_t chunks[5] = { 0, 1, 3, 64, 1000 };
            if (!digest(ref, pt, n, b, 0)) {
                printf("[FAIL] 参考实现失败 n=%zu\n", n);
                failures++;
                continue;
            }
            for (k = 0; k < 5; k++) {
                checks++;
                if (!digest(md, pt, n, a, chunks[k]) || memcmp(a, b, 32) != 0) {
                    printf("[FAIL] %-10s n=%-6zu chunk=%zu\n", names[i], n, chunks[k]);
                    failures++;
                }
            }
        }
        EVP_MD_free(md);
        printf("[ OK ] %-10s 已与 SHA2-256 比对\n", names[i]);
    }

    EVP_MD_free(ref);
    free(pt);
    printf("\n共 %d 项检查，失败 %d 项 -> %s\n",
           checks, failures, failures == 0 ? "全部通过" : "存在失败");
    if (failures != 0)
        ERR_print_errors_fp(stderr);
    return failures == 0 ? 0 : 1;
}
