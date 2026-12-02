/*
 * selftest.c -- 实验二正确性自检
 *
 * 把 provider 里的 4 个 DES-CBC 变体与 OpenSSL 的 DES-CBC（legacy provider）
 * 逐字节比对，覆盖：
 *   长度 0/1/7/8/9/15/16/17/31/64/1000/65536
 *   PKCS#7 填充开 / 关
 *   一次性 / 分块 3 字节 / 分块 7 字节 三种调用方式
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>

static const unsigned char KEY[8] = { 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef };
static const unsigned char IV[8]  = { 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };

struct variant {
    const char *cipher;
    const char *provider;
};

static struct variant VARIANTS[] = {
    { "DES-CBC-SW",    "des_sw" },
    { "DES-CBC-T",     "des_t" },
    { "DES-CBC-TPRO",  "des_tpro" },
    { "DES-CBC-FINAL", "des_final" }
};

/* chunk = 0 -> one shot, otherwise chunk size */
static int run_cipher(EVP_CIPHER *c, const unsigned char *in, size_t inl,
                      unsigned char *out, size_t *outlen, int pad, size_t chunk)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    size_t off = 0;
    int outl = 0;
    int total = 0;
    int ret = 0;

    if (ctx == NULL)
        return 0;
    if (!EVP_CipherInit_ex2(ctx, c, KEY, IV, 1, NULL))
        goto done;
    if (!EVP_CIPHER_CTX_set_padding(ctx, pad))
        goto done;

    while (off < inl) {
        size_t n = (chunk == 0) ? (inl - off) : chunk;
        if (n > inl - off)
            n = inl - off;
        if (!EVP_EncryptUpdate(ctx, out + total, &outl, in + off, (int)n))
            goto done;
        total += outl;
        off += n;
    }
    if (!EVP_EncryptFinal_ex(ctx, out + total, &outl))
        goto done;
    total += outl;
    *outlen = (size_t)total;
    ret = 1;

done:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

int main(void)
{
    static const size_t sizes[] = { 0, 1, 7, 8, 9, 15, 16, 17, 31, 64, 1000, 65536 };
    const size_t nsizes = sizeof(sizes) / sizeof(sizes[0]);
    unsigned char *pt = malloc(70000);
    unsigned char *a = malloc(140000);
    unsigned char *b = malloc(140000);
    EVP_CIPHER *ref;
    int failures = 0, checks = 0;
    size_t i, s;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (!pt || !a || !b)
        return 2;
    for (i = 0; i < 70000; i++)
        pt[i] = (unsigned char)((i * 37 + 11) & 0xFF);

    OSSL_PROVIDER_load(NULL, "default");
    if (OSSL_PROVIDER_load(NULL, "legacy") == NULL) {
        fprintf(stderr, "无法加载 legacy provider\n");
        return 2;
    }
    for (i = 0; i < sizeof(VARIANTS) / sizeof(VARIANTS[0]); i++) {
        if (OSSL_PROVIDER_load(NULL, VARIANTS[i].provider) == NULL) {
            fprintf(stderr, "无法加载 provider %s\n", VARIANTS[i].provider);
            return 2;
        }
    }

    ref = EVP_CIPHER_fetch(NULL, "DES-CBC", "provider=legacy");
    if (ref == NULL) {
        fprintf(stderr, "无法取得 legacy DES-CBC\n");
        ERR_print_errors_fp(stderr);
        return 2;
    }

    for (i = 0; i < sizeof(VARIANTS) / sizeof(VARIANTS[0]); i++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, VARIANTS[i].cipher, NULL);
        if (c == NULL) {
            printf("[FAIL] 无法取得 %s\n", VARIANTS[i].cipher);
            failures++;
            continue;
        }

        for (s = 0; s < nsizes; s++) {
            size_t n = sizes[s];
            size_t ref_len = 0, got_len = 0;
            size_t chunks[3] = { 0, 3, 7 };
            int k;

            /* 参考密文：PKCS#7 填充开启 */
            if (!run_cipher(ref, pt, n, b, &ref_len, 1, 0)) {
                printf("[FAIL] 参考实现失败 n=%zu\n", n);
                failures++;
                continue;
            }

            for (k = 0; k < 3; k++) {
                checks++;
                if (!run_cipher(c, pt, n, a, &got_len, 1, chunks[k])) {
                    printf("[FAIL] %-16s n=%-6zu chunk=%zu 调用失败\n",
                           VARIANTS[i].cipher, n, chunks[k]);
                    failures++;
                    continue;
                }
                if (got_len != ref_len || memcmp(a, b, ref_len) != 0) {
                    printf("[FAIL] %-16s n=%-6zu chunk=%zu 密文不一致（len %zu vs %zu）\n",
                           VARIANTS[i].cipher, n, chunks[k], got_len, ref_len);
                    failures++;
                }
            }

            /* 关闭填充，仅对 8 字节对齐的输入比较 */
            if (n % 8 == 0) {
                checks++;
                if (!run_cipher(ref, pt, n, b, &ref_len, 0, 0)) {
                    printf("[FAIL] 参考实现(nopad)失败 n=%zu\n", n);
                    failures++;
                } else if (!run_cipher(c, pt, n, a, &got_len, 0, 0)
                           || got_len != ref_len || memcmp(a, b, ref_len) != 0) {
                    printf("[FAIL] %-16s n=%-6zu nopad 密文不一致\n",
                           VARIANTS[i].cipher, n);
                    failures++;
                }
            }
        }
        EVP_CIPHER_free(c);
        printf("[ OK ] %-16s 已与 legacy DES-CBC 比对\n", VARIANTS[i].cipher);
    }

    EVP_CIPHER_free(ref);
    free(pt); free(a); free(b);
    printf("\n共 %d 项检查，失败 %d 项 -> %s\n",
           checks, failures, failures == 0 ? "全部通过" : "存在失败");
    if (failures != 0)
        ERR_print_errors_fp(stderr);
    return failures == 0 ? 0 : 1;
}
