/*
 * selftest.c -- 实验五 SM4 provider 正确性自检
 * 三个自研实现与 OpenSSL 默认 provider 的 SM4-ECB 逐字节比对
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>

static const unsigned char KEY[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};

static int run_cipher(EVP_CIPHER *c, const unsigned char *in, size_t inl,
                      unsigned char *out, size_t *outlen, int pad, size_t chunk)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    size_t off = 0;
    int outl = 0, total = 0, ret = 0;

    if (ctx == NULL)
        return 0;
    if (!EVP_CipherInit_ex2(ctx, c, KEY, NULL, 1, NULL))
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
    static const char *names[] = { "SM4-ECB-REF", "SM4-ECB-AESNI", "SM4-ECB-FINAL" };
    static const size_t sizes[] = { 0, 1, 15, 16, 17, 31, 32, 33, 64, 1000, 65536 };
    const size_t nsizes = sizeof(sizes) / sizeof(sizes[0]);
    unsigned char *pt = malloc(70000);
    unsigned char *a = malloc(140000);
    unsigned char *b = malloc(140000);
    EVP_CIPHER *ref;
    int failures = 0, checks = 0;
    size_t i, s, k;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (!pt || !a || !b)
        return 2;
    for (i = 0; i < 70000; i++)
        pt[i] = (unsigned char)((i * 37 + 11) & 0xFF);

    OSSL_PROVIDER_load(NULL, "default");
    if (OSSL_PROVIDER_load(NULL, "sm4_ref_prov") == NULL
        || OSSL_PROVIDER_load(NULL, "sm4_aesni_prov") == NULL
        || OSSL_PROVIDER_load(NULL, "sm4_final_prov") == NULL) {
        fprintf(stderr, "无法加载 provider\n");
        return 2;
    }
    ref = EVP_CIPHER_fetch(NULL, "SM4-ECB", NULL);
    if (ref == NULL) {
        fprintf(stderr, "无法取得 SM4-ECB\n");
        ERR_print_errors_fp(stderr);
        return 2;
    }

    for (i = 0; i < 3; i++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, names[i], NULL);
        if (c == NULL) {
            printf("[FAIL] 无法取得 %s\n", names[i]);
            failures++;
            continue;
        }
        for (s = 0; s < nsizes; s++) {
            size_t n = sizes[s], ref_len = 0, got_len = 0;
            size_t chunks[3] = { 0, 3, 7 };

            if (!run_cipher(ref, pt, n, b, &ref_len, 1, 0)) {
                printf("[FAIL] 参考实现失败 n=%zu\n", n);
                failures++;
                continue;
            }
            for (k = 0; k < 3; k++) {
                checks++;
                if (!run_cipher(c, pt, n, a, &got_len, 1, chunks[k])
                    || got_len != ref_len || memcmp(a, b, ref_len) != 0) {
                    printf("[FAIL] %-16s n=%-6zu chunk=%zu 不一致\n", names[i], n, chunks[k]);
                    failures++;
                }
            }
            if (n % 16 == 0) {
                checks++;
                if (!run_cipher(ref, pt, n, b, &ref_len, 0, 0)
                    || !run_cipher(c, pt, n, a, &got_len, 0, 0)
                    || got_len != ref_len || memcmp(a, b, ref_len) != 0) {
                    printf("[FAIL] %-16s n=%-6zu nopad 不一致\n", names[i], n);
                    failures++;
                }
            }
        }
        EVP_CIPHER_free(c);
        printf("[ OK ] %-16s 已与 SM4-ECB 比对\n", names[i]);
    }

    EVP_CIPHER_free(ref);
    free(pt); free(a); free(b);
    printf("\n共 %d 项检查，失败 %d 项 -> %s\n",
           checks, failures, failures == 0 ? "全部通过" : "存在失败");
    if (failures != 0)
        ERR_print_errors_fp(stderr);
    return failures == 0 ? 0 : 1;
}
