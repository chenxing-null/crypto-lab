/*
 * selftest.c -- 正确性自检：
 *   把 provider 里的 4 个 AES-128-CTR 变体与 OpenSSL 默认 provider 的
 *   AES-128-CTR 逐字节比对，覆盖：
 *     - 多种长度（含 0、1、15、16、17 等边界）
 *     - 多种分块方式（一次性 / 固定 16 / 逐字节 / 伪随机 1..47 / 混合）
 *     - 就地加解密（out == in）
 *     - 解密回原文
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
static const unsigned char IV[16] = {
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
};

struct variant {
    const char *cipher;
    const char *provider;
};

static struct variant VARIANTS[] = {
    { "AES-128-CTR-SW",    "aesctr_sw" },
    { "AES-128-CTR-NI",    "aesctr_ni" },
    { "AES-128-CTR-OMP",   "aesctr_omp" },
    { "AES-128-CTR-NIOMP", "aesctr_niomp" }
};

enum { M_ONESHOT = 0, M_FIXED16, M_RANDOM, M_MIXED, M_BYTE, M_COUNT };
static const char *MODE_NAMES[] = { "oneshot", "16B", "random", "mixed", "1B" };

static int run_stream(EVP_CIPHER *cipher, int enc,
                      const unsigned char *in, size_t inl,
                      unsigned char *out, int mode)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    size_t off = 0;
    int outl = 0;
    int ret = 0;
    unsigned int seed = 12345u;

    if (ctx == NULL)
        return 0;
    if (!EVP_CipherInit_ex2(ctx, cipher, KEY, IV, enc, NULL))
        goto done;

    while (off < inl) {
        size_t n;
        switch (mode) {
        case M_ONESHOT:
            n = inl - off;
            break;
        case M_FIXED16:
            n = 16;
            break;
        case M_BYTE:
            n = 1;
            break;
        case M_RANDOM:
            seed = seed * 1103515245u + 12345u;
            n = 1 + (seed >> 16) % 47u;
            break;
        default: {
            static const size_t mix[] = { 15, 1, 17, 31, 3, 16, 2 };
            n = mix[(off / 7) % (sizeof(mix) / sizeof(mix[0]))];
            break;
        }
        }
        if (n > inl - off)
            n = inl - off;
        if (!EVP_CipherUpdate(ctx, out + off, &outl, in + off, (int)n))
            goto done;
        off += n;
    }
    if (!EVP_CipherFinal_ex(ctx, out + off, &outl))
        goto done;
    ret = 1;

done:
    EVP_CIPHER_CTX_free(ctx);
    return ret;
}

int main(void)
{
    static const size_t sizes[] = {
        0, 1, 15, 16, 17, 31, 32, 33, 127, 128, 255, 256, 257,
        1000, 4096, 65536, 1048576
    };
    const size_t nsizes = sizeof(sizes) / sizeof(sizes[0]);
    size_t v, s;
    int failures = 0, checks = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    /* 加载 4 个实验 provider + 默认 provider（作为参考实现） */
    for (v = 0; v < sizeof(VARIANTS) / sizeof(VARIANTS[0]); v++) {
        OSSL_PROVIDER *p = OSSL_PROVIDER_load(NULL, VARIANTS[v].provider);
        if (p == NULL) {
            fprintf(stderr, "无法加载 provider %s\n", VARIANTS[v].provider);
            return 2;
        }
    }
    if (OSSL_PROVIDER_load(NULL, "default") == NULL) {
        fprintf(stderr, "无法加载 default provider\n");
        return 2;
    }

    EVP_CIPHER *ref = EVP_CIPHER_fetch(NULL, "AES-128-CTR", "provider=default");
    if (ref == NULL) {
        fprintf(stderr, "无法取得参考算法 AES-128-CTR\n");
        return 2;
    }

    unsigned char *pt = malloc(1048576);
    unsigned char *expected = malloc(1048576 + 32);
    unsigned char *got = malloc(1048576 + 32);
    unsigned char *tmp = malloc(1048576 + 32);
    if (!pt || !expected || !got || !tmp)
        return 2;

    /* 固定伪随机明文 */
    {
        unsigned int seed = 0xC0FFEEu;
        for (s = 0; s < 1048576; s++) {
            seed = seed * 1103515245u + 12345u;
            pt[s] = (unsigned char)(seed >> 16);
        }
    }

    for (v = 0; v < sizeof(VARIANTS) / sizeof(VARIANTS[0]); v++) {
        EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, VARIANTS[v].cipher, NULL);
        if (c == NULL) {
            printf("[FAIL] 无法取得算法 %s\n", VARIANTS[v].cipher);
            failures++;
            continue;
        }

        for (s = 0; s < nsizes; s++) {
            size_t n = sizes[s];
            int maxmode = (n <= 257) ? M_COUNT : 3;   /* 大文件只测 oneshot / 16B / random */

            /* 参考密文（一次性） */
            if (!run_stream(ref, 1, pt, n, expected, M_ONESHOT)) {
                printf("[FAIL] 参考实现加密失败 n=%zu\n", n);
                failures++;
                continue;
            }

            for (int m = 0; m < maxmode; m++) {
                checks++;
                if (!run_stream(c, 1, pt, n, got, m)) {
                    printf("[FAIL] %-18s n=%-7zu mode=%-8s 加密调用失败\n",
                           VARIANTS[v].cipher, n, MODE_NAMES[m]);
                    failures++;
                    continue;
                }
                if (memcmp(got, expected, n) != 0) {
                    printf("[FAIL] %-18s n=%-7zu mode=%-8s 密文不一致\n",
                           VARIANTS[v].cipher, n, MODE_NAMES[m]);
                    failures++;
                }

                /* 解密回原文（用随机分块，验证解密路径与流式状态） */
                checks++;
                if (!run_stream(c, 0, expected, n, tmp, M_RANDOM)
                    || memcmp(tmp, pt, n) != 0) {
                    printf("[FAIL] %-18s n=%-7zu mode=%-8s 解密回原文失败\n",
                           VARIANTS[v].cipher, n, MODE_NAMES[m]);
                    failures++;
                }
            }

            /* 就地加解密：out 与 in 同一缓冲区 */
            if (n >= 16 && n <= 65536) {
                checks++;
                memcpy(tmp, pt, n);
                if (!run_stream(c, 1, tmp, n, tmp, M_FIXED16)
                    || memcmp(tmp, expected, n) != 0) {
                    printf("[FAIL] %-18s n=%-7zu 就地加密失败\n",
                           VARIANTS[v].cipher, n);
                    failures++;
                }
                checks++;
                if (!run_stream(c, 0, tmp, n, tmp, M_RANDOM)
                    || memcmp(tmp, pt, n) != 0) {
                    printf("[FAIL] %-18s n=%-7zu 就地解密失败\n",
                           VARIANTS[v].cipher, n);
                    failures++;
                }
            }
        }
        EVP_CIPHER_free(c);
        printf("[ OK ] %-18s 已与 OpenSSL AES-128-CTR 比对\n", VARIANTS[v].cipher);
    }

    free(pt);
    free(expected);
    free(got);
    free(tmp);
    EVP_CIPHER_free(ref);

    printf("\n共 %d 项检查，失败 %d 项 -> %s\n",
           checks, failures, failures == 0 ? "全部通过" : "存在失败");
    if (failures != 0)
        ERR_print_errors_fp(stderr);
    return failures == 0 ? 0 : 1;
}
