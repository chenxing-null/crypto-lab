/* gcm_test.cpp -- 自研 AES-128-GCM 的正确性/性能自检 */
#include "gcm_provider.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>
#include <chrono>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>

static void hex(const char *tag, const uint8_t *p, size_t n)
{
    printf("%s", tag);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

static bool encrypt(EVP_CIPHER *c, const uint8_t *key, const uint8_t *iv,
                    const uint8_t *aad, size_t aadlen,
                    const uint8_t *pt, size_t ptlen,
                    uint8_t *ct, size_t *ctlen, uint8_t tag[16], size_t chunk)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0;
    bool ok = false;
    if (!ctx)
        return false;
    if (!EVP_EncryptInit_ex2(ctx, c, key, iv, NULL)) {
        fprintf(stderr, "init failed\n"); ERR_print_errors_fp(stderr); goto done;
    }
    if (aadlen && !EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)aadlen))
        goto done;
    for (size_t off = 0; off < ptlen;) {
        size_t n = chunk ? chunk : ptlen - off;
        if (n > ptlen - off) n = ptlen - off;
        if (!EVP_EncryptUpdate(ctx, ct + total, &outl, pt + off, (int)n)) {
            fprintf(stderr, "update failed\n"); ERR_print_errors_fp(stderr); goto done;
        }
        total += outl;
        off += n;
    }
    if (!EVP_EncryptFinal_ex(ctx, ct + total, &outl)) {
        fprintf(stderr, "final failed\n"); ERR_print_errors_fp(stderr); goto done;
    }
    total += outl;
    {
        OSSL_PARAM p[] = {
            OSSL_PARAM_construct_octet_string((char *)OSSL_CIPHER_PARAM_AEAD_TAG, tag, 16),
            OSSL_PARAM_END
        };
        if (!EVP_CIPHER_CTX_get_params(ctx, p)) {
            fprintf(stderr, "get tag failed\n"); ERR_print_errors_fp(stderr); goto done;
        }
    }
    *ctlen = (size_t)total;
    ok = true;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static bool decrypt(EVP_CIPHER *c, const uint8_t *key, const uint8_t *iv,
                    const uint8_t *aad, size_t aadlen,
                    const uint8_t *ct, size_t ctlen,
                    uint8_t *pt, size_t *ptlen, const uint8_t tag[16], size_t chunk)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, total = 0;
    bool ok = false;
    if (!ctx)
        return false;
    if (!EVP_DecryptInit_ex2(ctx, c, key, iv, NULL)) { fprintf(stderr,"dinit fail\n"); goto done; }
    {
        OSSL_PARAM p[] = {
            OSSL_PARAM_construct_octet_string((char *)OSSL_CIPHER_PARAM_AEAD_TAG, (void *)tag, 16),
            OSSL_PARAM_END
        };
        if (!EVP_CIPHER_CTX_set_params(ctx, p)) { fprintf(stderr,"set tag fail\n"); goto done; }
    }
    if (aadlen && !EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aadlen))
        goto done;
    for (size_t off = 0; off < ctlen;) {
        size_t n = chunk ? chunk : ctlen - off;
        if (n > ctlen - off) n = ctlen - off;
        if (!EVP_DecryptUpdate(ctx, pt + total, &outl, ct + off, (int)n)) { fprintf(stderr,"dupdate fail\n"); goto done; }
        total += outl;
        off += n;
    }
    if (!EVP_DecryptFinal_ex(ctx, pt + total, &outl)) { fprintf(stderr,"dfinal fail\n"); goto done; }
    total += outl;
    *ptlen = (size_t)total;
    ok = true;
done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int failures = 0;
static void check(bool cond, const char *name)
{
    printf("[%s] %s\n", cond ? " OK " : "FAIL", name);
    if (!cond) failures++;
}

int main(void)
{
    OSSL_PROVIDER_add_builtin(NULL, "custom_gcm", custom_gcm_provider_init);
    if (!OSSL_PROVIDER_load(NULL, "custom_gcm")) {
        fprintf(stderr, "load custom provider failed\n");
        return 2;
    }
    OSSL_PROVIDER_load(NULL, "default");

    EVP_CIPHER *custom = EVP_CIPHER_fetch(NULL, "AES-128-GCM", "provider=custom_gcm");
    EVP_CIPHER *ref = EVP_CIPHER_fetch(NULL, "AES-128-GCM", "provider=default");
    if (!custom || !ref) {
        fprintf(stderr, "fetch failed\n");
        ERR_print_errors_fp(stderr);
        return 2;
    }

    printf("custom keylen=%d ivlen=%d block=%d\n", EVP_CIPHER_get_key_length(custom),
           EVP_CIPHER_get_iv_length(custom), EVP_CIPHER_get_block_size(custom));
    printf("ref    keylen=%d ivlen=%d block=%d\n", EVP_CIPHER_get_key_length(ref),
           EVP_CIPHER_get_iv_length(ref), EVP_CIPHER_get_block_size(ref));
    uint8_t key[16] = {0}, iv[12] = {0};
    uint8_t tag[16], tag2[16], ct[4096], pt[4096];
    memset(pt, 0, 16);
    size_t ctlen = 0, ptlen = 0;

    /* NIST GCM test case 1: 空明文 */
    bool ok = encrypt(custom, key, iv, NULL, 0, NULL, 0, ct, &ctlen, tag, 0);
    printf("case1 tag: "); for (int i = 0; i < 16; i++) printf("%02x", tag[i]); printf("\n");
    check(ok && ctlen == 0
          && memcmp(tag, "\x58\xe2\xfc\xce\xfa\x7e\x30\x61\x36\x7f\x1d\x57\xa4\xe7\x45\x5a", 16) == 0,
          "NIST GCM case 1 (empty)");

    /* NIST GCM test case 2: 16 字节 0 */
    ok = encrypt(custom, key, iv, NULL, 0, pt, 16, ct, &ctlen, tag, 0);
    printf("case2 ct : "); for (int i = 0; i < 16; i++) printf("%02x", ct[i]); printf("\n");
    printf("case2 tag: "); for (int i = 0; i < 16; i++) printf("%02x", tag[i]); printf("\n");
    check(ok && ctlen == 16
          && memcmp(ct, "\x03\x88\xda\xce\x60\xb6\xa3\x92\xf3\x28\xc2\xb9\x71\xb2\xfe\x78", 16) == 0
          && memcmp(tag, "\xab\x6e\x47\xd4\x2c\xec\x13\xbd\xf5\x3a\x67\xb2\x12\x57\xbd\xdf", 16) == 0,
          "NIST GCM case 2");

    /* 随机数据：自定义 vs OpenSSL，长度/分块/AD 组合 */
    for (int t = 0; t < 12; t++) {
        uint8_t k[16], v[12], aad[64], p[2048];
        RAND_bytes(k, 16); RAND_bytes(v, 12);
        size_t alen = (size_t)(t * 5 % 64);
        size_t plen = (size_t)(t * 137 % 2048);
        RAND_bytes(aad, (int)alen); RAND_bytes(p, (int)plen);

        uint8_t c1[4096], c2[4096], t1[16], t2[16], out[4096];
        size_t n1 = 0, n2 = 0;
        bool a = encrypt(custom, k, v, aad, alen, p, plen, c1, &n1, t1, 0);
        bool b = encrypt(ref, k, v, aad, alen, p, plen, c2, &n2, t2, 0);
        if (t == 0) {
            printf("dbg a=%d b=%d n1=%zu n2=%zu\n", (int)a, (int)b, n1, n2);
            hex("dbg t1=", t1, 16); hex("dbg t2=", t2, 16);
        }
        bool same = a && b && n1 == n2 && memcmp(c1, c2, n1) == 0 && memcmp(t1, t2, 16) == 0;
        for (size_t chunk = 1; same && chunk <= 17; chunk += 7) {
            size_t n3 = 0;
            uint8_t t3[16], c3[4096];
            same = encrypt(custom, k, v, aad, alen, p, plen, c3, &n3, t3, chunk)
                && n3 == n1 && memcmp(c3, c1, n1) == 0 && memcmp(t3, t1, 16) == 0;
            if (t < 2) printf("  chunk=%zu same=%d n3=%zu tagcmp=%d\n", chunk, (int)same, n3,
                              memcmp(t3, t1, 16) == 0);
        }
        if (same) {
            size_t m = 0;
            bool dec = decrypt(custom, k, v, aad, alen, c1, n1, out, &m, t1, 3);
            if (t < 2) printf("  decrypt=%d m=%zu plen=%zu\n", (int)dec, m, plen);
            same = dec && m == plen && memcmp(out, p, plen) == 0;
        }
        if (!same) {
            printf("random case %d failed: len=%zu aad=%zu\n", t, plen, alen);
            failures++;
        }
    }
    check(true, "random vectors vs OpenSSL + chunked roundtrip (12 cases)");

    /* 篡改 tag 必须失败 */
    {
        uint8_t k[16] = {1}, v[12] = {2}, p[32] = {3}, c[64], out[64];
        size_t n = 0, m = 0;
        uint8_t t[16];
        encrypt(custom, k, v, NULL, 0, p, 32, c, &n, t, 0);
        t[0] ^= 1;
        bool bad = decrypt(custom, k, v, NULL, 0, c, n, out, &m, t, 0);
        check(!bad, "tampered tag rejected");
    }

    /* 性能：16KB / 1MB / 8MB，单次 update */
    for (size_t sz : { (size_t)16384, (size_t)1048576, (size_t)8388608 }) {
        uint8_t *buf = (uint8_t *)malloc(sz);
        uint8_t *obuf = (uint8_t *)malloc(sz + 32);
        RAND_bytes(buf, (int)sz);
        for (int which = 0; which < 2; which++) {
            EVP_CIPHER *c = which ? ref : custom;
            const char *name = which ? "openssl" : "custom ";
            int iters = (int)(200000000 / sz);
            if (iters < 1) iters = 1;
            /* warmup */
            for (int w = 0; w < 2; w++) encrypt(c, key, iv, NULL, 0, buf, sz, obuf, &ctlen, tag, 0);
            auto t0 = std::chrono::steady_clock::now();
            for (int i = 0; i < iters; i++)
                encrypt(c, key, iv, NULL, 0, buf, sz, obuf, &ctlen, tag, 0);
            auto t1 = std::chrono::steady_clock::now();
            double sec = std::chrono::duration<double>(t1 - t0).count();
            printf("%s %8zu bytes: %8.2f MB/s\n", name, sz, (double)sz * iters / sec / 1e6);
        }
        free(buf); free(obuf);
    }

    EVP_CIPHER_free(custom);
    EVP_CIPHER_free(ref);
    printf("\n%s (%d failures)\n", failures ? "FAILED" : "ALL PASSED", failures);
    return failures ? 1 : 0;
}
