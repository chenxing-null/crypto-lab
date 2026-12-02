/*
 * gcm_provider.hpp -- 实验八：可用于 TLS 1.3 的 AES-128-GCM Provider
 *
 * 相比原始 custom_crypto.hpp：
 *   1. 解密时校验 tag（常数时间比较），失败返回 0；
 *   2. 显式 64 位块计数器 + 遗留密钥流，部分块更新不乱序、不复用计数器；
 *   3. GHASH 用 8 位位置表（16×256×16B），替代逐位 128 次循环；
 *   4. AES-CTR 一次 8 块（AES-NI 流水），不再对每条 TLS 记录开 OpenMP；
 *   5. 补齐 DUPCTX、GETTABLE_PARAMS、tag/taglen 等 Provider 参数。
 */
#ifndef GCM_PROVIDER_HPP
#define GCM_PROVIDER_HPP

#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cstdio>

#include <immintrin.h>
#include <wmmintrin.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/err.h>

#define restrict __restrict
#define OSSL_provider_init custom_sha_provider_init_ignored
#include "shani.c"
#undef OSSL_provider_init


#define GCM_KEY_BYTES 16
#define GCM_IV_BYTES 12
#define GCM_TAG_BYTES 16

struct GcmCtx {
    __m128i rk[11];
    uint8_t H[16];
    uint8_t J0[16];
    __m128i shash;
    __m128i shash2, shash3, shash4, shash5, shash6, shash7, shash8;
    __m128i Yle;
    uint8_t tag[16];
    int tag_set;

    uint8_t aad[16];
    size_t aad_buf;
    uint64_t aad_total;

    uint8_t ctbuf[16];
    size_t ct_buf;
    uint64_t ct_total;

    uint8_t ks[16];
    size_t ks_off;
    uint64_t ctr;

    int mode;
    int have_key;
    uint8_t key_cache[16];
};

/* ---------------- AES-128 ---------------- */

static inline __m128i gcm_key_exp(__m128i key, __m128i gen)
{
    gen = _mm_shuffle_epi32(gen, _MM_SHUFFLE(3, 3, 3, 3));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    return _mm_xor_si128(key, gen);
}

#define GCM_EXP(k, rcon) gcm_key_exp(k, _mm_aeskeygenassist_si128(k, rcon))

static void gcm_expand_key(GcmCtx *c, const uint8_t *key)
{
    c->rk[0] = _mm_loadu_si128((const __m128i *)key);
    c->rk[1] = GCM_EXP(c->rk[0], 0x01);
    c->rk[2] = GCM_EXP(c->rk[1], 0x02);
    c->rk[3] = GCM_EXP(c->rk[2], 0x04);
    c->rk[4] = GCM_EXP(c->rk[3], 0x08);
    c->rk[5] = GCM_EXP(c->rk[4], 0x10);
    c->rk[6] = GCM_EXP(c->rk[5], 0x20);
    c->rk[7] = GCM_EXP(c->rk[6], 0x40);
    c->rk[8] = GCM_EXP(c->rk[7], 0x80);
    c->rk[9] = GCM_EXP(c->rk[8], 0x1B);
    c->rk[10] = GCM_EXP(c->rk[9], 0x36);
}

static inline __m128i gcm_aes1(__m128i m, const __m128i *rk)
{
    m = _mm_xor_si128(m, rk[0]);
    for (int i = 1; i < 10; i++)
        m = _mm_aesenc_si128(m, rk[i]);
    return _mm_aesenclast_si128(m, rk[10]);
}

static inline void gcm_aes8(__m128i x[8], const __m128i *rk)
{
    for (int k = 0; k < 8; k++)
        x[k] = _mm_xor_si128(x[k], rk[0]);
    for (int r = 1; r < 10; r++)
        for (int k = 0; k < 8; k++)
            x[k] = _mm_aesenc_si128(x[k], rk[r]);
    for (int k = 0; k < 8; k++)
        x[k] = _mm_aesenclast_si128(x[k], rk[10]);
}

/* ---------------- GHASH：PCLMUL（移植自 Linux ghash-clmulni） ---------------- */

static inline __m128i gcm_bswap(__m128i v)
{
    const __m128i mask = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8,
                                       7, 6, 5, 4, 3, 2, 1, 0);
    return _mm_shuffle_epi8(v, mask);
}

/* data、shash 均为字节序翻转后的 128 位值 */
static inline __m128i gcm_gf_mul_ble(__m128i data, __m128i shash)
{
    __m128i t1 = data;
    __m128i t2 = _mm_shuffle_epi32(data, 0x4e);
    __m128i t3 = _mm_shuffle_epi32(shash, 0x4e);
    t2 = _mm_xor_si128(t2, data);
    t3 = _mm_xor_si128(t3, shash);

    __m128i d0 = _mm_clmulepi64_si128(data, shash, 0x00);
    __m128i d1 = _mm_clmulepi64_si128(t1, shash, 0x11);
    __m128i dm = _mm_clmulepi64_si128(t2, t3, 0x00);
    dm = _mm_xor_si128(dm, _mm_xor_si128(d0, d1));

    d0 = _mm_xor_si128(d0, _mm_slli_si128(dm, 8));
    d1 = _mm_xor_si128(d1, _mm_srli_si128(dm, 8));

    /* reduction, phase 1 */
    __m128i t = _mm_slli_epi64(d0, 1);
    t = _mm_xor_si128(t, d0);
    t = _mm_slli_epi64(t, 5);
    t = _mm_xor_si128(t, d0);
    t = _mm_slli_epi64(t, 57);
    d0 = _mm_xor_si128(d0, _mm_slli_si128(t, 8));
    d1 = _mm_xor_si128(d1, _mm_srli_si128(t, 8));

    /* reduction, phase 2 */
    t = _mm_srli_epi64(d0, 5);
    t = _mm_xor_si128(t, d0);
    t = _mm_srli_epi64(t, 1);
    t = _mm_xor_si128(t, d0);
    t = _mm_srli_epi64(t, 1);
    d1 = _mm_xor_si128(d1, t);
    return _mm_xor_si128(d0, d1);
}

/* H 为 GCM 大端字节序；计算 H<<1 mod poly（Linux 内核的 shash） */
static void gcm_make_shash(GcmCtx *c)
{
    uint64_t a = 0, b = 0;
    for (int i = 0; i < 8; i++) {
        a = (a << 8) | c->H[i];
        b = (b << 8) | c->H[i + 8];
    }
    uint64_t sa = (b << 1) | (a >> 63);
    uint64_t sb = (a << 1) | (b >> 63);
    if (a >> 63)
        sb ^= (uint64_t)0xc2 << 56;

    uint64_t tmp[2] = { sa, sb };
    c->shash = _mm_loadu_si128((const __m128i *)tmp);
}

static void gcm_ghash_blocks(GcmCtx *c, const uint8_t *ct, size_t nblocks)
{
    size_t i = 0;
    while (nblocks - i >= 8) {
        __m128i x[8];
        for (int k = 0; k < 8; k++)
            x[k] = gcm_bswap(_mm_loadu_si128((const __m128i *)(ct + 16 * (i + k))));
        __m128i acc = gcm_gf_mul_ble(_mm_xor_si128(c->Yle, x[0]), c->shash8);
        acc = _mm_xor_si128(acc, gcm_gf_mul_ble(x[1], c->shash7));
        acc = _mm_xor_si128(acc, gcm_gf_mul_ble(x[2], c->shash6));
        acc = _mm_xor_si128(acc, gcm_gf_mul_ble(x[3], c->shash5));
        acc = _mm_xor_si128(acc, gcm_gf_mul_ble(x[4], c->shash4));
        acc = _mm_xor_si128(acc, gcm_gf_mul_ble(x[5], c->shash3));
        acc = _mm_xor_si128(acc, gcm_gf_mul_ble(x[6], c->shash2));
        acc = _mm_xor_si128(acc, gcm_gf_mul_ble(x[7], c->shash));
        c->Yle = acc;
        i += 8;
    }
    while (nblocks - i >= 4) {
        __m128i x0 = gcm_bswap(_mm_loadu_si128((const __m128i *)(ct + 16 * (i + 0))));
        __m128i x1 = gcm_bswap(_mm_loadu_si128((const __m128i *)(ct + 16 * (i + 1))));
        __m128i x2 = gcm_bswap(_mm_loadu_si128((const __m128i *)(ct + 16 * (i + 2))));
        __m128i x3 = gcm_bswap(_mm_loadu_si128((const __m128i *)(ct + 16 * (i + 3))));
        __m128i a = gcm_gf_mul_ble(_mm_xor_si128(c->Yle, x0), c->shash4);
        __m128i b = gcm_gf_mul_ble(x1, c->shash3);
        __m128i d = gcm_gf_mul_ble(x2, c->shash2);
        __m128i e = gcm_gf_mul_ble(x3, c->shash);
        c->Yle = _mm_xor_si128(_mm_xor_si128(a, b), _mm_xor_si128(d, e));
        i += 4;
    }
    for (; i < nblocks; i++) {
        __m128i in = _mm_loadu_si128((const __m128i *)(ct + 16 * i));
        c->Yle = _mm_xor_si128(c->Yle, gcm_bswap(in));
        c->Yle = gcm_gf_mul_ble(c->Yle, c->shash);
    }
}

static inline void gcm_ghash_block(GcmCtx *c, const uint8_t x[16])
{
    __m128i in = _mm_loadu_si128((const __m128i *)x);
    c->Yle = _mm_xor_si128(c->Yle, gcm_bswap(in));
    c->Yle = gcm_gf_mul_ble(c->Yle, c->shash);
}

/* ---------------- 上下文 ---------------- */

static void gcm_reset_state(GcmCtx *c)
{
    c->Yle = _mm_setzero_si128();
    memset(c->tag, 0, 16);
    c->tag_set = 0;
    c->aad_buf = 0;
    c->aad_total = 0;
    c->ct_buf = 0;
    c->ct_total = 0;
    memset(c->ks, 0, 16);
    c->ks_off = 16;
    c->ctr = 2;
}

static int gcm_set_key(GcmCtx *c, const uint8_t *key)
{
    if (c->have_key && memcmp(c->key_cache, key, 16) == 0)
        return 1;
    memcpy(c->key_cache, key, 16);
    gcm_expand_key(c, key);
    __m128i h = gcm_aes1(_mm_setzero_si128(), c->rk);
    _mm_storeu_si128((__m128i *)c->H, h);
    gcm_make_shash(c);
    c->shash2 = gcm_gf_mul_ble(c->shash, c->shash);
    c->shash3 = gcm_gf_mul_ble(c->shash2, c->shash);
    c->shash4 = gcm_gf_mul_ble(c->shash3, c->shash);
    c->shash5 = gcm_gf_mul_ble(c->shash4, c->shash);
    c->shash6 = gcm_gf_mul_ble(c->shash5, c->shash);
    c->shash7 = gcm_gf_mul_ble(c->shash6, c->shash);
    c->shash8 = gcm_gf_mul_ble(c->shash7, c->shash);
    c->have_key = 1;
    return 1;
}

static int gcm_set_iv(GcmCtx *c, const uint8_t *iv, size_t ivlen)
{
    if (ivlen != GCM_IV_BYTES)
        return 0;
    memcpy(c->J0, iv, 12);
    c->J0[12] = 0;
    c->J0[13] = 0;
    c->J0[14] = 0;
    c->J0[15] = 1;
    gcm_reset_state(c);
    return 1;
}

static inline void gcm_ctr_block(uint8_t out[16], const uint8_t j0[16], uint64_t ctr)
{
    memcpy(out, j0, 12);
    uint32_t v = (uint32_t)ctr;
    out[12] = (uint8_t)(v >> 24);
    out[13] = (uint8_t)(v >> 16);
    out[14] = (uint8_t)(v >> 8);
    out[15] = (uint8_t)v;
}

/* 纯 CTR 加/解密，不做 GHASH */
static void gcm_ctr_crypt(GcmCtx *c, const uint8_t *in, uint8_t *out, size_t inl)
{
    size_t off = 0;

    while (c->ks_off < 16 && off < inl) {
        out[off] = (uint8_t)(in[off] ^ c->ks[c->ks_off]);
        c->ks_off++;
        off++;
    }
    if (c->ks_off == 16)
        c->ks_off = 16;

    size_t nblocks = (inl - off) / 16;
    size_t done = 0;
    while (nblocks - done >= 8) {
        uint8_t cb[8][16];
        __m128i x[8];
        for (int k = 0; k < 8; k++) {
            gcm_ctr_block(cb[k], c->J0, c->ctr + (uint64_t)k);
            x[k] = _mm_loadu_si128((const __m128i *)cb[k]);
        }
        gcm_aes8(x, c->rk);
        for (int k = 0; k < 8; k++) {
            size_t o = off + (done + (size_t)k) * 16;
            __m128i p = _mm_loadu_si128((const __m128i *)(in + o));
            __m128i o128 = _mm_xor_si128(p, x[k]);
            _mm_storeu_si128((__m128i *)(out + o), o128);
        }
        c->ctr += 8;
        done += 8;
    }
    for (; done < nblocks; done++) {
        uint8_t cb[16];
        gcm_ctr_block(cb, c->J0, c->ctr);
        __m128i k = gcm_aes1(_mm_loadu_si128((const __m128i *)cb), c->rk);
        size_t o = off + done * 16;
        __m128i p = _mm_loadu_si128((const __m128i *)(in + o));
        _mm_storeu_si128((__m128i *)(out + o), _mm_xor_si128(p, k));
        c->ctr++;
    }
    off += nblocks * 16;

    if (off < inl) {
        uint8_t cb[16];
        gcm_ctr_block(cb, c->J0, c->ctr);
        __m128i k = gcm_aes1(_mm_loadu_si128((const __m128i *)cb), c->rk);
        _mm_storeu_si128((__m128i *)c->ks, k);
        c->ctr++;
        c->ks_off = 0;
        while (off < inl) {
            out[off] = (uint8_t)(in[off] ^ c->ks[c->ks_off]);
            c->ks_off++;
            off++;
        }
    }
}

/* 把密文字节送入 GHASH，尾块缓存到 final */
static void gcm_ghash_ct(GcmCtx *c, const uint8_t *ct, size_t len)
{
    size_t i = 0;
    if (c->ct_buf > 0) {
        size_t take = 16 - c->ct_buf;
        if (take > len)
            take = len;
        memcpy(c->ctbuf + c->ct_buf, ct, take);
        c->ct_buf += take;
        i += take;
        if (c->ct_buf == 16) {
            gcm_ghash_block(c, c->ctbuf);
            c->ct_buf = 0;
        }
    }
    size_t nb = (len - i) / 16;
    if (nb > 0) {
        gcm_ghash_blocks(c, ct + i, nb);
        i += nb * 16;
    }
    if (i < len) {
        memcpy(c->ctbuf, ct + i, len - i);
        c->ct_buf = len - i;
    }
}

static int gcm_update(GcmCtx *c, uint8_t *out, size_t *outl,
                      const uint8_t *in, size_t inl)
{
    static int announced = 0;
    if (out != NULL && inl > 0 && !announced) {
        announced = 1;
        fprintf(stderr, "[custom-gcm] provider is in use\n");
    }
    *outl = inl;

    if (out == NULL) {
        c->aad_total += inl;
        const uint8_t *p = in;
        size_t n = inl;
        while (n > 0) {
            size_t take = 16 - c->aad_buf;
            if (take > n)
                take = n;
            memcpy(c->aad + c->aad_buf, p, take);
            c->aad_buf += take;
            p += take;
            n -= take;
            if (c->aad_buf == 16) {
                gcm_ghash_block(c, c->aad);
                c->aad_buf = 0;
            }
        }
        return 1;
    }

    if (inl == 0)
        return 1;

    if (c->aad_buf > 0) {
        memset(c->aad + c->aad_buf, 0, 16 - c->aad_buf);
        gcm_ghash_block(c, c->aad);
        c->aad_buf = 0;
    }

    if (c->mode == 0)
        gcm_ghash_ct(c, in, inl);
    gcm_ctr_crypt(c, in, out, inl);
    if (c->mode == 1)
        gcm_ghash_ct(c, out, inl);
    c->ct_total += inl;
    return 1;
}

static int gcm_final(GcmCtx *c, uint8_t *out, size_t *outl, size_t outsize)
{
    (void)out;
    (void)outsize;
    *outl = 0;

    if (c->aad_buf > 0) {
        memset(c->aad + c->aad_buf, 0, 16 - c->aad_buf);
        gcm_ghash_block(c, c->aad);
        c->aad_buf = 0;
    }
    if (c->ct_buf > 0) {
        memset(c->ctbuf + c->ct_buf, 0, 16 - c->ct_buf);
        gcm_ghash_block(c, c->ctbuf);
        c->ct_buf = 0;
    }

    uint8_t lenblk[16];
    uint64_t abits = c->aad_total * 8, cbits = c->ct_total * 8;
    for (int i = 0; i < 8; i++) {
        lenblk[i] = (uint8_t)(abits >> (56 - 8 * i));
        lenblk[8 + i] = (uint8_t)(cbits >> (56 - 8 * i));
    }
    gcm_ghash_block(c, lenblk);

    __m128i j0 = _mm_loadu_si128((const __m128i *)c->J0);
    __m128i mask = gcm_aes1(j0, c->rk);
    __m128i y = gcm_bswap(c->Yle);
    uint8_t tag[16];
    _mm_storeu_si128((__m128i *)tag, _mm_xor_si128(y, mask));

    if (c->mode == 1) {
        memcpy(c->tag, tag, 16);
        c->tag_set = 1;
        return 1;
    }
    if (!c->tag_set)
        return 0;
    if (CRYPTO_memcmp(tag, c->tag, 16) != 0)
        return 0;
    return 1;
}

/* ---------------- Provider 胶水 ---------------- */

/* 按 OSSL_PARAM 的实际类型写数值（OpenSSL 有时用 int32 读 size 类参数） */
static int set_num(OSSL_PARAM *p, size_t v)
{
    if (p == NULL)
        return 1;
    if (p->data_type == OSSL_PARAM_INTEGER) {
        if (p->data_size <= sizeof(int))
            return OSSL_PARAM_set_int(p, (int)v);
        return OSSL_PARAM_set_int64(p, (int64_t)v);
    }
    if (p->data_type == OSSL_PARAM_UNSIGNED_INTEGER) {
        if (p->data_size <= sizeof(unsigned int))
            return OSSL_PARAM_set_uint(p, (unsigned int)v);
        return OSSL_PARAM_set_uint64(p, (uint64_t)v);
    }
    return OSSL_PARAM_set_size_t(p, v);
}


static void *gcm_newctx(void *provctx)
{
    (void)provctx;
    GcmCtx *c = (GcmCtx *)calloc(1, sizeof(GcmCtx));
    if (c)
        c->ks_off = 16;
    return c;
}

static void gcm_freectx(void *vctx)
{
    GcmCtx *c = (GcmCtx *)vctx;
    if (c) {
        free(c);
    }
}

static void *gcm_dupctx(void *vctx)
{
    GcmCtx *c = (GcmCtx *)vctx;
    if (c == NULL)
        return NULL;
    GcmCtx *d = (GcmCtx *)calloc(1, sizeof(GcmCtx));
    if (d == NULL)
        return NULL;
    *d = *c;
    return d;
}

static int gcm_init_common(void *vctx, const uint8_t *key, size_t keylen,
                           const uint8_t *iv, size_t ivlen, int mode)
{
    GcmCtx *c = (GcmCtx *)vctx;
    if (c == NULL)
        return 0;
    c->mode = mode;
    if (key) {
        if (keylen != 0 && keylen != 12 && keylen != GCM_KEY_BYTES)
            return 0;
        if (!gcm_set_key(c, key))
            return 0;
    }
    if (iv) {
        if (!gcm_set_iv(c, iv, ivlen))
            return 0;
    }
    return 1;
}

static int gcm_einit(void *v, const unsigned char *k, size_t kl,
                     const unsigned char *i, size_t il, const OSSL_PARAM p[])
{
    (void)p;
    int r = gcm_init_common(v, k, kl, i, il, 1);
    return r;
}

static int gcm_dinit(void *v, const unsigned char *k, size_t kl,
                     const unsigned char *i, size_t il, const OSSL_PARAM p[])
{
    (void)p;
    return gcm_init_common(v, k, kl, i, il, 0);
}

static int gcm_cipher_update(void *vctx, unsigned char *out, size_t *outl,
                             size_t outsize, const unsigned char *in, size_t inl)
{
    (void)outsize;
    if (vctx == NULL || outl == NULL)
        return 0;
    return gcm_update((GcmCtx *)vctx, out, outl, in, inl);
}

static int gcm_cipher_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    if (vctx == NULL || outl == NULL)
        return 0;
    return gcm_final((GcmCtx *)vctx, out, outl, outsize);
}

static const OSSL_PARAM *gcm_gettable_params(void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return list;
}

static int gcm_get_params(OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE)) != NULL)
        if (!OSSL_PARAM_set_int(p, 1)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN)) != NULL)
        if (!OSSL_PARAM_set_int(p, GCM_KEY_BYTES)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN)) != NULL)
        if (!OSSL_PARAM_set_int(p, GCM_IV_BYTES)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE)) != NULL)
        if (!OSSL_PARAM_set_uint(p, EVP_CIPH_GCM_MODE)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD)) != NULL)
        if (!OSSL_PARAM_set_int(p, 1)) return 0;

    return 1;
}

static const OSSL_PARAM *gcm_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static int gcm_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GcmCtx *c = (GcmCtx *)vctx;
    OSSL_PARAM *p;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN)) != NULL)
        if (!OSSL_PARAM_set_int(p, GCM_KEY_BYTES)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN)) != NULL)
        if (!OSSL_PARAM_set_int(p, GCM_IV_BYTES)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE)) != NULL)
        if (!OSSL_PARAM_set_int(p, 1)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN)) != NULL
        || (p = OSSL_PARAM_locate(params, "taglen")) != NULL)
        if (!set_num(p, GCM_TAG_BYTES)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG)) != NULL) {
        if (c == NULL || !c->tag_set)
            return 0;
        if (!OSSL_PARAM_set_octet_string(p, c->tag, GCM_TAG_BYTES))
            return 0;
    }
    return 1;
}

static const OSSL_PARAM *gcm_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_octet_string("key", NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_IV, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static int gcm_param_bytes(const OSSL_PARAM *p, uint8_t *buf, size_t cap, size_t *len)
{
    if (p->data_type == OSSL_PARAM_OCTET_STRING) {
        if (p->data_size > cap)
            return 0;
        memcpy(buf, p->data, p->data_size);
        *len = p->data_size;
        return 1;
    } else {
        const void *src = NULL;
        size_t l = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &src, &l) || l > cap)
            return 0;
        memcpy(buf, src, l);
        *len = l;
        return 1;
    }
}

static int gcm_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GcmCtx *c = (GcmCtx *)vctx;
    const OSSL_PARAM *p;
    uint8_t buf[32];
    size_t len;

    if (c == NULL)
        return 0;

    if ((p = OSSL_PARAM_locate_const(params, "key")) != NULL) {
        if (!gcm_param_bytes(p, buf, sizeof(buf), &len) || len != GCM_KEY_BYTES)
            return 0;
        if (!gcm_set_key(c, buf))
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IV)) != NULL) {
        if (!gcm_param_bytes(p, buf, sizeof(buf), &len))
            return 0;
        if (!gcm_set_iv(c, buf, len))
            return 0;
    }
    if ((p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG)) != NULL) {
        if (!gcm_param_bytes(p, buf, sizeof(buf), &len) || len != GCM_TAG_BYTES)
            return 0;
        memcpy(c->tag, buf, GCM_TAG_BYTES);
        c->tag_set = 1;
    }
    return 1;
}

/* ---------------- SHA-256 (SHA-NI) digest ---------------- */

static void *custom_sha_newctx(void *provctx)
{
    (void)provctx;
    return calloc(1, sizeof(CUSTOM_SHA256_CTX));
}
static void custom_sha_freectx(void *v) { free(v); }
static void *custom_sha_dupctx(void *v)
{
    CUSTOM_SHA256_CTX *d = (CUSTOM_SHA256_CTX *)malloc(sizeof(CUSTOM_SHA256_CTX));
    if (d) memcpy(d, v, sizeof(CUSTOM_SHA256_CTX));
    return d;
}
static int custom_sha_init(void *v, const OSSL_PARAM p[])
{
    (void)p;
    if (!v) return 0;
    Internal_SHA256_Init((CUSTOM_SHA256_CTX *)v);
    return 1;
}
static int custom_sha_update(void *v, const unsigned char *in, size_t inl)
{
    if (!v || (!in && inl)) return 0;
    Internal_SHA256_Update((CUSTOM_SHA256_CTX *)v, in, inl);
    return 1;
}
static int custom_sha_final(void *v, unsigned char *out, size_t *outl, size_t outsize)
{
    if (!v || !out || !outl || outsize < 32) return 0;
    Internal_SHA256_Final(out, (CUSTOM_SHA256_CTX *)v);
    *outl = 32;
    return 1;
}
static const OSSL_PARAM *custom_sha_gettable_params(void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return list;
}
static int custom_sha_get_params(OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    if ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE)) != NULL)
        if (!OSSL_PARAM_set_int(p, 64)) return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE)) != NULL)
        if (!OSSL_PARAM_set_int(p, 32)) return 0;
    return 1;
}

static const OSSL_DISPATCH custom_sha_funcs[] = {
    { OSSL_FUNC_DIGEST_NEWCTX,         (void (*)(void))custom_sha_newctx },
    { OSSL_FUNC_DIGEST_FREECTX,        (void (*)(void))custom_sha_freectx },
    { OSSL_FUNC_DIGEST_DUPCTX,         (void (*)(void))custom_sha_dupctx },
    { OSSL_FUNC_DIGEST_INIT,           (void (*)(void))custom_sha_init },
    { OSSL_FUNC_DIGEST_UPDATE,         (void (*)(void))custom_sha_update },
    { OSSL_FUNC_DIGEST_FINAL,          (void (*)(void))custom_sha_final },
    { OSSL_FUNC_DIGEST_GET_PARAMS,     (void (*)(void))custom_sha_get_params },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS,(void (*)(void))custom_sha_gettable_params },
    { 0, NULL }
};
static const OSSL_ALGORITHM custom_sha_algos[] = {
    { "SHA2-256:SHA256", "provider=custom_gcm,use=custom", custom_sha_funcs, "SHA-256 (SHA-NI)" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_DISPATCH gcm_funcs[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,             (void (*)(void))gcm_newctx },
    { OSSL_FUNC_CIPHER_FREECTX,            (void (*)(void))gcm_freectx },
    { OSSL_FUNC_CIPHER_DUPCTX,             (void (*)(void))gcm_dupctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,       (void (*)(void))gcm_einit },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,       (void (*)(void))gcm_dinit },
    { OSSL_FUNC_CIPHER_UPDATE,             (void (*)(void))gcm_cipher_update },
    { OSSL_FUNC_CIPHER_FINAL,              (void (*)(void))gcm_cipher_final },
    { OSSL_FUNC_CIPHER_GET_PARAMS,         (void (*)(void))gcm_get_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,    (void (*)(void))gcm_gettable_params },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,     (void (*)(void))gcm_get_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,(void (*)(void))gcm_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,     (void (*)(void))gcm_set_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,(void (*)(void))gcm_settable_ctx_params },
    { 0, NULL }
};

static const OSSL_ALGORITHM gcm_algos[] = {
    { "AES-128-GCM", "provider=custom_gcm", gcm_funcs, "custom AES-128-GCM (AES-NI + table GHASH)" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *gcm_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    if (operation_id == OSSL_OP_CIPHER)
        return gcm_algos;
    if (operation_id == OSSL_OP_DIGEST)
        return NULL;   /* SHA 由独立 sha_prov 提供，避免 TLS 3.6 参数类型冲突 */
    return NULL;
}

extern "C" __attribute__((visibility("default")))
int custom_gcm_provider_init(const OSSL_CORE_HANDLE *handle,
                             const OSSL_DISPATCH *in,
                             const OSSL_DISPATCH **out,
                             void **provctx)
{
    (void)handle; (void)in;
    static const OSSL_DISPATCH disp[] = {
        { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))gcm_query },
        { 0, NULL }
    };
    *out = disp;
    *provctx = NULL;
    return 1;
}

#endif /* GCM_PROVIDER_HPP */
