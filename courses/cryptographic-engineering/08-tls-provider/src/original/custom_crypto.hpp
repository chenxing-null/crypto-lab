/*
 * File Name: custom_crypto.hpp
 * Author: crypto-lab
 */

#ifndef CUSTOM_CRYPTO_HPP
#define CUSTOM_CRYPTO_HPP

#include <iostream>
#include <vector>
#include <iomanip>
#include <cstring>
#include <arpa/inet.h>

#include <immintrin.h>
#include <wmmintrin.h>
#include <omp.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/provider.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>
#include <openssl/bio.h>

#ifndef TLS1_3_VERSION
#define TLS1_3_VERSION 0x0304
#endif

#define LOG_MARK()                                                                                                                                                                   \
    do                                                                                                                                                                               \
    {                                                                                                                                                                                \
        static int log_counter = 0;                                                                                                                                                  \
        if (log_counter++ % 100 == 0)                                                                                                                                                \
        {                                                                                                                                                                            \
            printf("\033[1;32m[SYSTEM] Hello, if you see this message, it means you have successfully replaced the AES-128-GCM algorithm in the cipher suite of TLS 1.3.\033[0m\n"); \
            fflush(stdout);                                                                                                                                                          \
        }                                                                                                                                                                            \
    } while (0)

#define AES_128_key_exp(k, rcon) aes_128_key_expansion(k, _mm_aeskeygenassist_si128(k, rcon))

static __m128i aes_128_key_expansion(__m128i key, __m128i keygened)
{
    keygened = _mm_shuffle_epi32(keygened, _MM_SHUFFLE(3, 3, 3, 3));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    return _mm_xor_si128(key, keygened);
}

struct AES_ctx
{
    __m128i RoundKey[11];
};

static void KeyExpansion(AES_ctx *ctx, const uint8_t *Key)
{
    ctx->RoundKey[0] = _mm_loadu_si128((const __m128i *)Key);
    ctx->RoundKey[1] = AES_128_key_exp(ctx->RoundKey[0], 0x01);
    ctx->RoundKey[2] = AES_128_key_exp(ctx->RoundKey[1], 0x02);
    ctx->RoundKey[3] = AES_128_key_exp(ctx->RoundKey[2], 0x04);
    ctx->RoundKey[4] = AES_128_key_exp(ctx->RoundKey[3], 0x08);
    ctx->RoundKey[5] = AES_128_key_exp(ctx->RoundKey[4], 0x10);
    ctx->RoundKey[6] = AES_128_key_exp(ctx->RoundKey[5], 0x20);
    ctx->RoundKey[7] = AES_128_key_exp(ctx->RoundKey[6], 0x40);
    ctx->RoundKey[8] = AES_128_key_exp(ctx->RoundKey[7], 0x80);
    ctx->RoundKey[9] = AES_128_key_exp(ctx->RoundKey[8], 0x1B);
    ctx->RoundKey[10] = AES_128_key_exp(ctx->RoundKey[9], 0x36);
}

static inline __m128i AES_Encrypt_Block(__m128i m, const AES_ctx *ctx)
{
    m = _mm_xor_si128(m, ctx->RoundKey[0]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[1]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[2]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[3]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[4]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[5]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[6]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[7]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[8]);
    m = _mm_aesenc_si128(m, ctx->RoundKey[9]);
    m = _mm_aesenclast_si128(m, ctx->RoundKey[10]);
    return m;
}

static void gcm_mult(uint8_t *x, const uint8_t *h)
{
    uint8_t z[16];
    uint8_t v[16];
    int i, j;

    memset(z, 0, 16);
    memcpy(v, h, 16);

    for (i = 0; i < 128; i++)
    {
        if ((x[i >> 3] >> (7 - (i & 7))) & 1)
        {
            __m128i vz = _mm_loadu_si128((__m128i *)z);
            __m128i vv = _mm_loadu_si128((__m128i *)v);
            _mm_storeu_si128((__m128i *)z, _mm_xor_si128(vz, vv));
        }

        uint8_t last_bit = v[15] & 1;
        for (j = 15; j > 0; j--)
        {
            v[j] = (v[j] >> 1) | (v[j - 1] << 7);
        }
        v[0] >>= 1;
        if (last_bit)
            v[0] ^= 0xE1;
    }
    memcpy(x, z, 16);
}

static void xor_block(uint8_t *dst, const uint8_t *src)
{
    __m128i vd = _mm_loadu_si128((__m128i *)dst);
    __m128i vs = _mm_loadu_si128((const __m128i *)src);
    _mm_storeu_si128((__m128i *)dst, _mm_xor_si128(vd, vs));
}

static void inc32(uint8_t *block)
{
    uint32_t val;
    val = ((uint32_t)block[12] << 24) | ((uint32_t)block[13] << 16) | ((uint32_t)block[14] << 8) | (uint32_t)block[15];
    val++;
    block[12] = (val >> 24) & 0xFF;
    block[13] = (val >> 16) & 0xFF;
    block[14] = (val >> 8) & 0xFF;
    block[15] = val & 0xFF;
}

static void put_be64(uint8_t *p, uint64_t v)
{
    p[0] = v >> 56;
    p[1] = v >> 48;
    p[2] = v >> 40;
    p[3] = v >> 32;
    p[4] = v >> 24;
    p[5] = v >> 16;
    p[6] = v >> 8;
    p[7] = v;
}

struct GCM_CTX
{
    AES_ctx aes;
    uint8_t H[16], Y[16], J0[16], tag[16], buf[16];
    uint64_t len_aad, len_ct;
    int mode, tag_set;
    size_t buf_len;
};

extern "C"
{

    static void *gcm_newctx(void *provctx)
    {
        GCM_CTX *ctx = (GCM_CTX *)aligned_alloc(16, sizeof(GCM_CTX));
        if (!ctx)
            ctx = (GCM_CTX *)calloc(1, sizeof(GCM_CTX));
        else
            memset(ctx, 0, sizeof(GCM_CTX));
        return ctx;
    }

    static void gcm_freectx(void *vctx) { free(vctx); }

    static int gcm_init(void *vctx, const unsigned char *key, size_t keylen, const unsigned char *iv, size_t ivlen, const OSSL_PARAM[], int mode)
    {
        GCM_CTX *ctx = (GCM_CTX *)vctx;
        ctx->mode = mode;

        if (key)
        {
            KeyExpansion(&ctx->aes, key); // 使用 AES-NI

            memset(ctx->H, 0, 16);
            __m128i zero_block = _mm_setzero_si128();
            __m128i h_block = AES_Encrypt_Block(zero_block, &ctx->aes);
            _mm_storeu_si128((__m128i *)ctx->H, h_block);
        }
        if (iv)
        {
            if (ivlen != 12)
                return 0;
            memcpy(ctx->J0, iv, 12);
            ctx->J0[12] = 0;
            ctx->J0[13] = 0;
            ctx->J0[14] = 0;
            ctx->J0[15] = 1;

            memset(ctx->Y, 0, 16);
            memset(ctx->buf, 0, 16);
            ctx->len_aad = 0;
            ctx->len_ct = 0;
            ctx->buf_len = 0;
            ctx->tag_set = 0;
        }
        return 1;
    }

    static int gcm_einit(void *v, const unsigned char *k, size_t kl, const unsigned char *i, size_t il, const OSSL_PARAM p[])
    {
        return gcm_init(v, k, kl, i, il, p, 1);
    }
    static int gcm_dinit(void *v, const unsigned char *k, size_t kl, const unsigned char *i, size_t il, const OSSL_PARAM p[])
    {
        return gcm_init(v, k, kl, i, il, p, 0);
    }

    static int gcm_update(void *vctx, unsigned char *out, size_t *outl, size_t, const unsigned char *in, size_t inl)
    {
        GCM_CTX *ctx = (GCM_CTX *)vctx;
        *outl = inl;

        if (out != NULL && inl > 0)
        {
            LOG_MARK(); // 打印您指定的日志
        }

        // AAD 处理
        if (out == NULL)
        {
            ctx->len_aad += inl;
            const uint8_t *data = in;
            size_t remaining = inl;
            while (remaining > 0)
            {
                size_t to_copy = (remaining < (16 - ctx->buf_len)) ? remaining : (16 - ctx->buf_len);
                memcpy(ctx->buf + ctx->buf_len, data, to_copy);
                ctx->buf_len += to_copy;
                data += to_copy;
                remaining -= to_copy;
                if (ctx->buf_len == 16)
                {
                    xor_block(ctx->Y, ctx->buf);
                    gcm_mult(ctx->Y, ctx->H);
                    ctx->buf_len = 0;
                }
            }
            return 1;
        }

        // Ciphertext 处理
        if (ctx->buf_len > 0 && ctx->len_ct == 0)
        {
            memset(ctx->buf + ctx->buf_len, 0, 16 - ctx->buf_len);
            xor_block(ctx->Y, ctx->buf);
            gcm_mult(ctx->Y, ctx->H);
            ctx->buf_len = 0;
        }

        ctx->len_ct += inl;

        uint8_t ctr_base[16];
        memcpy(ctr_base, ctx->J0, 16);
        inc32(ctr_base);

        size_t offset = ctx->len_ct - inl;
        size_t initial_blocks_done = offset / 16;
        for (size_t k = 0; k < initial_blocks_done; k++)
            inc32(ctr_base);

        size_t num_blocks = inl / 16;
        size_t remain = inl % 16;

#pragma omp parallel for if (num_blocks > 64)
        for (size_t i = 0; i < num_blocks; i++)
        {
            uint8_t my_ctr[16];
            memcpy(my_ctr, ctr_base, 12); // Nonce 部分不变

            uint32_t val = ((uint32_t)ctr_base[12] << 24) | ((uint32_t)ctr_base[13] << 16) |
                           ((uint32_t)ctr_base[14] << 8) | (uint32_t)ctr_base[15];
            val += i;
            my_ctr[12] = (val >> 24) & 0xFF;
            my_ctr[13] = (val >> 16) & 0xFF;
            my_ctr[14] = (val >> 8) & 0xFF;
            my_ctr[15] = val & 0xFF;

            __m128i ctr_block = _mm_loadu_si128((const __m128i *)my_ctr);
            __m128i ks = AES_Encrypt_Block(ctr_block, &ctx->aes);

            __m128i in_blk = _mm_loadu_si128((const __m128i *)(in + i * 16));
            __m128i out_blk = _mm_xor_si128(in_blk, ks);
            _mm_storeu_si128((__m128i *)(out + i * 16), out_blk);
        }

        if (remain > 0)
        {
            uint8_t my_ctr[16];
            memcpy(my_ctr, ctr_base, 12);
            uint32_t val = ((uint32_t)ctr_base[12] << 24) | ((uint32_t)ctr_base[13] << 16) |
                           ((uint32_t)ctr_base[14] << 8) | (uint32_t)ctr_base[15];
            val += num_blocks;
            my_ctr[12] = (val >> 24) & 0xFF;
            my_ctr[13] = (val >> 16) & 0xFF;
            my_ctr[14] = (val >> 8) & 0xFF;
            my_ctr[15] = val & 0xFF;

            __m128i ctr_block = _mm_loadu_si128((const __m128i *)my_ctr);
            __m128i ks_vec = AES_Encrypt_Block(ctr_block, &ctx->aes);
            uint8_t ks[16];
            _mm_storeu_si128((__m128i *)ks, ks_vec);

            size_t offset_in = num_blocks * 16;
            for (size_t j = 0; j < remain; j++)
            {
                out[offset_in + j] = in[offset_in + j] ^ ks[j];
            }
        }

        const uint8_t *ct_ptr = (ctx->mode == 1) ? out : in;
        for (size_t i = 0; i < inl; i++)
        {
            ctx->buf[ctx->buf_len++] = ct_ptr[i];
            if (ctx->buf_len == 16)
            {
                xor_block(ctx->Y, ctx->buf);
                gcm_mult(ctx->Y, ctx->H);
                ctx->buf_len = 0;
            }
        }
        return 1;
    }

    static int gcm_final(void *vctx, unsigned char *out, size_t *outl, size_t)
    {
        GCM_CTX *ctx = (GCM_CTX *)vctx;
        *outl = 0;

        if (ctx->buf_len > 0)
        {
            memset(ctx->buf + ctx->buf_len, 0, 16 - ctx->buf_len);
            xor_block(ctx->Y, ctx->buf);
            gcm_mult(ctx->Y, ctx->H);
            ctx->buf_len = 0;
        }

        uint8_t len_blk[16];
        put_be64(len_blk, ctx->len_aad * 8);
        put_be64(len_blk + 8, ctx->len_ct * 8);
        xor_block(ctx->Y, len_blk);
        gcm_mult(ctx->Y, ctx->H);

        __m128i j0_block = _mm_loadu_si128((const __m128i *)ctx->J0);
        __m128i mask_block = AES_Encrypt_Block(j0_block, &ctx->aes);
        __m128i y_block = _mm_loadu_si128((const __m128i *)ctx->Y);
        __m128i tag_block = _mm_xor_si128(y_block, mask_block);

        uint8_t tag[16];
        _mm_storeu_si128((__m128i *)tag, tag_block);

        if (ctx->mode == 1)
        {
            memcpy(ctx->tag, tag, 16);
            ctx->tag_set = 1;
        }
        else
        {
            memcpy(ctx->tag, tag, 16);
        }
        return 1;
    }

    static int gcm_get_params(OSSL_PARAM p[])
    {
        OSSL_PARAM *x;
        if ((x = OSSL_PARAM_locate(p, "blocksize")))
            OSSL_PARAM_set_size_t(x, 1);
        if ((x = OSSL_PARAM_locate(p, "keylen")))
            OSSL_PARAM_set_size_t(x, 16);
        if ((x = OSSL_PARAM_locate(p, "ivlen")))
            OSSL_PARAM_set_size_t(x, 12);
        if ((x = OSSL_PARAM_locate(p, "aead")))
            OSSL_PARAM_set_int(x, 1);
        return 1;
    }
    static int gcm_get_ctx_params(void *v, OSSL_PARAM p[])
    {
        GCM_CTX *ctx = (GCM_CTX *)v;
        OSSL_PARAM *x;
        if ((x = OSSL_PARAM_locate(p, "taglen")))
            OSSL_PARAM_set_size_t(x, 16);
        if ((x = OSSL_PARAM_locate(p, "tag")) && ctx->tag_set)
        {
            OSSL_PARAM_set_octet_string(x, ctx->tag, 16);
        }
        return 1;
    }
    static int gcm_set_ctx_params(void *v, const OSSL_PARAM p[])
    {
        GCM_CTX *ctx = (GCM_CTX *)v;
        const OSSL_PARAM *x;
        if ((x = OSSL_PARAM_locate_const(p, "key")) && x->data_size == 16)
            gcm_init(v, (uint8_t *)x->data, 16, NULL, 0, NULL, ctx->mode);
        if ((x = OSSL_PARAM_locate_const(p, "iv")) && x->data_size == 12)
            gcm_init(v, NULL, 0, (uint8_t *)x->data, 12, NULL, ctx->mode);
        if ((x = OSSL_PARAM_locate_const(p, "tag")))
            memcpy(ctx->tag, x->data, x->data_size > 16 ? 16 : x->data_size);
        return 1;
    }

    static const OSSL_DISPATCH gcm_funcs[] = {
        {OSSL_FUNC_CIPHER_NEWCTX, (void (*)(void))gcm_newctx},
        {OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))gcm_freectx},
        {OSSL_FUNC_CIPHER_ENCRYPT_INIT, (void (*)(void))gcm_einit},
        {OSSL_FUNC_CIPHER_DECRYPT_INIT, (void (*)(void))gcm_dinit},
        {OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))gcm_update},
        {OSSL_FUNC_CIPHER_FINAL, (void (*)(void))gcm_final},
        {OSSL_FUNC_CIPHER_GET_PARAMS, (void (*)(void))gcm_get_params},
        {OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (void (*)(void))gcm_get_ctx_params},
        {OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (void (*)(void))gcm_set_ctx_params},
        {0, NULL}};

    static const OSSL_ALGORITHM algos[] = {{"AES-128-GCM", "provider=custom_aes_provider", gcm_funcs}, {NULL, NULL, NULL}};
    static const OSSL_ALGORITHM *query(void *, int id, int *) { return (id == OSSL_OP_CIPHER) ? algos : NULL; }
    int my_provider_init(const OSSL_CORE_HANDLE *h, const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **p)
    {
        static const OSSL_DISPATCH d[] = {{OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))query}, {0, NULL}};
        *out = d;
        *p = (void *)h;
        return 1;
    }

} // extern "C"

// 内存证书生成
inline void generate_in_memory_cert(SSL_CTX *ctx)
{
    EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048);
    X509 *x509 = X509_new();
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_get_notBefore(x509), 0);
    X509_gmtime_adj(X509_get_notAfter(x509), 31536000L);
    X509_set_pubkey(x509, pkey);
    X509_NAME *name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)"LocalChat", -1, -1, 0);
    X509_set_issuer_name(x509, name);
    X509_sign(x509, pkey, EVP_sha256());
    SSL_CTX_use_certificate(ctx, x509);
    SSL_CTX_use_PrivateKey(ctx, pkey);
    X509_free(x509);
    EVP_PKEY_free(pkey);
}

#endif // CUSTOM_CRYPTO_HPP