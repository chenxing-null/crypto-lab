/*
 * prov_ecb_common.hpp -- 把实验三的比特切片 AES-128-ECB 包装成 OpenSSL 3.x provider
 *
 * 复用 LargeFileAESEncryptor::encrypt_ecb_large()：CBC 无、ECB 各分组独立，
 * 包装层只负责分组缓冲、PKCS#7 填充与参数上报。
 *
 * 仅实现加密方向（比特切片实现只提供加密）。
 */
#ifndef PROV_ECB_COMMON_HPP
#define PROV_ECB_COMMON_HPP

#include <cstring>
#include <cstdint>
#include <cstddef>
#include <new>
#include <vector>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>

#include "large_file_aes_encryptor.h"

#define PROV_VERSION "1.0"
#define AES_BLOCK 16
#define KEY_LEN 16

struct EcbCtx {
    unsigned char key[KEY_LEN];
    unsigned char buf[AES_BLOCK];
    size_t        buflen;
    int           pad;        /* 1 = PKCS#7 (default) */
    int           have_key;
};

/* encrypt n blocks (n <= 64 per batch is handled inside) */
static int ecb_encrypt_blocks(const EcbCtx *c, const unsigned char *in,
                              size_t nblocks, unsigned char *out)
{
    std::vector<u8> input(in, in + nblocks * AES_BLOCK);
    std::vector<u8> output;
    std::array<u8, 16> key;

    memcpy(key.data(), c->key, KEY_LEN);
    if (!LargeFileAESEncryptor::encrypt_ecb_large(input, key, output))
        return 0;
    if (output.size() != nblocks * AES_BLOCK)
        return 0;
    memcpy(out, output.data(), output.size());
    return 1;
}

/* ---------------- cipher methods ---------------- */

static void *ecb_newctx(void *provctx)
{
    (void)provctx;
    EcbCtx *c = new (std::nothrow) EcbCtx();
    if (c != NULL) {
        c->buflen = 0;
        c->pad = 1;
    }
    return c;
}

static void ecb_freectx(void *vctx)
{
    delete (EcbCtx *)vctx;
}

static void *ecb_dupctx(void *vctx)
{
    EcbCtx *src = (EcbCtx *)vctx;
    EcbCtx *dst = new (std::nothrow) EcbCtx();
    if (dst != NULL)
        *dst = *src;
    return dst;
}

static int ecb_init(void *vctx, const unsigned char *key, size_t keylen,
                    const unsigned char *iv, size_t ivlen,
                    const OSSL_PARAM params[])
{
    EcbCtx *c = (EcbCtx *)vctx;

    (void)params;
    (void)iv;
    if (c == NULL)
        return 0;
    /* EVP may pass an unreliable keylen here (OpenSSL 3.4.1 provider quirk);
       the key pointer itself is valid, and AES-128 is fixed at 16 bytes. */
    (void)keylen;
    (void)ivlen;

    if (key != NULL) {
        memcpy(c->key, key, KEY_LEN);
        c->have_key = 1;
    }
    c->buflen = 0;
    return 1;
}

static int ecb_encrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                            const unsigned char *iv, size_t ivlen,
                            const OSSL_PARAM params[])
{
    return ecb_init(vctx, key, keylen, iv, ivlen, params);
}

static int ecb_decrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                            const unsigned char *iv, size_t ivlen,
                            const OSSL_PARAM params[])
{
    (void)vctx; (void)key; (void)keylen; (void)iv; (void)ivlen; (void)params;
    return 0;   /* this wrapper only implements encryption */
}

static int ecb_update(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    EcbCtx *c = (EcbCtx *)vctx;
    size_t produced = 0, need, nb;

    if (c == NULL || outl == NULL)
        return 0;

    /* 1) complete a buffered partial block if the new input can fill it */
    if (c->buflen > 0) {
        need = AES_BLOCK - c->buflen;
        if (inl < need) {
            memcpy(c->buf + c->buflen, in, inl);
            c->buflen += inl;
            *outl = 0;
            return 1;
        }
        memcpy(c->buf + c->buflen, in, need);
        in += need;
        inl -= need;
        if (produced + AES_BLOCK > outsize)
            return 0;
        if (!ecb_encrypt_blocks(c, c->buf, 1, out))
            return 0;
        produced += AES_BLOCK;
        c->buflen = 0;
    }

    /* 2) whole blocks */
    nb = inl / AES_BLOCK;
    if (nb > 0) {
        if (produced + nb * AES_BLOCK > outsize)
            return 0;
        if (!ecb_encrypt_blocks(c, in, nb, out + produced))
            return 0;
        produced += nb * AES_BLOCK;
        in += nb * AES_BLOCK;
        inl -= nb * AES_BLOCK;
    }

    /* 3) leftover */
    if (inl > 0) {
        memcpy(c->buf, in, inl);
        c->buflen = inl;
    }

    *outl = produced;
    return 1;
}

static int ecb_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    EcbCtx *c = (EcbCtx *)vctx;
    unsigned char n;

    if (c == NULL || outl == NULL || c->have_key == 0)
        return 0;

    if (c->buflen == AES_BLOCK) {
        /* defensive: a full pending block should have been flushed already */
        if (outsize < AES_BLOCK)
            return 0;
        if (!ecb_encrypt_blocks(c, c->buf, 1, out))
            return 0;
        c->buflen = 0;
        *outl = AES_BLOCK;
        return 1;
    }

    if (c->pad) {
        n = (unsigned char)(AES_BLOCK - c->buflen);
        if (c->buflen == 0)
            n = AES_BLOCK;
        memset(c->buf + c->buflen, n, n);
        if (outsize < AES_BLOCK)
            return 0;
        if (!ecb_encrypt_blocks(c, c->buf, 1, out))
            return 0;
        c->buflen = 0;
        *outl = AES_BLOCK;
        return 1;
    }

    if (c->buflen != 0)
        return 0;
    *outl = 0;
    return 1;
}
/* one-shot path: not used by speed, but required by the dispatch table */
static int ecb_cipher(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    EcbCtx *c = (EcbCtx *)vctx;
    size_t n = inl / AES_BLOCK;

    if (inl % AES_BLOCK != 0 || outsize < n * AES_BLOCK)
        return 0;
    if (!ecb_encrypt_blocks(c, in, n, out))
        return 0;
    *outl = n * AES_BLOCK;
    return 1;
}

/* ---------------- parameters ---------------- */

static int set_num_flex(OSSL_PARAM *p, long v)
{
    if (p == NULL)
        return 1;
    switch (p->data_type) {
    case OSSL_PARAM_INTEGER:
        return OSSL_PARAM_set_int(p, (int)v);
    case OSSL_PARAM_UNSIGNED_INTEGER:
        if (p->data_size >= sizeof(size_t))
            return OSSL_PARAM_set_size_t(p, (size_t)v);
        return OSSL_PARAM_set_uint(p, (unsigned int)v);
    default:
        return 0;
    }
}

static const OSSL_PARAM ecb_gettable_params_list[] = {
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *ecb_gettable_params(void *provctx)
{
    (void)provctx;
    return ecb_gettable_params_list;
}

static int ecb_get_params(OSSL_PARAM params[])
{
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN), KEY_LEN))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN), 0))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE), AES_BLOCK))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE),
                      EVP_CIPH_ECB_MODE))
        return 0;
    return 1;
}

static const OSSL_PARAM *ecb_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static int ecb_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    EcbCtx *c = (EcbCtx *)vctx;
    OSSL_PARAM *p;

    if (c == NULL)
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL && !set_num_flex(p, c->pad))
        return 0;
    return 1;
}

static const OSSL_PARAM *ecb_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static int ecb_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    EcbCtx *c = (EcbCtx *)vctx;
    const OSSL_PARAM *p;

    if (c == NULL)
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL) {
        unsigned int pad = 0;
        if (OSSL_PARAM_get_uint(p, &pad) != 1) {
            int ipad = 0;
            if (OSSL_PARAM_get_int(p, &ipad) != 1)
                return 0;
            pad = (unsigned int)ipad;
        }
        c->pad = pad ? 1 : 0;
    }
    return 1;
}

static const OSSL_DISPATCH ecb_cipher_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (void (*)(void))ecb_newctx },
    { OSSL_FUNC_CIPHER_FREECTX,             (void (*)(void))ecb_freectx },
    { OSSL_FUNC_CIPHER_DUPCTX,              (void (*)(void))ecb_dupctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (void (*)(void))ecb_encrypt_init },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (void (*)(void))ecb_decrypt_init },
    { OSSL_FUNC_CIPHER_UPDATE,              (void (*)(void))ecb_update },
    { OSSL_FUNC_CIPHER_FINAL,               (void (*)(void))ecb_final },
    { OSSL_FUNC_CIPHER_CIPHER,              (void (*)(void))ecb_cipher },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (void (*)(void))ecb_get_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (void (*)(void))ecb_gettable_params },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (void (*)(void))ecb_get_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (void (*)(void))ecb_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (void (*)(void))ecb_set_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))ecb_settable_ctx_params },
    OSSL_DISPATCH_END
};

/* ---------------- provider ---------------- */

static const OSSL_ALGORITHM ecb_ciphers[] = {
    { "AES-128-ECB-BIT", "", ecb_cipher_functions, "bit-sliced AES-128-ECB" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *ecb_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    return operation_id == OSSL_OP_CIPHER ? ecb_ciphers : NULL;
}

static void ecb_teardown(void *provctx)
{
    (void)provctx;
}

static int set_utf8_either(OSSL_PARAM *p, const char *val)
{
    if (p->data_type == OSSL_PARAM_UTF8_PTR)
        return OSSL_PARAM_set_utf8_ptr(p, val);
    return OSSL_PARAM_set_utf8_string(p, val);
}

static const OSSL_PARAM ecb_prov_gettable_list[] = {
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_NAME, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_VERSION, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *ecb_prov_gettable_params(void *provctx)
{
    (void)provctx;
    return ecb_prov_gettable_list;
}

static int ecb_prov_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !set_utf8_either(p, "Experiment 3 AES-128-ECB bit-sliced provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !set_utf8_either(p, PROV_VERSION))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !set_utf8_either(p, "AES-128-ECB-BIT"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_DISPATCH ecb_provider_functions[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN,        (void (*)(void))ecb_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))ecb_prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,      (void (*)(void))ecb_prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))ecb_query },
    OSSL_DISPATCH_END
};

extern "C" __declspec(dllexport)
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx)
{
    (void)handle;
    (void)in;
    *provctx = NULL;
    *out = ecb_provider_functions;
    return 1;
}

#endif /* PROV_ECB_COMMON_HPP */
