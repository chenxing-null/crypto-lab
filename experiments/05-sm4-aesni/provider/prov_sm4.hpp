/*
 * prov_sm4.hpp -- 把实验五的 SM4-ECB 实现包装成 OpenSSL 3.x provider
 *
 * 包装单元需定义 Impl 类：
 *   Impl(const unsigned char *key);
 *   void blocks(unsigned char *out, const unsigned char *in, size_t nblocks);
 *
 * ECB 无 IV，包装层负责分组缓冲、PKCS#7 填充与参数上报。
 */
#ifndef PROV_SM4_HPP
#define PROV_SM4_HPP

#include <cstring>
#include <cstdint>
#include <cstddef>
#include <new>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>

#ifndef CIPHER_NAME
# error "CIPHER_NAME must be defined"
#endif

#define BLK 16
#define KEY_LEN 16

struct Sm4Ctx {
    unsigned char key[KEY_LEN];
    unsigned char buf[BLK];
    size_t        buflen;
    int           pad;
    int           have_key;
};

static void *sm4_newctx(void *provctx)
{
    (void)provctx;
    Sm4Ctx *c = new (std::nothrow) Sm4Ctx();
    if (c != NULL) { c->buflen = 0; c->pad = 1; }
    return c;
}

static void sm4_freectx(void *vctx) { delete (Sm4Ctx *)vctx; }

static void *sm4_dupctx(void *vctx)
{
    Sm4Ctx *src = (Sm4Ctx *)vctx;
    Sm4Ctx *dst = new (std::nothrow) Sm4Ctx();
    if (dst != NULL) *dst = *src;
    return dst;
}

static int sm4_init(void *vctx, const unsigned char *key, size_t keylen,
                    const unsigned char *iv, size_t ivlen,
                    const OSSL_PARAM params[])
{
    Sm4Ctx *c = (Sm4Ctx *)vctx;
    (void)keylen; (void)iv; (void)ivlen; (void)params;
    if (c == NULL)
        return 0;
    if (key != NULL) {
        memcpy(c->key, key, KEY_LEN);
        c->have_key = 1;
    }
    c->buflen = 0;
    return 1;
}

static int sm4_encrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                            const unsigned char *iv, size_t ivlen,
                            const OSSL_PARAM params[])
{
    return sm4_init(vctx, key, keylen, iv, ivlen, params);
}

static int sm4_decrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                            const unsigned char *iv, size_t ivlen,
                            const OSSL_PARAM params[])
{
    (void)vctx; (void)key; (void)keylen; (void)iv; (void)ivlen; (void)params;
    return 0;   /* 只实现加密 */
}

static int sm4_update(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    Sm4Ctx *c = (Sm4Ctx *)vctx;
    size_t produced = 0, need, nb;

    if (c == NULL || outl == NULL || c->have_key == 0)
        return 0;

    if (c->buflen > 0) {
        need = BLK - c->buflen;
        if (inl < need) {
            memcpy(c->buf + c->buflen, in, inl);
            c->buflen += inl;
            *outl = 0;
            return 1;
        }
        memcpy(c->buf + c->buflen, in, need);
        in += need;
        inl -= need;
        if (produced + BLK > outsize)
            return 0;
        {
            Impl impl(c->key);
            impl.blocks(out, c->buf, 1);
        }
        produced += BLK;
        c->buflen = 0;
    }

    nb = inl / BLK;
    if (nb > 0) {
        if (produced + nb * BLK > outsize)
            return 0;
        {
            Impl impl(c->key);
            impl.blocks(out + produced, in, nb);
        }
        produced += nb * BLK;
        in += nb * BLK;
        inl -= nb * BLK;
    }

    if (inl > 0) {
        memcpy(c->buf, in, inl);
        c->buflen = inl;
    }

    *outl = produced;
    return 1;
}

static int sm4_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    Sm4Ctx *c = (Sm4Ctx *)vctx;
    unsigned char n;

    if (c == NULL || outl == NULL || c->have_key == 0)
        return 0;

    if (c->buflen == BLK) {
        if (outsize < BLK)
            return 0;
        {
            Impl impl(c->key);
            impl.blocks(out, c->buf, 1);
        }
        c->buflen = 0;
        *outl = BLK;
        return 1;
    }

    if (c->pad) {
        n = (unsigned char)(BLK - c->buflen);
        if (c->buflen == 0)
            n = BLK;
        memset(c->buf + c->buflen, n, n);
        if (outsize < BLK)
            return 0;
        {
            Impl impl(c->key);
            impl.blocks(out, c->buf, 1);
        }
        c->buflen = 0;
        *outl = BLK;
        return 1;
    }

    if (c->buflen != 0)
        return 0;
    *outl = 0;
    return 1;
}

static int sm4_cipher(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    Sm4Ctx *c = (Sm4Ctx *)vctx;
    size_t n = inl / BLK;

    if (inl % BLK != 0 || outsize < n * BLK)
        return 0;
    {
        Impl impl(c->key);
        impl.blocks(out, in, n);
    }
    *outl = n * BLK;
    return 1;
}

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

static const OSSL_PARAM *sm4_gettable_params(void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return list;
}

static int sm4_get_params(OSSL_PARAM params[])
{
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN), KEY_LEN))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN), 0))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE), BLK))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE), EVP_CIPH_ECB_MODE))
        return 0;
    return 1;
}

static const OSSL_PARAM *sm4_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static int sm4_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    Sm4Ctx *c = (Sm4Ctx *)vctx;
    OSSL_PARAM *p;
    if (c == NULL)
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL && !set_num_flex(p, c->pad))
        return 0;
    return 1;
}

static const OSSL_PARAM *sm4_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static int sm4_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    Sm4Ctx *c = (Sm4Ctx *)vctx;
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

static const OSSL_DISPATCH sm4_cipher_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (void (*)(void))sm4_newctx },
    { OSSL_FUNC_CIPHER_FREECTX,             (void (*)(void))sm4_freectx },
    { OSSL_FUNC_CIPHER_DUPCTX,              (void (*)(void))sm4_dupctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (void (*)(void))sm4_encrypt_init },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (void (*)(void))sm4_decrypt_init },
    { OSSL_FUNC_CIPHER_UPDATE,              (void (*)(void))sm4_update },
    { OSSL_FUNC_CIPHER_FINAL,               (void (*)(void))sm4_final },
    { OSSL_FUNC_CIPHER_CIPHER,              (void (*)(void))sm4_cipher },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (void (*)(void))sm4_get_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (void (*)(void))sm4_gettable_params },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (void (*)(void))sm4_get_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (void (*)(void))sm4_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (void (*)(void))sm4_set_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))sm4_settable_ctx_params },
    OSSL_DISPATCH_END
};

static const OSSL_ALGORITHM sm4_ciphers[] = {
    { CIPHER_NAME, "", sm4_cipher_functions, "experiment 5 SM4-ECB" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *sm4_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    return operation_id == OSSL_OP_CIPHER ? sm4_ciphers : NULL;
}

static void sm4_teardown(void *provctx) { (void)provctx; }

static int set_utf8_either(OSSL_PARAM *p, const char *val)
{
    if (p->data_type == OSSL_PARAM_UTF8_PTR)
        return OSSL_PARAM_set_utf8_ptr(p, val);
    return OSSL_PARAM_set_utf8_string(p, val);
}

static const OSSL_PARAM *sm4_prov_gettable_params(void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_NAME, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_VERSION, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
        OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return list;
}

static int sm4_prov_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    (void)provctx;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !set_utf8_either(p, "Experiment 5 SM4 provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !set_utf8_either(p, "1.0"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !set_utf8_either(p, CIPHER_NAME))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_DISPATCH sm4_provider_functions[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN,        (void (*)(void))sm4_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))sm4_prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,      (void (*)(void))sm4_prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))sm4_query },
    OSSL_DISPATCH_END
};

extern "C" __declspec(dllexport)
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx)
{
    (void)handle; (void)in;
    *provctx = NULL;
    *out = sm4_provider_functions;
    return 1;
}

#endif /* PROV_SM4_HPP */
