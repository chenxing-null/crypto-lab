/*
 * prov_des_common.hpp -- 把实验二的 DES-CBC 实现包装成 OpenSSL 3.x provider
 *
 * 设计：
 *   - 只复用各类的 encryptBlock(uint64_t)，CBC 链式与 PKCS#7 填充在包装层完成；
 *   - 支持 EVP_CIPHER_CTX_set_padding()（通过 OSSL_CIPHER_PARAM_PADDING）；
 *   - 仅实现加密方向（原实现的类只提供 encryptBlock）。
 *
 * 需要定义：
 *   IMPL_CLASS   算法类名（构造函数接受 uint64_t key，公开 encryptBlock）
 *   CIPHER_NAME  暴露给 EVP 的算法名
 */
#ifndef PROV_DES_COMMON_HPP
#define PROV_DES_COMMON_HPP

#include <cstring>
#include <cstdint>
#include <cstddef>
#include <new>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>
#ifdef PROV_TRACE
# include <cstdio>
#endif

#ifndef IMPL_CLASS
# error "IMPL_CLASS must be defined"
#endif
#ifndef CIPHER_NAME
# error "CIPHER_NAME must be defined"
#endif

#define PROV_VERSION "1.0"

/* 原实现的置换/T 表在 main() 中初始化；provider 不跑 main，这里补一次 */
#ifndef IMPL_INIT
# define IMPL_INIT() do { } while (0)
#endif

static void prov_ensure_impl_init(void)
{
    static bool done = false;
    if (!done) {
        IMPL_INIT();
        done = true;
    }
}

static inline uint64_t load_be64(const unsigned char *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

static inline void store_be64(unsigned char *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (unsigned char)(v & 0xFF);
        v >>= 8;
    }
}

struct DesCtx {
    unsigned char key[8];
    unsigned char iv[8];
    unsigned char buf[8];
    size_t        buflen;
    int           pad;        /* 1 = PKCS#7 (default) */
    int           have_key;
    int           have_iv;
    IMPL_CLASS   *impl;
};

/* ---------------- cipher methods ---------------- */

static void *des_newctx(void *provctx)
{
    (void)provctx;
    prov_ensure_impl_init();
    DesCtx *c = new (std::nothrow) DesCtx();
    if (c != NULL) {
        c->buflen = 0;
        c->pad = 1;
    }
    return c;
}

static void des_freectx(void *vctx)
{
    DesCtx *c = (DesCtx *)vctx;
    if (c == NULL)
        return;
    delete c->impl;
    delete c;
}

static void *des_dupctx(void *vctx)
{
    DesCtx *src = (DesCtx *)vctx;
    DesCtx *dst = new (std::nothrow) DesCtx();
    if (dst == NULL)
        return NULL;
    *dst = *src;
    dst->impl = NULL;
    if (src->have_key)
        dst->impl = new (std::nothrow) IMPL_CLASS(load_be64(dst->key));
    return dst;
}

static int des_init(void *vctx, const unsigned char *key, size_t keylen,
                    const unsigned char *iv, size_t ivlen,
                    const OSSL_PARAM params[])
{
    DesCtx *c = (DesCtx *)vctx;

    (void)params;
    prov_ensure_impl_init();
    if (c == NULL)
        return 0;
    if (key != NULL && keylen != 8)
        return 0;
    if (iv != NULL && ivlen != 8)
        return 0;

    if (key != NULL) {
        memcpy(c->key, key, 8);
        c->have_key = 1;
    }
    if (iv != NULL) {
        memcpy(c->iv, iv, 8);
        c->have_iv = 1;
    }
    c->buflen = 0;

    delete c->impl;
    c->impl = NULL;
    if (c->have_key)
        c->impl = new (std::nothrow) IMPL_CLASS(load_be64(c->key));
    /* key may be NULL during the first EVP_CipherInit_ex() call */
    return 1;
}

static int des_encrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                            const unsigned char *iv, size_t ivlen,
                            const OSSL_PARAM params[])
{
    return des_init(vctx, key, keylen, iv, ivlen, params);
}

static int des_decrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                            const unsigned char *iv, size_t ivlen,
                            const OSSL_PARAM params[])
{
    (void)vctx; (void)key; (void)keylen; (void)iv; (void)ivlen; (void)params;
    return 0;   /* this wrapper only implements encryption */
}

/* one CBC block: c = E(p XOR iv), iv = c */
static void des_one_block(DesCtx *c, const unsigned char *in, unsigned char *out)
{
    uint64_t b = load_be64(in) ^ load_be64(c->iv);
    uint64_t e = c->impl->encryptBlock(b);
    store_be64(out, e);
    store_be64(c->iv, e);
}

static int des_update(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    DesCtx *c = (DesCtx *)vctx;
    size_t produced = 0;

    if (c == NULL || outl == NULL || c->impl == NULL)
        return 0;

    /* finish a previously buffered partial block */
    while (c->buflen > 0 && inl > 0) {
        if (c->buflen >= sizeof(c->buf))
            return 0;
        c->buf[c->buflen++] = *in++;
        inl--;
        if (c->buflen == 8) {
            if (produced + 8 > outsize)
                return 0;
            des_one_block(c, c->buf, out + produced);
            produced += 8;
            c->buflen = 0;
        }
    }
    while (inl >= 8) {
        if (produced + 8 > outsize)
            return 0;
        des_one_block(c, in, out + produced);
        in += 8;
        inl -= 8;
        produced += 8;
    }
    while (inl > 0) {
        if (c->buflen >= sizeof(c->buf))
            return 0;
        c->buf[c->buflen++] = *in++;
        inl--;
    }

    *outl = produced;
    return 1;
}

static int des_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    DesCtx *c = (DesCtx *)vctx;

    if (c == NULL || outl == NULL || c->impl == NULL)
        return 0;

    if (c->pad) {
        unsigned char n = (unsigned char)(8 - c->buflen);
        if (c->buflen == 0)
            n = 8;
        memset(c->buf + c->buflen, n, n);
        if (outsize < 8)
            return 0;
        des_one_block(c, c->buf, out);
        c->buflen = 0;
        *outl = 8;
        return 1;
    }

    if (c->buflen != 0)
        return 0;          /* no padding but data not block aligned */
    *outl = 0;
    return 1;
}

static int des_cipher(void *vctx, unsigned char *out, size_t *outl,
                      size_t outsize, const unsigned char *in, size_t inl)
{
    if (!des_encrypt_init(vctx, NULL, 0, NULL, 0, NULL))
        return 0;
    return des_update(vctx, out, outl, outsize, in, inl);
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

static const OSSL_PARAM des_gettable_params_list[] = {
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *des_gettable_params(void *provctx)
{
    (void)provctx;
    return des_gettable_params_list;
}

static int des_get_params(OSSL_PARAM params[])
{
#ifdef PROV_TRACE
    {
        const OSSL_PARAM *q;
        fprintf(stderr, "[get_params]");
        for (q = params; q->key != NULL; q++)
            fprintf(stderr, " %s(type=%u,size=%zu)", q->key, q->data_type, q->data_size);
        fprintf(stderr, "\n");
    }
#endif
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN), 8)) {
#ifdef PROV_TRACE
        fprintf(stderr, "[get_params] set keylen FAILED\n");
#endif
        return 0;
    }
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN), 8))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE), 8))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE),
                      EVP_CIPH_CBC_MODE))
        return 0;
    return 1;
}

static const OSSL_PARAM des_gettable_ctx_params_list[] = {
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *des_gettable_ctx_params(void *vctx, void *provctx)
{
    (void)vctx; (void)provctx;
    return des_gettable_ctx_params_list;
}

static int des_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
#ifdef PROV_TRACE
    {
        const OSSL_PARAM *q;
        fprintf(stderr, "[get_ctx_params]");
        for (q = params; q->key != NULL; q++)
            fprintf(stderr, " %s(type=%u,size=%zu)", q->key, q->data_type, q->data_size);
        fprintf(stderr, "\n");
    }
#endif
    DesCtx *c = (DesCtx *)vctx;
    OSSL_PARAM *p;

    if (c == NULL)
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_PADDING);
    if (p != NULL && !set_num_flex(p, c->pad))
        return 0;
#ifdef PROV_TRACE
    fprintf(stderr, "[get_ctx_params] rc=1\n");
#endif
    return 1;
}

static int des_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    DesCtx *c = (DesCtx *)vctx;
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

static const OSSL_PARAM *des_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, NULL),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return settable;
}

static const OSSL_DISPATCH des_cipher_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (void (*)(void))des_newctx },
    { OSSL_FUNC_CIPHER_FREECTX,             (void (*)(void))des_freectx },
    { OSSL_FUNC_CIPHER_DUPCTX,              (void (*)(void))des_dupctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (void (*)(void))des_encrypt_init },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (void (*)(void))des_decrypt_init },
    { OSSL_FUNC_CIPHER_UPDATE,              (void (*)(void))des_update },
    { OSSL_FUNC_CIPHER_FINAL,               (void (*)(void))des_final },
    { OSSL_FUNC_CIPHER_CIPHER,              (void (*)(void))des_cipher },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (void (*)(void))des_get_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (void (*)(void))des_gettable_params },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (void (*)(void))des_get_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (void (*)(void))des_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (void (*)(void))des_set_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))des_settable_ctx_params },
    OSSL_DISPATCH_END
};

/* ---------------- provider ---------------- */

static const OSSL_ALGORITHM des_ciphers[] = {
    { CIPHER_NAME, "", des_cipher_functions, "DES-CBC (experiment 2 variant)" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *des_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    return operation_id == OSSL_OP_CIPHER ? des_ciphers : NULL;
}

static void des_teardown(void *provctx)
{
    (void)provctx;
}

static int set_utf8_either(OSSL_PARAM *p, const char *val)
{
    if (p->data_type == OSSL_PARAM_UTF8_PTR)
        return OSSL_PARAM_set_utf8_ptr(p, val);
    return OSSL_PARAM_set_utf8_string(p, val);
}

static const OSSL_PARAM des_prov_gettable_list[] = {
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_NAME, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_VERSION, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *des_prov_gettable_params(void *provctx)
{
    (void)provctx;
    return des_prov_gettable_list;
}

static int des_prov_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !set_utf8_either(p, "Experiment 2 DES-CBC provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !set_utf8_either(p, PROV_VERSION))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !set_utf8_either(p, CIPHER_NAME))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_DISPATCH des_provider_functions[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN,        (void (*)(void))des_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))des_prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,      (void (*)(void))des_prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))des_query },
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
    *out = des_provider_functions;
    return 1;
}

#endif /* PROV_DES_COMMON_HPP */
