/*
 * prov_common.hpp -- 把实验一的 AES-128-CTR 实现包装成 OpenSSL 3.x provider 的公共层
 *
 * 设计原则：
 *   1) 不修改任何算法实现文件；通过 #include 直接复用其类。
 *   2) 每个 .dll 只装一个变体，避免同名类（AES128_CTR 在两个文件里重名）冲突。
 *   3) 对外暴露标准 CTR 语义：blocksize=1、ivlen=16、keylen=16、mode=CTR，
 *      因此可被 `openssl speed -evp <名字>`、EVP 高层接口直接使用。
 *
 * 需要在使用前定义：
 *   IMPL_CLASS      算法类名
 *   CIPHER_NAME     暴露给 EVP 的算法名（如 "AES-128-CTR-NI"）
 *   IMPL_STATELESS  1 = 该实现的 ProcessCTR 不回写计数器（需包装层重建对象）
 *                   0 = 该实现的 ProcessCTR 内部推进计数器（可直接复用）
 */
#ifndef PROV_COMMON_HPP
#define PROV_COMMON_HPP

#include <cstring>
#include <cstdint>
#include <cstddef>
#include <new>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>
#ifdef _OPENMP
# include <omp.h>
#endif

#ifndef IMPL_CLASS
# error "IMPL_CLASS must be defined before including prov_common.hpp"
#endif
#ifndef CIPHER_NAME
# error "CIPHER_NAME must be defined before including prov_common.hpp"
#endif
#ifndef IMPL_STATELESS
# define IMPL_STATELESS 0
#endif

#define PROV_VERSION "1.0"

#ifdef PROV_TRACE
# include <cstdio>
# define TRACE(...) do { std::fprintf(stderr, __VA_ARGS__); std::fflush(stderr); } while (0)
#else
# define TRACE(...) do { } while (0)
#endif

/* ------------------------------------------------------------------ */
/* 上下文                                                              */
/* ------------------------------------------------------------------ */
struct ProvCtx {
    unsigned char key[16];
    unsigned char ctr[16];      /* 与实现内部计数器同步，供 dupctx 使用 */
    int           have_key;
    int           have_iv;

    unsigned char ks[16];       /* 不足 16 字节时缓存的密钥流 */
    size_t        ks_off;
    size_t        ks_avail;

#if !IMPL_STATELESS
    IMPL_CLASS   *impl;
#endif
};

/* 128-bit big-endian 计数器加 n（n 为块数） */
static void ctr_add_blocks(unsigned char ctr[16], uint64_t blocks)
{
    for (uint64_t k = 0; k < blocks; k++) {
        for (int i = 15; i >= 0; i--) {
            if (++ctr[i] != 0)
                break;
        }
    }
}

/* 处理 len 字节，len 必须是 16 的整数倍 */
static void impl_process(ProvCtx *c, const unsigned char *in,
                         unsigned char *out, size_t len)
{
    if (len == 0)
        return;
#if IMPL_STATELESS
    /* 该实现不改内部计数器：用"当前计数器"重新构造一个对象再算 */
    {
        IMPL_CLASS obj(c->key, c->ctr);
        obj.ProcessCTR(in, out, len);
    }
    ctr_add_blocks(c->ctr, (uint64_t)(len / 16));
#else
    c->impl->ProcessCTR(in, out, len);
    ctr_add_blocks(c->ctr, (uint64_t)(len / 16));
#endif
}

/* ------------------------------------------------------------------ */
/* cipher 方法表                                                       */
/* ------------------------------------------------------------------ */
static void *prov_newctx(void *provctx)
{
    (void)provctx;
    ProvCtx *c = new (std::nothrow) ProvCtx();
    TRACE("[prov] newctx -> %p\n", (void *)c);
    return c;
}

static void prov_freectx(void *vctx)
{
    ProvCtx *c = (ProvCtx *)vctx;
    TRACE("[prov] freectx %p\n", (void *)c);
    if (c == NULL)
        return;
#if !IMPL_STATELESS
    delete c->impl;
#endif
    delete c;
}

static void *prov_dupctx(void *vctx)
{
    ProvCtx *src = (ProvCtx *)vctx;
    ProvCtx *dst = new (std::nothrow) ProvCtx();
    if (dst == NULL)
        return NULL;
    *dst = *src;
#if !IMPL_STATELESS
    dst->impl = NULL;
    if (src->have_key && src->have_iv)
        dst->impl = new (std::nothrow) IMPL_CLASS(dst->key, dst->ctr);
#endif
    return dst;
}

static int prov_init(void *vctx, const unsigned char *key, size_t keylen,
                     const unsigned char *iv, size_t ivlen,
                     const OSSL_PARAM params[])
{
    ProvCtx *c = (ProvCtx *)vctx;

    (void)params;
        if (key != NULL && keylen != 16)
        return 0;
    if (iv != NULL && ivlen != 16)
        return 0;
    TRACE("[prov] init ctx=%p key=%p iv=%p\n", (void *)c, (const void *)key, (const void *)iv);
    if (c == NULL)
        return 0;

    if (key != NULL) {
        memcpy(c->key, key, 16);
        c->have_key = 1;
    }
    if (iv != NULL) {
        memcpy(c->ctr, iv, 16);
        c->have_iv = 1;
    }
    c->ks_off = 0;
    c->ks_avail = 0;

#if !IMPL_STATELESS
    /* 用 (key, 当前计数器) 重建实现对象 */
    delete c->impl;
    c->impl = NULL;
    if (c->have_key && c->have_iv)
        c->impl = new (std::nothrow) IMPL_CLASS(c->key, c->ctr);
#endif
    return 1;
}

static int prov_encrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                             const unsigned char *iv, size_t ivlen,
                             const OSSL_PARAM params[])
{
    return prov_init(vctx, key, keylen, iv, ivlen, params);
}

static int prov_decrypt_init(void *vctx, const unsigned char *key, size_t keylen,
                             const unsigned char *iv, size_t ivlen,
                             const OSSL_PARAM params[])
{
    return prov_init(vctx, key, keylen, iv, ivlen, params);
}

/*
 * 流式更新：任意切分都正确。
 *   整块部分直接交给实现；末尾不足 16 字节时，先额外生成一个密钥流块缓存起来，
 *   后续调用继续消费缓存（CTR 的密钥流跨调用连续）。
 */
static int prov_update(void *vctx, unsigned char *out, size_t *outl,
                       size_t outsize, const unsigned char *in, size_t inl)
{
    ProvCtx *c = (ProvCtx *)vctx;
    size_t done = 0;

    TRACE("[prov] update ctx=%p inl=%zu\n", (void *)c, inl);
#ifdef _OPENMP
    {
        static int once = 0;
        if (!once) { once = 1; TRACE("[prov] omp_get_max_threads=%d\n", omp_get_max_threads()); }
    }
#endif
    if (c == NULL || outl == NULL)
        return 0;
    if (outsize < inl)
        return 0;
    if (!c->have_key || !c->have_iv)
        return 0;

    while (done < inl) {
        if (c->ks_avail > 0) {
            size_t n = inl - done;
            size_t i;
            if (n > c->ks_avail)
                n = c->ks_avail;
            for (i = 0; i < n; i++)
                out[done + i] = in[done + i] ^ c->ks[c->ks_off + i];
            c->ks_off += n;
            c->ks_avail -= n;
            done += n;
            continue;
        }

        if (inl - done >= 16) {
            size_t blocks = (inl - done) / 16;
            impl_process(c, in + done, out + done, blocks * 16);
            done += blocks * 16;
        } else {
            /* 剩余 1..15 字节：生成一个完整密钥流块，消费其中需要的部分 */
            unsigned char zeros[16] = { 0 };
            impl_process(c, zeros, c->ks, 16);
            c->ks_off = 0;
            c->ks_avail = 16;
        }
    }

    *outl = inl;
    return 1;
}

static int prov_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    (void)vctx;
    (void)out;
    (void)outsize;
    if (outl != NULL)
        *outl = 0;
    return 1;
}

static int prov_cipher(void *vctx, unsigned char *out, size_t *outl,
                       size_t outsize, const unsigned char *in, size_t inl)
{
    if (!prov_encrypt_init(vctx, NULL, 0, NULL, 0, NULL))
        return 0;
    return prov_update(vctx, out, outl, outsize, in, inl);
}

/* ------------------------------------------------------------------ */
/* 参数                                                                */
/* ------------------------------------------------------------------ */
/* 兼容调用方使用 int 或 size_t 两种数据类型 */
static int prov_param_set_num(OSSL_PARAM *p, long v)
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

static const OSSL_PARAM prov_gettable_params_list[] = {
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *prov_gettable_params(void *provctx)
{
    (void)provctx;
    return prov_gettable_params_list;
}

static int prov_get_params(OSSL_PARAM params[])
{
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN), 16))
        return 0;
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN), 16))
        return 0;
    /* 以字节流方式工作（与 OpenSSL 的 CTR 一致），blocksize = 1 */
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE), 1))
        return 0;
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE),
                            EVP_CIPH_CTR_MODE))
        return 0;
    return 1;
}

static const OSSL_PARAM prov_gettable_ctx_params_list[] = {
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_KEYLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_IVLEN, NULL),
    OSSL_PARAM_int(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
    OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
    OSSL_PARAM_END
};

static int prov_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    (void)vctx;
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN), 16))
        return 0;
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN), 16))
        return 0;
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE), 1))
        return 0;
    if (!prov_param_set_num(OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE),
                            EVP_CIPH_CTR_MODE))
        return 0;
    return 1;
}

static const OSSL_PARAM *prov_gettable_ctx_params(void *vctx, void *provctx)
{
    (void)vctx;
    (void)provctx;
    return prov_gettable_ctx_params_list;
}

static int prov_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    (void)vctx;
    (void)params;
    return 1;
}

static const OSSL_PARAM *prov_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM empty[] = { OSSL_PARAM_END };
    (void)vctx;
    (void)provctx;
    return empty;
}
static const OSSL_DISPATCH prov_cipher_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX,              (void (*)(void))prov_newctx },
    { OSSL_FUNC_CIPHER_FREECTX,             (void (*)(void))prov_freectx },
    { OSSL_FUNC_CIPHER_DUPCTX,              (void (*)(void))prov_dupctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT,        (void (*)(void))prov_encrypt_init },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT,        (void (*)(void))prov_decrypt_init },
    { OSSL_FUNC_CIPHER_UPDATE,              (void (*)(void))prov_update },
    { OSSL_FUNC_CIPHER_FINAL,               (void (*)(void))prov_final },
    { OSSL_FUNC_CIPHER_CIPHER,              (void (*)(void))prov_cipher },
    { OSSL_FUNC_CIPHER_GET_PARAMS,          (void (*)(void))prov_get_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS,     (void (*)(void))prov_gettable_params },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS,      (void (*)(void))prov_get_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (void (*)(void))prov_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS,      (void (*)(void))prov_set_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))prov_settable_ctx_params },
    OSSL_DISPATCH_END
};

/* ------------------------------------------------------------------ */
/* provider 本体                                                       */
/* ------------------------------------------------------------------ */
static const OSSL_ALGORITHM prov_ciphers[] = {
    { CIPHER_NAME, "", prov_cipher_functions, "AES-128-CTR (experiment 1 variant)" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *prov_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    if (operation_id == OSSL_OP_CIPHER)
        return prov_ciphers;
    return NULL;
}

static void prov_teardown(void *provctx)
{
    (void)provctx;
}

/* 同时兼容 UTF8_STRING 与 UTF8_PTR（openssl 命令行用的是指针型） */
static int set_utf8_either(OSSL_PARAM *p, const char *val)
{
    if (p->data_type == OSSL_PARAM_UTF8_PTR)
        return OSSL_PARAM_set_utf8_ptr(p, val);
    return OSSL_PARAM_set_utf8_string(p, val);
}

static const OSSL_PARAM prov_gettable_prov_params_list[] = {
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_NAME, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_VERSION, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
    OSSL_PARAM_END
};

static const OSSL_PARAM *prov_gettable_prov_params(void *provctx)
{
    (void)provctx;
    return prov_gettable_prov_params_list;
}

static int prov_get_prov_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    (void)provctx;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !set_utf8_either(p, "Experiment 1 AES-128-CTR provider"))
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

static const OSSL_DISPATCH prov_provider_functions[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN,          (void (*)(void))prov_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,   (void (*)(void))prov_gettable_prov_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,        (void (*)(void))prov_get_prov_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION,   (void (*)(void))prov_query },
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
    *out = prov_provider_functions;
    return 1;
}

#endif /* PROV_COMMON_HPP */
