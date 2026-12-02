/*
 * prov_sha256.hpp -- 把实验七的 SHA-256 实现包装成 OpenSSL 3.x provider（digest 类型）
 *
 * 包装单元需定义：
 *   IMPL_INIT(SHA256_CTX*)
 *   IMPL_UPDATE(SHA256_CTX*, const void*, size_t)
 *   IMPL_FINAL(unsigned char*, SHA256_CTX*)
 */
#ifndef PROV_SHA256_HPP
#define PROV_SHA256_HPP

#include <cstring>
#include <cstddef>
#include <cstdlib>
#include <new>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>

#ifndef CIPHER_NAME
# error "CIPHER_NAME must be defined"
#endif

#ifndef IMPL_INIT
# define IMPL_INIT(c) SHA256_Init(c)
#endif
#ifndef IMPL_UPDATE
# define IMPL_UPDATE(c, d, n) SHA256_Update(c, d, n)
#endif
#ifndef IMPL_FINAL
# define IMPL_FINAL(md, c) SHA256_Final(md, c)
#endif

static void *sha_newctx(void *provctx)
{
    (void)provctx;
    return calloc(1, sizeof(SHA256_CTX));
}

static void sha_freectx(void *vctx) { free(vctx); }

static void *sha_dupctx(void *vctx)
{
    SHA256_CTX *src = (SHA256_CTX *)vctx;
    SHA256_CTX *dst = (SHA256_CTX *)malloc(sizeof(SHA256_CTX));
    if (dst != NULL)
        memcpy(dst, src, sizeof(SHA256_CTX));
    return dst;
}

static int sha_init(void *vctx, const OSSL_PARAM params[])
{
    (void)params;
    if (vctx == NULL)
        return 0;
    IMPL_INIT((SHA256_CTX *)vctx);
    return 1;
}

static int sha_update(void *vctx, const unsigned char *in, size_t inl)
{
    if (vctx == NULL || (in == NULL && inl != 0))
        return 0;
    IMPL_UPDATE((SHA256_CTX *)vctx, in, inl);
    return 1;
}

static int sha_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    if (vctx == NULL || out == NULL || outl == NULL || outsize < 32)
        return 0;
    IMPL_FINAL(out, (SHA256_CTX *)vctx);
    *outl = 32;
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

static const OSSL_PARAM *sha_gettable_params(void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_uint(OSSL_DIGEST_PARAM_XOF, NULL),
        OSSL_PARAM_END
    };
    (void)provctx;
    return list;
}

static int sha_get_params(OSSL_PARAM params[])
{
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE), 64))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE), 32))
        return 0;
    if (!set_num_flex(OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_XOF), 0))
        return 0;
    return 1;
}

static const OSSL_DISPATCH sha_functions[] = {
    { OSSL_FUNC_DIGEST_NEWCTX,        (void (*)(void))sha_newctx },
    { OSSL_FUNC_DIGEST_FREECTX,       (void (*)(void))sha_freectx },
    { OSSL_FUNC_DIGEST_DUPCTX,        (void (*)(void))sha_dupctx },
    { OSSL_FUNC_DIGEST_INIT,          (void (*)(void))sha_init },
    { OSSL_FUNC_DIGEST_UPDATE,        (void (*)(void))sha_update },
    { OSSL_FUNC_DIGEST_FINAL,         (void (*)(void))sha_final },
    { OSSL_FUNC_DIGEST_GET_PARAMS,    (void (*)(void))sha_get_params },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS,(void (*)(void))sha_gettable_params },
    OSSL_DISPATCH_END
};

static const OSSL_ALGORITHM sha_digests[] = {
    { CIPHER_NAME, "", sha_functions, "experiment 7 SHA-256" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *sha_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    return operation_id == OSSL_OP_DIGEST ? sha_digests : NULL;
}

static void sha_teardown(void *provctx) { (void)provctx; }

static int set_utf8_either(OSSL_PARAM *p, const char *val)
{
    if (p->data_type == OSSL_PARAM_UTF8_PTR)
        return OSSL_PARAM_set_utf8_ptr(p, val);
    return OSSL_PARAM_set_utf8_string(p, val);
}

static const OSSL_PARAM *sha_prov_gettable_params(void *provctx)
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

static int sha_prov_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    (void)provctx;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !set_utf8_either(p, "Experiment 7 SHA-256 provider"))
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

static const OSSL_DISPATCH sha_provider_functions[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN,        (void (*)(void))sha_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))sha_prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,      (void (*)(void))sha_prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))sha_query },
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
    *out = sha_provider_functions;
    return 1;
}

#endif /* PROV_SHA256_HPP */
