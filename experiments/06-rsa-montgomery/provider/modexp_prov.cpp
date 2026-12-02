/*
 * modexp_prov.cpp -- 把实验六的蒙哥马利模幂包装成 OpenSSL 3.x Provider（KDF 类型）
 *
 * RSA 是非对称原语，OpenSSL 的 provider 体系要暴露 RSA 需要 keymgmt + asym_cipher；
 * 这里用 KDF 接口把"模幂"这一底层原语暴露出来，便于 EVP 统一调用与基准测试：
 *
 *   EVP_KDF "MONT-MODEXP"，参数均为大端字节串：
 *     "mod"  : 模数 N（≤ 2048 bit）
 *     "base" : 底数
 *     "exp"  : 指数
 *   derive 输出 base^exp mod N（大端，长度 = outlen）
 */
#define main rsa_bench_main
#include "../src/rsa_mont.cpp"
#undef main

#include <cstring>
#include <cstddef>
#include <new>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/evp.h>
#include <cstdio>

#define PROV_MAX_BYTES 256

struct ModExpCtx {
    bn2048   mod;
    uint64_t n0;
    bn2048   RR;
    int      have_mod;
    unsigned char base[PROV_MAX_BYTES];
    size_t   base_len;
    unsigned char exp[PROV_MAX_BYTES];
    size_t   exp_len;
    unsigned char p[128], q[128], dp[128], dq[128], qinv[128];
    size_t   p_len, q_len, dp_len, dq_len, qinv_len;
    int      have_crt;
};

static void bytes_to_bn128(const unsigned char *b, size_t len, bn1024 &r)
{
    memset(&r, 0, sizeof(r));
    for (size_t i = 0; i < len && i < 128; i++)
        r.l[(len - 1 - i) / 8] |= (uint64_t)b[i] << (((len - 1 - i) % 8) * 8);
}

static void *modexp_newctx(void *provctx)
{
    (void)provctx;
    ModExpCtx *c = new (std::nothrow) ModExpCtx();
    if (c != NULL) {
        memset(c, 0, sizeof(*c));
        c->have_mod = 0;
    }
    return c;
}

static void modexp_freectx(void *vctx)
{
    delete (ModExpCtx *)vctx;
}

static void *modexp_dupctx(void *vctx)
{
    ModExpCtx *c = (ModExpCtx *)vctx;
    ModExpCtx *d = new (std::nothrow) ModExpCtx();
    if (d != NULL)
        *d = *c;
    return d;
}

static int get_octets(const OSSL_PARAM params[], const char *key,
                      unsigned char *buf, size_t cap, size_t *len)
{
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, key);
    if (p == NULL)
        return 1;   /* 未提供 */
    if (p->data_type == OSSL_PARAM_OCTET_STRING) {
        if (p->data_size > cap)
            return 0;
        memcpy(buf, p->data, p->data_size);
        if (len != NULL)
            *len = p->data_size;
        return 1;
    }
    {
        const void *src = NULL;
        size_t l = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &src, &l) || l > cap)
            return 0;
        memcpy(buf, src, l);
        if (len != NULL)
            *len = l;
        return 1;
    }
}

static int modexp_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    ModExpCtx *c = (ModExpCtx *)vctx;
    const OSSL_PARAM *p;

    if (c == NULL)
        return 0;


    p = OSSL_PARAM_locate_const(params, "mod");
    if (p != NULL) {
        unsigned char m[PROV_MAX_BYTES];
        size_t len = 0;
        if (p->data_type != OSSL_PARAM_OCTET_STRING
            || p->data_size == 0 || p->data_size > sizeof(m))
            return 0;
        len = p->data_size;
        memcpy(m, p->data, len);
        memset(&c->mod, 0, sizeof(c->mod));
        for (size_t i = 0; i < len && i < sizeof(m); i++)
            c->mod.l[(len - 1 - i) / 8] |= (uint64_t)m[i] << (((len - 1 - i) % 8) * 8);
        c->n0 = compute_n0<32>(c->mod.l[0]);
        c->RR = compute_RR<32>(c->mod);
        c->have_mod = 1;
    }

    if (!get_octets(params, "base", c->base, sizeof(c->base), &c->base_len))
        return 0;
    if (!get_octets(params, "exp", c->exp, sizeof(c->exp), &c->exp_len))
        return 0;

    c->have_crt = 0;
    if (get_octets(params, "p", c->p, sizeof(c->p), &c->p_len)
        && get_octets(params, "q", c->q, sizeof(c->q), &c->q_len)
        && get_octets(params, "dp", c->dp, sizeof(c->dp), &c->dp_len)
        && get_octets(params, "dq", c->dq, sizeof(c->dq), &c->dq_len)
        && get_octets(params, "qinv", c->qinv, sizeof(c->qinv), &c->qinv_len)
        && c->p_len && c->q_len && c->dp_len && c->dq_len && c->qinv_len)
        c->have_crt = 1;
    return 1;
}

static const OSSL_PARAM *modexp_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_octet_string("mod", NULL, 0),
        OSSL_PARAM_octet_string("base", NULL, 0),
        OSSL_PARAM_octet_string("exp", NULL, 0),
        OSSL_PARAM_octet_string("p", NULL, 0),
        OSSL_PARAM_octet_string("q", NULL, 0),
        OSSL_PARAM_octet_string("dp", NULL, 0),
        OSSL_PARAM_octet_string("dq", NULL, 0),
        OSSL_PARAM_octet_string("qinv", NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static const OSSL_PARAM *modexp_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM list[] = {
        OSSL_PARAM_octet_string("mod", NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx; (void)provctx;
    return list;
}

static int modexp_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    (void)vctx; (void)params;
    return 1;
}

static int modexp_derive(void *vctx, unsigned char *out, size_t outsize)
{
    ModExpCtx *c = (ModExpCtx *)vctx;
    bn2048 base, exp;

    if (c == NULL || out == NULL)
        return 0;
    if (!c->have_mod || c->base_len == 0)
        return 0;
    if (!c->have_crt && c->exp_len == 0)
        return 0;
    if (outsize < 1)
        return 0;

    memset(&base, 0, sizeof(base));
    memset(&exp, 0, sizeof(exp));
    for (size_t i = 0; i < c->base_len; i++)
        base.l[(c->base_len - 1 - i) / 8] |= (uint64_t)c->base[i] << (((c->base_len - 1 - i) % 8) * 8);
    for (size_t i = 0; i < c->exp_len; i++)
        exp.l[(c->exp_len - 1 - i) / 8] |= (uint64_t)c->exp[i] << (((c->exp_len - 1 - i) % 8) * 8);




    bn2048 r;
    if (c->have_crt) {
        bn1024 p, q, dp, dq, qinv;
        bytes_to_bn128(c->p, c->p_len, p);
        bytes_to_bn128(c->q, c->q_len, q);
        bytes_to_bn128(c->dp, c->dp_len, dp);
        bytes_to_bn128(c->dq, c->dq_len, dq);
        bytes_to_bn128(c->qinv, c->qinv_len, qinv);
        CrtKey ck = make_crt_key(c->mod, p, q, dp, dq, qinv);
        r = rsa_decrypt_crt_mt_opt(ck, base);
    } else {
        r = mod_exp_bits<32>(base, exp, c->mod, c->n0, c->RR);
    }



    size_t n = 0;
    for (int i = 31; i >= 0; i--)
        if (r.l[i]) { n = i * 8 + 8; break; }
    if (n == 0)
        n = 1;
    if (n > outsize)
        return 0;
    memset(out, 0, outsize);
    for (size_t idx = 0; idx < n; idx++)
        out[outsize - 1 - idx] = (unsigned char)((r.l[idx / 8] >> ((idx % 8) * 8)) & 0xFF);
    return 1;
}

static const OSSL_DISPATCH modexp_kdf_functions[] = {
    { OSSL_FUNC_KDF_NEWCTX,              (void (*)(void))modexp_newctx },
    { OSSL_FUNC_KDF_FREECTX,             (void (*)(void))modexp_freectx },
    { OSSL_FUNC_KDF_DUPCTX,              (void (*)(void))modexp_dupctx },
    { OSSL_FUNC_KDF_SET_CTX_PARAMS,      (void (*)(void))modexp_set_ctx_params },
    { OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS, (void (*)(void))modexp_settable_ctx_params },
    { OSSL_FUNC_KDF_GET_CTX_PARAMS,      (void (*)(void))modexp_get_ctx_params },
    { OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS, (void (*)(void))modexp_gettable_ctx_params },
    { OSSL_FUNC_KDF_DERIVE,              (void (*)(void))modexp_derive },
    OSSL_DISPATCH_END
};

static const OSSL_ALGORITHM modexp_kdfs[] = {
    { "MONT-MODEXP", "", modexp_kdf_functions, "Montgomery modular exponentiation" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *modexp_query(void *provctx, int operation_id, int *no_cache)
{
    (void)provctx;
    *no_cache = 0;
    return operation_id == OSSL_OP_KDF ? modexp_kdfs : NULL;
}

static void modexp_teardown(void *provctx) { (void)provctx; }

static int set_utf8_either(OSSL_PARAM *p, const char *val)
{
    if (p->data_type == OSSL_PARAM_UTF8_PTR)
        return OSSL_PARAM_set_utf8_ptr(p, val);
    return OSSL_PARAM_set_utf8_string(p, val);
}

static const OSSL_PARAM *modexp_prov_gettable_params(void *provctx)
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

static int modexp_prov_get_params(void *provctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;
    (void)provctx;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !set_utf8_either(p, "Experiment 6 Montgomery modpow provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !set_utf8_either(p, "1.0"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !set_utf8_either(p, "MONT-MODEXP"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_DISPATCH modexp_provider_functions[] = {
    { OSSL_FUNC_PROVIDER_TEARDOWN,        (void (*)(void))modexp_teardown },
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))modexp_prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,      (void (*)(void))modexp_prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))modexp_query },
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
    *out = modexp_provider_functions;
    return 1;
}
