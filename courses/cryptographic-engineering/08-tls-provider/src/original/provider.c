/*
 * File Name: provider.cpp
 * Author: crypto-lab
 */

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include "zuc.h" 


static void *chen_zuc_newctx(void *provctx) {
    ZUC_CTX *ctx = (ZUC_CTX *)malloc(sizeof(ZUC_CTX));
    if (ctx) memset(ctx, 0, sizeof(ZUC_CTX));
    return ctx;
}

static void chen_zuc_freectx(void *vctx) {
    if (vctx) free(vctx);
}

// Cipher Init
static int chen_zuc_e_init(void *vctx, const unsigned char *key, size_t keylen,
                           const unsigned char *iv, size_t ivlen,
                           const OSSL_PARAM params[]) {
    ZUC_CTX *ctx = (ZUC_CTX *)vctx;
    // 允许 OpenSSL 仅传入 Context 而暂不传 Key/IV
    if (key == NULL && iv == NULL) return 1; 

    // ZUC Key/IV 长度硬性规定为 16 字节
    if (key != NULL && keylen != 16) return 0;
    if (iv != NULL && ivlen != 16) return 0;
    
    // 如果 key/iv 存在，则初始化
    if (key && iv) {
        ZUC_Init(ctx, key, iv);
    }
    return 1;
}

// Update
static int chen_zuc_update(void *vctx, unsigned char *out, size_t *outl,
                           size_t outsize, const unsigned char *in, size_t inl) {
    ZUC_CTX *ctx = (ZUC_CTX *)vctx;
    if (outsize < inl) return 0;
    
    ZUC_ProcessData(ctx, in, out, inl);
    *outl = inl; 
    return 1;
}

// Final
static int chen_zuc_final(void *vctx, unsigned char *out, size_t *outl,
                          size_t outsize) {
    *outl = 0;
    return 1;
}

static int chen_zuc_get_params(OSSL_PARAM params[]) {
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE)) != NULL)
        OSSL_PARAM_set_size_t(p, 1);

    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN)) != NULL)
        OSSL_PARAM_set_size_t(p, 16);
    
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN)) != NULL)
        OSSL_PARAM_set_size_t(p, 16);

    // 必须告诉 OpenSSL 这是流密码
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE)) != NULL)
        OSSL_PARAM_set_uint(p, EVP_CIPH_STREAM_CIPHER);
    return 1;
}

static const OSSL_PARAM *chen_zuc_gettable_params(void *provctx) {
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_END
    };
    return table;
}

// EVP_CipherInit 在处理 Padding 时可能会报错
static int chen_zuc_get_ctx_params(void *vctx, OSSL_PARAM params[]) {
    OSSL_PARAM *p;
    // 流密码没有 Key Length 变化，通常不需要处理，但如果 OpenSSL 问 KeyLen，可以回答
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN)) != NULL)
        OSSL_PARAM_set_size_t(p, 16);
    if ((p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN)) != NULL)
        OSSL_PARAM_set_size_t(p, 16);
    return 1;
}

static int chen_zuc_set_ctx_params(void *vctx, const OSSL_PARAM params[]) {
    return 1; // 默认返回成功，忽略 Padding 设置等（流密码无需 Padding）
}

static const OSSL_PARAM *chen_zuc_gettable_ctx_params(void *cctx, void *provctx) {
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_END
    };
    return table;
}

static const OSSL_PARAM *chen_zuc_settable_ctx_params(void *cctx, void *provctx) {
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_END
    };
    return table;
}


static const OSSL_DISPATCH chen_zuc_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX, (void (*)(void))chen_zuc_newctx },
    { OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))chen_zuc_freectx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (void (*)(void))chen_zuc_e_init },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, (void (*)(void))chen_zuc_e_init },
    { OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))chen_zuc_update },
    { OSSL_FUNC_CIPHER_FINAL, (void (*)(void))chen_zuc_final },
    // Cipher 属性查询
    { OSSL_FUNC_CIPHER_GET_PARAMS, (void (*)(void))chen_zuc_get_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (void (*)(void))chen_zuc_gettable_params },
    // Context 属性查询 (新增)
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (void (*)(void))chen_zuc_get_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (void (*)(void))chen_zuc_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (void (*)(void))chen_zuc_set_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))chen_zuc_settable_ctx_params },
    { 0, NULL }
};

static const OSSL_ALGORITHM chen_ciphers[] = {
    { "ZUC", "provider=chen_zuc", chen_zuc_functions, "Chen's ZUC Implementation" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *custom_query_operation(void *provctx, int operation_id, int *no_cache) {
    *no_cache = 0;
    if (operation_id == OSSL_OP_CIPHER) {
        return chen_ciphers;
    }
    return NULL;
}

static const OSSL_DISPATCH custom_provider_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))custom_query_operation },
    { 0, NULL }
};

__declspec(dllexport)
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx) {
    *out = custom_provider_dispatch;
    *provctx = (void *)handle;
    return 1;
}