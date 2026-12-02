#if !defined(_WIN32)
#define __declspec(x)
#endif
/*
 * File Name: shani.c
 * Author: crypto-lab
 */


#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <immintrin.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/crypto.h>

#define SHA256_DIGEST_LENGTH 32 
#define SHA256_CBLOCK 64 

typedef struct {
    uint32_t h[8];
    uint64_t total_bits;
    uint8_t data[SHA256_CBLOCK];
    unsigned int num;
    int printed_flag; 
} CUSTOM_SHA256_CTX;

#define LOAD_U(ptr) _mm_loadu_si128((const __m128i *)(ptr))
#define STORE_U(ptr, val) _mm_storeu_si128((__m128i *)(ptr), val)
#define ADD(a, b) _mm_add_epi32(a, b)
#define SHUFFLE_LOAD 0x1B
#define SHUFFLE_STORE 0xB1
#define LOAD_STATE(abcd, efgh) state0 = _mm_shuffle_epi32(_mm_unpacklo_epi64(abcd, efgh), SHUFFLE_LOAD); state1 = _mm_shuffle_epi32(_mm_unpackhi_epi64(abcd, efgh), SHUFFLE_LOAD);
#define STORE_STATE(addr_abcd, addr_efgh) STORE_U(addr_abcd, _mm_shuffle_epi32(_mm_unpackhi_epi64(state0, state1), SHUFFLE_STORE)); STORE_U(addr_efgh, _mm_shuffle_epi32(_mm_unpacklo_epi64(state0, state1), SHUFFLE_STORE));
#define SHA256_RNDS2(h, m, k) _mm_sha256rnds2_epu32(h, m, k)
#define SHA256_MSG1(w0, w1) _mm_sha256msg1_epu32(w0, w1)
#define SHA256_MSG2(w0, w1) _mm_sha256msg2_epu32(w0, w1)
#define ALIGNR(a, b, n) _mm_alignr_epi8(a, b, n)
#define SHUFFLE_HIGH(x) _mm_shuffle_epi32(x, 0x0E)

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

void sha256_block_data_order(CUSTOM_SHA256_CTX* restrict ctx, const void* restrict in, size_t num_blocks)
{
    const uint8_t* data = (const uint8_t*)in;
    __m128i state0, state1, tmp_abcd, tmp_efgh, abef_save, cdgh_save, msg0, msg1, msg2, msg3, tmp, k_iter;
    const __m128i byte_flip_mask = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);

    tmp_abcd = LOAD_U(&ctx->h[0]);
    tmp_efgh = LOAD_U(&ctx->h[4]);
    LOAD_STATE(tmp_abcd, tmp_efgh);

    while (num_blocks--) {
        abef_save = state0;
        cdgh_save = state1;
        msg0 = _mm_shuffle_epi8(LOAD_U(data + 0), byte_flip_mask);
        msg1 = _mm_shuffle_epi8(LOAD_U(data + 16), byte_flip_mask);
        msg2 = _mm_shuffle_epi8(LOAD_U(data + 32), byte_flip_mask);
        msg3 = _mm_shuffle_epi8(LOAD_U(data + 48), byte_flip_mask);

        k_iter = LOAD_U(&K256[0]); tmp = ADD(msg0, k_iter);
        state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
        k_iter = LOAD_U(&K256[4]); tmp = ADD(msg1, k_iter);
        state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
        k_iter = LOAD_U(&K256[8]); tmp = ADD(msg2, k_iter);
        state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
        k_iter = LOAD_U(&K256[12]); tmp = ADD(msg3, k_iter);
        state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

        for (int i = 16; i < 64; i += 16) {
            msg0 = SHA256_MSG1(msg0, msg1); msg0 = ADD(msg0, ALIGNR(msg3, msg2, 4)); msg0 = SHA256_MSG2(msg0, msg3);
            k_iter = LOAD_U(&K256[i]); tmp = ADD(msg0, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
            msg1 = SHA256_MSG1(msg1, msg2); msg1 = ADD(msg1, ALIGNR(msg0, msg3, 4)); msg1 = SHA256_MSG2(msg1, msg0);
            k_iter = LOAD_U(&K256[i + 4]); tmp = ADD(msg1, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
            msg2 = SHA256_MSG1(msg2, msg3); msg2 = ADD(msg2, ALIGNR(msg1, msg0, 4)); msg2 = SHA256_MSG2(msg2, msg1);
            k_iter = LOAD_U(&K256[i + 8]); tmp = ADD(msg2, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
            msg3 = SHA256_MSG1(msg3, msg0); msg3 = ADD(msg3, ALIGNR(msg2, msg1, 4)); msg3 = SHA256_MSG2(msg3, msg2);
            k_iter = LOAD_U(&K256[i + 12]); tmp = ADD(msg3, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp); state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
        }

        state0 = ADD(state0, abef_save);
        state1 = ADD(state1, cdgh_save);
        data += 64;
    }
    STORE_STATE(&ctx->h[0], &ctx->h[4]);
}

void Internal_SHA256_Init(CUSTOM_SHA256_CTX *c) {
    c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85; c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c; c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
    c->total_bits = 0; c->num = 0; c->printed_flag = 0;
}

void Internal_SHA256_Update(CUSTOM_SHA256_CTX *c, const void *data, size_t len) {
    const uint8_t *d = (const uint8_t *)data;
    c->total_bits += ((uint64_t)len << 3);
    unsigned int n = c->num;
    if (n > 0) {
        size_t rem = SHA256_CBLOCK - n;
        if (len >= rem) {
            memcpy(c->data + n, d, rem);
            sha256_block_data_order(c, c->data, 1);
            d += rem; len -= rem; c->num = 0;
        } else {
            memcpy(c->data + n, d, len); c->num = n + (unsigned int)len; return;
        }
    }
    if (len >= SHA256_CBLOCK) {
        size_t blocks = len / SHA256_CBLOCK;
        sha256_block_data_order(c, d, blocks);
        d += blocks * SHA256_CBLOCK; len %= SHA256_CBLOCK;
    }
    if (len > 0) {
        memcpy(c->data, d, len); c->num = (unsigned int)len;
    }
}

#if defined(_MSC_VER)
#include <stdlib.h>
#define BSWAP32(x) _byteswap_ulong(x)
#else
#define BSWAP32(x) __builtin_bswap32(x)
#endif

void Internal_SHA256_Final(unsigned char *md, CUSTOM_SHA256_CTX *c) {
    unsigned int n = c->num;
    c->data[n++] = 0x80;
    if (n > (SHA256_CBLOCK - 8)) {
        memset(c->data + n, 0, SHA256_CBLOCK - n);
        sha256_block_data_order(c, c->data, 1);
        n = 0;
    }
    memset(c->data + n, 0, SHA256_CBLOCK - 8 - n);
    uint64_t bit_len = c->total_bits;
    for (int i = 0; i < 8; i++) {
        c->data[SHA256_CBLOCK - 1 - i] = (uint8_t)(bit_len & 0xff);
        bit_len >>= 8;
    }
    sha256_block_data_order(c, c->data, 1);
    uint32_t *out = (uint32_t *)md;
    for (int i = 0; i < 8; i++)
        out[i] = BSWAP32(c->h[i]);
}

// 参数查询接口
static const OSSL_PARAM *custom_sha256_gettable_params(void *provctx) {
    static const OSSL_PARAM gettables[] = {
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_int(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_END
    };
    return gettables;
}

static int custom_sha256_get_params(OSSL_PARAM params[]) {
    OSSL_PARAM *p;

    if ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE)) != NULL)
        OSSL_PARAM_set_int(p, SHA256_CBLOCK);

    if ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE)) != NULL)
        OSSL_PARAM_set_int(p, SHA256_DIGEST_LENGTH);

    return 1;
}

static void *custom_sha256_newctx(void *provctx) {
    CUSTOM_SHA256_CTX *ctx = (CUSTOM_SHA256_CTX *)malloc(sizeof(CUSTOM_SHA256_CTX));
    if (ctx != NULL) Internal_SHA256_Init(ctx);
    return ctx;
}

static void custom_sha256_freectx(void *vctx) {
    free(vctx);
}

static void *custom_sha256_dupctx(void *vctx) {
    if (vctx == NULL) return NULL;
    CUSTOM_SHA256_CTX *d = (CUSTOM_SHA256_CTX *)malloc(sizeof(CUSTOM_SHA256_CTX));
    if (d != NULL) memcpy(d, vctx, sizeof(CUSTOM_SHA256_CTX));
    return d;
}

static int custom_sha256_init(void *vctx) {
    // printf("[DEBUG] custom_sha256_init called\n");
    CUSTOM_SHA256_CTX *ctx = (CUSTOM_SHA256_CTX *)vctx;
    Internal_SHA256_Init(ctx);
    return 1;
}

static int custom_sha256_update(void *vctx, const unsigned char *data, size_t count) {
    CUSTOM_SHA256_CTX *ctx = (CUSTOM_SHA256_CTX *)vctx;

    if (ctx->printed_flag == 0 && getenv("SHA_VERBOSE") != NULL) {
        printf("This SHA256 algorithm is optimized by crypto-lab.\n");
        fflush(stdout);
        ctx->printed_flag = 1;
    }

    Internal_SHA256_Update(ctx, data, count);
    return 1;
}

static int custom_sha256_final(void *vctx, unsigned char *md, size_t *outl, size_t outsize) {
    // printf("[DEBUG] custom_sha256_final called\n");
    CUSTOM_SHA256_CTX *ctx = (CUSTOM_SHA256_CTX *)vctx;
    Internal_SHA256_Final(md, ctx);
    *outl = SHA256_DIGEST_LENGTH;
    return 1;
}

static const OSSL_DISPATCH custom_sha256_functions[] = {
    { OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))custom_sha256_newctx },
    { OSSL_FUNC_DIGEST_INIT, (void (*)(void))custom_sha256_init },
    { OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))custom_sha256_update },
    { OSSL_FUNC_DIGEST_FINAL, (void (*)(void))custom_sha256_final },
    { OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))custom_sha256_freectx },
    { OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))custom_sha256_dupctx },
    // 解决 Warning
    { OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))custom_sha256_get_params },
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))custom_sha256_gettable_params },
    { 0, NULL }
};

// 算法列表
static const OSSL_ALGORITHM custom_digests[] = {
    { "SHA2-256:SHA256", "provider=crypto_sha", custom_sha256_functions, "Custom SHA-256" },
    { NULL, NULL, NULL, NULL }
};

// Provider 查询函数 (增加调试信息)
static const OSSL_ALGORITHM *custom_query_operation(void *provctx, int operation_id, int *no_cache) {
    // printf("[DEBUG] Provider query called for operation: %d\n", operation_id);
    *no_cache = 0; 
    if (operation_id == OSSL_OP_DIGEST) { 
        return custom_digests;
    }
    return NULL;
}

static void custom_teardown(void *provctx) {
    // printf("[DEBUG] CustomProvider unloaded\n");
}

static const OSSL_DISPATCH custom_provider_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))custom_query_operation },
    { OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))custom_teardown },
    { 0, NULL }
};

// 导出入口点
__declspec(dllexport)
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx) {
    // printf("[DEBUG] OSSL_provider_init called\n"); // 启动日志
    fflush(stdout);
    *out = custom_provider_dispatch;
    *provctx = (void *)handle;
    return 1;
}