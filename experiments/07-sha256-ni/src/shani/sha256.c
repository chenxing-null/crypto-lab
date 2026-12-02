#include "sha256.h"
#include <immintrin.h>
#include <string.h>

// 非对齐加载
#define LOAD_U(ptr) _mm_loadu_si128((const __m128i *)(ptr))
// 非对齐存储
#define STORE_U(ptr, val) _mm_storeu_si128((__m128i *)(ptr), val)
// 32位整数加法
#define ADD(a, b) _mm_add_epi32(a, b)

// 0x1B = 00 01 10 11: 将 3, 2, 1, 0 顺序反转为 0, 1, 2, 3:(3,2,1,0 -> 0,1,2,3). 用于加载状态时修正顺序
#define SHUFFLE_LOAD 0x1B
// 0xB1 = 10 11 00 01: 将 3, 2, 1, 0 变为 2, 3, 0, 1:(3,2,1,0 -> 2,3,0,1). 用于存储状态时恢复顺序
#define SHUFFLE_STORE 0xB1

/*
 SHA-NI 指令要求状态寄存器(128-bits XMM)采用特定的布局，而非内存中的线性布局
 SHA-NI要求：
 State0 存放 A, B, E, F （混合了低位）
 State1 存放 C, D, G, H （混合了高位）
*/

// 加载数据到 SHA-NI 指令要求的 State0 与 State1
#define LOAD_STATE(abcd, efgh) state0 = _mm_shuffle_epi32(_mm_unpacklo_epi64(abcd, efgh), SHUFFLE_LOAD); state1 = _mm_shuffle_epi32(_mm_unpackhi_epi64(abcd, efgh), SHUFFLE_LOAD);
// 将混合状态还原为线性的 A, B, C, D 和 E, F, G, H 写入内存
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
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

void sha256_block_data_order(SHA256_CTX *restrict ctx, const void *restrict in, size_t num_blocks)
{
    const uint8_t *data = (const uint8_t *)in;

    __m128i state0, state1;
    __m128i tmp_abcd, tmp_efgh;
    __m128i abef_save, cdgh_save;
    __m128i msg0, msg1, msg2, msg3;
    __m128i tmp, k_iter;

    const __m128i byte_flip_mask = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    // 加载 A, B, C, D
    tmp_abcd = LOAD_U(&ctx->h[0]);
    // 加载 E, F, G, H
    tmp_efgh = LOAD_U(&ctx->h[4]);

    // 转换为 SHA-NI 布局(state0, state1)
    LOAD_STATE(tmp_abcd, tmp_efgh);

    while (num_blocks--)
    {
        // 为后续操作保存当前状态
        abef_save = state0;
        cdgh_save = state1;

        // 利用掩码一次性将 16 字节的数据全部反转
        msg0 = _mm_shuffle_epi8(LOAD_U(data + 0), byte_flip_mask);
        msg1 = _mm_shuffle_epi8(LOAD_U(data + 16), byte_flip_mask);
        msg2 = _mm_shuffle_epi8(LOAD_U(data + 32), byte_flip_mask);
        msg3 = _mm_shuffle_epi8(LOAD_U(data + 48), byte_flip_mask);

        // Rounds 0-3
        k_iter = LOAD_U(&K256[0]);
        // 计算 W[t] + K[t]
        tmp = ADD(msg0, k_iter);
        // 更新 C, D, G, H
        state1 = SHA256_RNDS2(state1, state0, tmp);
        // 更新 A, B, E, F
        // SHUFFLE_HIGH(tmp)(0x0E)：将tmp中的高64位(即第二个W[t] + K[t]对)移动到低位，供第二次sha256rnds2调用使用
        state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

        // Rounds 4-7
        k_iter = LOAD_U(&K256[4]);
        tmp = ADD(msg1, k_iter);
        state1 = SHA256_RNDS2(state1, state0, tmp);
        state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

        // Rounds 8-11
        k_iter = LOAD_U(&K256[8]);
        tmp = ADD(msg2, k_iter);
        state1 = SHA256_RNDS2(state1, state0, tmp);
        state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

        // Rounds 12-15
        k_iter = LOAD_U(&K256[12]);
        tmp = ADD(msg3, k_iter);
        state1 = SHA256_RNDS2(state1, state0, tmp);
        state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

        // Rounds 16-63
        for (int i = 16; i < 64; i += 16)
        {
            // Rounds i ~ i+3
            // 计算下一组消息 msg0 对应(W[16..19])
            msg0 = SHA256_MSG1(msg0, msg1); // 第一步扩展
            msg0 = ADD(msg0, ALIGNR(msg3, msg2, 4)); // + W(t-7)
            // 最后一步：Sigma + W[t-2] + 累加
            msg0 = SHA256_MSG2(msg0, msg3);

            k_iter = LOAD_U(&K256[i]);
            tmp = ADD(msg0, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp);
            state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

            // Part 2: Rounds i+4 ~ i+7
            msg1 = SHA256_MSG1(msg1, msg2);
            msg1 = ADD(msg1, ALIGNR(msg0, msg3, 4));
            msg1 = SHA256_MSG2(msg1, msg0);

            k_iter = LOAD_U(&K256[i + 4]);
            tmp = ADD(msg1, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp);
            state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

            // Part 3: Rounds i+8 ~ i+11
            msg2 = SHA256_MSG1(msg2, msg3);
            msg2 = ADD(msg2, ALIGNR(msg1, msg0, 4));
            msg2 = SHA256_MSG2(msg2, msg1);

            k_iter = LOAD_U(&K256[i + 8]);
            tmp = ADD(msg2, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp);
            state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));

            // Part 4: Rounds i+12 ~ i+15
            msg3 = SHA256_MSG1(msg3, msg0);
            msg3 = ADD(msg3, ALIGNR(msg2, msg1, 4));
            msg3 = SHA256_MSG2(msg3, msg2);

            k_iter = LOAD_U(&K256[i + 12]);
            tmp = ADD(msg3, k_iter);
            state1 = SHA256_RNDS2(state1, state0, tmp);
            state0 = SHA256_RNDS2(state0, state1, SHUFFLE_HIGH(tmp));
        }

        // Accumulate state
        state0 = ADD(state0, abef_save); // 累加 A, B, E, F
        state1 = ADD(state1, cdgh_save); // 累加 C, D, G. H

        data += 64;
    }

    // 转换回内存布局并写回
    STORE_STATE(&ctx->h[0], &ctx->h[4]);
}

void SHA256_Init(SHA256_CTX *c)
{
    c->h[0] = 0x6a09e667;
    c->h[1] = 0xbb67ae85;
    c->h[2] = 0x3c6ef372;
    c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f;
    c->h[5] = 0x9b05688c;
    c->h[6] = 0x1f83d9ab;
    c->h[7] = 0x5be0cd19;
    c->total_bits = 0;
    c->num = 0;
}

void SHA256_Update(SHA256_CTX *c, const void *data, size_t len)
{
    const uint8_t *d = (const uint8_t *)data;
    c->total_bits += ((uint64_t)len << 3);
    unsigned int n = c->num;
    if (n > 0)
    {
        size_t rem = SHA256_CBLOCK - n;
        if (len >= rem)
        {
            memcpy(c->data + n, d, rem);
            sha256_block_data_order(c, c->data, 1);
            d += rem;
            len -= rem;
            c->num = 0;
        }
        else
        {
            memcpy(c->data + n, d, len);
            c->num = n + (unsigned int)len;
            return;
        }
    }
    if (len >= SHA256_CBLOCK)
    {
        size_t blocks = len / SHA256_CBLOCK;
        sha256_block_data_order(c, d, blocks);
        d += blocks * SHA256_CBLOCK;
        len %= SHA256_CBLOCK;
    }
    if (len > 0)
    {
        memcpy(c->data, d, len);
        c->num = (unsigned int)len;
    }
}

#if defined(__GNUC__) || defined(__clang__)
#define BSWAP32(x) __builtin_bswap32(x)
#else
#define BSWAP32(x) (((x) >> 24) | (((x) >> 8) & 0xff00) | (((x) << 8) & 0xff0000) | ((x) << 24))
#endif

void SHA256_Final(unsigned char *md, SHA256_CTX *c)
{
    unsigned int n = c->num;
    c->data[n++] = 0x80;
    if (n > (SHA256_CBLOCK - 8))
    {
        memset(c->data + n, 0, SHA256_CBLOCK - n);
        sha256_block_data_order(c, c->data, 1);
        n = 0;
    }
    memset(c->data + n, 0, SHA256_CBLOCK - 8 - n);
    uint64_t bit_len = c->total_bits;
    for (int i = 0; i < 8; i++)
    {
        c->data[SHA256_CBLOCK - 1 - i] = (uint8_t)(bit_len & 0xff);
        bit_len >>= 8;
    }
    sha256_block_data_order(c, c->data, 1);
    uint32_t *out = (uint32_t *)md;
    for (int i = 0; i < 8; i++)
        out[i] = BSWAP32(c->h[i]);
}