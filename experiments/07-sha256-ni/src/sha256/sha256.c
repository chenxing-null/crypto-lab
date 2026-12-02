#include "sha256.h"

/* 字节序转换：
	SHA256采用大端序存储，而x64是小端序存储，通过指令级 BSWAP 优化数据导入速度
*/ 
#if defined(__GNUC__) || defined(__clang__)
#define BSWAP32(x) __builtin_bswap32(x)
#else
#define BSWAP32(x) (((x) >> 24) | (((x) >> 8) & 0xff00) | (((x) << 8) & 0xff0000) | ((x) << 24))
#endif

// 循环右移函数
#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - n)))

// Choose 函数
#define Ch(x, y, z) ((x & y) ^ (~x & z))
// Majority 函数
#define Maj(x, y, z) ((x & y) ^ (x & z) ^ (y & z))

// Σ0
#define Sigma0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
// Σ1
#define Sigma1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
// σ0
#define sigma0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
// σ1
#define sigma1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

// 初始化常量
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

// 迭代函数
void sha256_block_data_order(SHA256_CTX* restrict ctx, const void* restrict in, size_t num_blocks)
{
    const uint32_t* src = (const uint32_t*)in;
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t W[64];
    uint32_t t1, t2;

    while (num_blocks--)
    {
        for (int i = 0; i < 16; i++)
        {
            W[i] = BSWAP32(src[i]); // 内存小端序转为计算大端序
        }
        src += 16;
        // 消息扩展
        for (int i = 16; i < 64; i++)
        {
            W[i] = sigma1(W[i - 2]) + W[i - 7] + sigma0(W[i - 15]) + W[i - 16];
        }

        // 当前状态载入寄存器
        a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
        e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];

        // 迭代压缩函数
        for (int i = 0; i < 64; i++)
        {
            t1 = h + Sigma1(e) + Ch(e, f, g) + K256[i] + W[i];
            t2 = Sigma0(a) + Maj(a, b, c);
            h = g; g = f; f = e;
            e = d + t1;
            d = c; c = b; b = a;
            a = t1 + t2;
        }
        // 将状态累加至当前寄存器
        ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
        ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
    }
}

// 初始化 SHA256 上下文
void SHA256_Init(SHA256_CTX * c) {
    c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85;
    c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
    c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c;
    c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
    c->total_bits = 0;
    c->num = 0;
}

void SHA256_Update(SHA256_CTX* c, const void* data, size_t len)
{
    const uint8_t* d = (const uint8_t*)data;
    // 更新总比特数，用于长度信息填充
    c->total_bits += ((uint64_t)len << 3);

    // 情况A：缓冲区已有残留数据，尝试先填满一个完整块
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
        else {
            // 依然不足一个块，仅拷贝入缓冲区
            memcpy(c->data + n, d, len);
            c->num = n + (unsigned int)len;
            return;
        }
    }
    // 情况B：大块数据直接处理
    if (len >= SHA256_CBLOCK)
    {
        size_t blocks = len / SHA256_CBLOCK;
        sha256_block_data_order(c, d, blocks);
        d += blocks * SHA256_CBLOCK;
        len %= SHA256_CBLOCK;
    }
    // 情况C：剩余不足一块的数据存入缓冲区
    if (len > 0)
    {
        memcpy(c->data, d, len);
        c->num = (unsigned int)len;
    }
}


void SHA256_Final(unsigned char* md, SHA256_CTX* c)
{
    unsigned int n = c->num;
    // 根据标准，第一步先填充固定比特 0x80(10000000)
    c->data[n++] = 0x80;
    // 如若当前块空间不足以容纳 8 字节长度信息，仅需额外填充一个空块
    if (n > (SHA256_CBLOCK - 8))
    {
        memset(c->data + n, 0, SHA256_CBLOCK - n);
        sha256_block_data_order(c, c->data, 1);
        n = 0;
    }
    memset(c->data + n, 0, SHA256_CBLOCK - 8 - n);

    // 长度信息填充
    uint64_t bit_len = c->total_bits;
    for (int i = 0; i < 8; i++)
    {
        c->data[SHA256_CBLOCK - 1 - i] = (uint8_t)(bit_len & 0xff);
        bit_len >>= 8;
    }
    // 处理最后一个 Padding 后的数据块
    sha256_block_data_order(c, c->data, 1);

    // 导出哈希值：将此时计算的大端序应社会外部输出数组
    uint32_t* out = (uint32_t*)md;
    for (int i = 0; i < 8; i++)
    {
        out[i] = BSWAP32(c->h[i]);
    }
}