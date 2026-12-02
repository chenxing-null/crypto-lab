/*
 * File Name: aes_gpu_2.cu
 * Author: crypto-lab
 * NVCC:  nvcc -O3 aes_gpu_2.cu -o aes_gpu_2.exe
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <inttypes.h>
#include <iostream>
#include <fstream>
#include <cstring>
#include <iomanip>
#include <cuda_runtime.h>
#include <device_launch_parameters.h>

// 设置数据块长度16字节（128位）
#define AES_BLOCK_SIZE 16

// 计算最优线程数
int calculate_optimal_threads()
{
    cudaDeviceProp prop;
    cudaGetDeviceProperties(&prop, 0);

    int max_threads = prop.maxThreadsPerBlock;
    int optimal_threads = 256; // 使用256线程以获得更好的性能

    if (optimal_threads > max_threads)
    {
        optimal_threads = max_threads;
    }

    return optimal_threads;
}

// S盒，host，扩展密钥用
uint8_t s_box[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

// S盒，device，加密用
__constant__ static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
    0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
    0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
    0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
    0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
    0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
    0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
    0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
    0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
    0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

// 逆S盒，device，解密用
__constant__ static const uint8_t sboxinv[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
    0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
    0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d,
    0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2,
    0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
    0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda,
    0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a,
    0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
    0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea,
    0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
    0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
    0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20,
    0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31,
    0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
    0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0,
    0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26,
    0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

// x-time operation
__device__ uint8_t rj_xtime(uint8_t x) {
    return (x & 0x80) ? ((x << 1) ^ 0x1b) : (x << 1);
}

// 优化的字节代换 - 手动展开循环
__device__ void aes_subBytes(uint8_t* buf) {
    buf[0] = sbox[buf[0]];
    buf[1] = sbox[buf[1]];
    buf[2] = sbox[buf[2]];
    buf[3] = sbox[buf[3]];
    buf[4] = sbox[buf[4]];
    buf[5] = sbox[buf[5]];
    buf[6] = sbox[buf[6]];
    buf[7] = sbox[buf[7]];
    buf[8] = sbox[buf[8]];
    buf[9] = sbox[buf[9]];
    buf[10] = sbox[buf[10]];
    buf[11] = sbox[buf[11]];
    buf[12] = sbox[buf[12]];
    buf[13] = sbox[buf[13]];
    buf[14] = sbox[buf[14]];
    buf[15] = sbox[buf[15]];
}

// 逆字节代换 - 手动展开循环
__device__ void aes_subBytes_inv(uint8_t* buf) {
    buf[0] = sboxinv[buf[0]];
    buf[1] = sboxinv[buf[1]];
    buf[2] = sboxinv[buf[2]];
    buf[3] = sboxinv[buf[3]];
    buf[4] = sboxinv[buf[4]];
    buf[5] = sboxinv[buf[5]];
    buf[6] = sboxinv[buf[6]];
    buf[7] = sboxinv[buf[7]];
    buf[8] = sboxinv[buf[8]];
    buf[9] = sboxinv[buf[9]];
    buf[10] = sboxinv[buf[10]];
    buf[11] = sboxinv[buf[11]];
    buf[12] = sboxinv[buf[12]];
    buf[13] = sboxinv[buf[13]];
    buf[14] = sboxinv[buf[14]];
    buf[15] = sboxinv[buf[15]];
}

// 优化的轮密钥加 - 使用32位向量化操作
__device__ void aes_addRoundKey(uint8_t* buf, const uint8_t* key, uint8_t r) {
    const uint32_t *round_key = (const uint32_t *)(key + 16 * r);
    uint32_t *state = (uint32_t *)buf;

    // 使用32位操作减少指令数
    state[0] ^= round_key[0];
    state[1] ^= round_key[1];
    state[2] ^= round_key[2];
    state[3] ^= round_key[3];
}

// 优化的行移位
__device__ void aes_shiftRows(uint8_t* buf) {
    uint8_t temp1 = buf[1];
    buf[1] = buf[5];
    buf[5] = buf[9];
    buf[9] = buf[13];
    buf[13] = temp1;

    // 第2行: 左移2字节
    uint8_t temp2a = buf[2];
    uint8_t temp2b = buf[6];
    buf[2] = buf[10];
    buf[6] = buf[14];
    buf[10] = temp2a;
    buf[14] = temp2b;

    // 第3行: 左移3字节
    uint8_t temp3 = buf[15];
    buf[15] = buf[11];
    buf[11] = buf[7];
    buf[7] = buf[3];
    buf[3] = temp3;
}

// 逆行位移
__device__ void aes_shiftRows_inv(uint8_t *buf)
{
    uint8_t temp1 = buf[1];
    buf[1] = buf[13];
    buf[13] = buf[9];
    buf[9] = buf[5];
    buf[5] = temp1;

    // 第2行: 右移2字节，交换两对元素
    uint8_t temp2 = buf[2];
    buf[2] = buf[10];
    buf[10] = temp2;

    temp2 = buf[6];
    buf[6] = buf[14];
    buf[14] = temp2;

    // 第3行: 右移3字节
    uint8_t temp3 = buf[3];
    buf[3] = buf[7];
    buf[7] = buf[11];
    buf[11] = buf[15];
    buf[15] = temp3;
}

// 列混合
__device__ void aes_mixColumns(uint8_t* buf) {
    register uint8_t i, a, b, c, d, e;
    for (i = 0; i < 16; i += 4) {
        a = buf[i];
        b = buf[i + 1];
        c = buf[i + 2];
        d = buf[i + 3];
        e = a ^ b ^ c ^ d;
        buf[i] ^= e ^ rj_xtime(a ^ b);
        buf[i + 1] ^= e ^ rj_xtime(b ^ c);
        buf[i + 2] ^= e ^ rj_xtime(c ^ d);
        buf[i + 3] ^= e ^ rj_xtime(d ^ a);
    }
}

// 逆列混合
__device__ void aes_mixColumns_inv(uint8_t* buf) {
    register uint8_t i, a, b, c, d, e, x, y, z;
    for (i = 0; i < 16; i += 4) {
        a = buf[i];
        b = buf[i + 1];
        c = buf[i + 2];
        d = buf[i + 3];
        e = a ^ b ^ c ^ d;
        z = rj_xtime(e);
        x = e ^ rj_xtime(rj_xtime(z ^ a ^ c));
        y = e ^ rj_xtime(rj_xtime(z ^ b ^ d));
        buf[i] ^= x ^ rj_xtime(a ^ b);
        buf[i + 1] ^= y ^ rj_xtime(b ^ c);
        buf[i + 2] ^= x ^ rj_xtime(c ^ d);
        buf[i + 3] ^= y ^ rj_xtime(d ^ a);
    }
}

// 字循环 用于密钥扩展
void rot_word(uint8_t* w) {
    uint8_t tmp;
    uint8_t i;
    tmp = w[0];
    for (i = 0; i < 3; i++) {
        w[i] = w[i + 1];
    }
    w[3] = tmp;
}

// 字节代换 用于密钥扩展
void sub_word(uint8_t* w) {
    uint8_t i;
    for (i = 0; i < 4; i++) {
        w[i] = s_box[w[i]];
    }
}

// 密钥扩展 - 修改为AES-128
void aes_key_expansion(uint8_t* key, uint8_t* w) {
    uint8_t tmp[4];
    uint8_t i;
    int Nb = 4;
    int Nr = 10;  // AES-128: 10轮
    int Nk = 4;   // AES-128: 4个字 = 16字节
    uint8_t len = Nb * (Nr + 1);
    uint8_t RC[11] = { 0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36 };

    for (i = 0; i < Nk; i++) {
        w[4 * i + 0] = key[4 * i + 0];
        w[4 * i + 1] = key[4 * i + 1];
        w[4 * i + 2] = key[4 * i + 2];
        w[4 * i + 3] = key[4 * i + 3];
    }

    for (i = Nk; i < len; i++) {
        tmp[0] = w[4 * (i - 1) + 0];
        tmp[1] = w[4 * (i - 1) + 1];
        tmp[2] = w[4 * (i - 1) + 2];
        tmp[3] = w[4 * (i - 1) + 3];

        if (i % Nk == 0) {
            rot_word(tmp);
            sub_word(tmp);
            tmp[0] = RC[i / Nk] ^ tmp[0];
            tmp[1] = 0x00 ^ tmp[1];
            tmp[2] = 0x00 ^ tmp[2];
            tmp[3] = 0x00 ^ tmp[3];
        }

        w[4 * i + 0] = w[4 * (i - Nk) + 0] ^ tmp[0];
        w[4 * i + 1] = w[4 * (i - Nk) + 1] ^ tmp[1];
        w[4 * i + 2] = w[4 * (i - Nk) + 2] ^ tmp[2];
        w[4 * i + 3] = w[4 * (i - Nk) + 3] ^ tmp[3];
    }
}

// 使用二维网格的AES加密内核
__global__ void aes128_encrypt_ecb(uint8_t* buf_d, unsigned long numbytes, uint8_t* key) {
    // 计算全局线程索引 - 使用二维网格
    unsigned long block_index = blockIdx.y * gridDim.x + blockIdx.x;
    unsigned long thread_index = block_index * blockDim.x + threadIdx.x;
    unsigned long offset = thread_index * AES_BLOCK_SIZE;

    if (offset >= numbytes)
        return;

    uint8_t buf_t[AES_BLOCK_SIZE];
    uint32_t *src = (uint32_t *)(buf_d + offset);
    uint32_t *dst = (uint32_t *)buf_t;

    // 合并内存读取
    dst[0] = src[0];
    dst[1] = src[1];
    dst[2] = src[2];
    dst[3] = src[3];

    // 加密，共10轮
    aes_addRoundKey(buf_t, key, 0);
    for (int i = 1; i < 10; i++) {
        aes_subBytes(buf_t);
        aes_shiftRows(buf_t);
        aes_mixColumns(buf_t);
        aes_addRoundKey(buf_t, key, i);
    }
    aes_subBytes(buf_t);
    aes_shiftRows(buf_t);
    aes_addRoundKey(buf_t, key, 10);

    // 合并内存写入
    src[0] = dst[0];
    src[1] = dst[1];
    src[2] = dst[2];
    src[3] = dst[3];
}

// 使用二维网格的AES解密内核
__global__ void aes128_decrypt_ecb(uint8_t* buf_d, unsigned long numbytes, uint8_t* key) {
    // 计算全局线程索引 - 使用二维网格
    unsigned long block_index = blockIdx.y * gridDim.x + blockIdx.x;
    unsigned long thread_index = block_index * blockDim.x + threadIdx.x;
    unsigned long offset = thread_index * AES_BLOCK_SIZE;

    if (offset >= numbytes)
        return;

    uint8_t buf_t[AES_BLOCK_SIZE];
    uint32_t *src = (uint32_t *)(buf_d + offset);
    uint32_t *dst = (uint32_t *)buf_t;

    // 合并内存读取
    dst[0] = src[0];
    dst[1] = src[1];
    dst[2] = src[2];
    dst[3] = src[3];

    // 解密，共10轮
    aes_addRoundKey(buf_t, key, 10);
    for (int i = 1; i < 10; i++) {
        aes_shiftRows_inv(buf_t);
        aes_subBytes_inv(buf_t);
        aes_addRoundKey(buf_t, key, 10 - i);
        aes_mixColumns_inv(buf_t);
    }
    aes_shiftRows_inv(buf_t);
    aes_subBytes_inv(buf_t);
    aes_addRoundKey(buf_t, key, 0);

    // 合并内存写入
    src[0] = dst[0];
    src[1] = dst[1];
    src[2] = dst[2];
    src[3] = dst[3];
}

//aes加密
void encryptdemo(uint8_t* key, uint8_t* buf, unsigned long numbytes) {
    //待加密数据
    uint8_t* buf_d;
    //扩展后的密钥
    uint8_t* w;

    printf("\nBeginning AES-128 encryption with 2D grid\n");

    //为扩展后密钥分配内存空间 - AES-128: 11轮 * 16字节 = 176字节
    w = (uint8_t*)malloc(176 * sizeof(uint8_t));
    if (w == NULL) {
        printf("Memory allocation failed for expanded key\n");
        return;
    }

    //记录加密算法开始时间
    cudaEvent_t start1, stop1;
    cudaEventCreate(&start1);
    cudaEventCreate(&stop1);
    cudaEventRecord(start1);

    //扩展密钥
    aes_key_expansion(key, w);

    //为数据和扩展后的密钥分配显存空间
    cudaError_t err = cudaMalloc((void**)&buf_d, numbytes);
    if (err != cudaSuccess) {
        printf("CUDA malloc failed for buffer: %s\n", cudaGetErrorString(err));
        free(w);
        return;
    }

    uint8_t* w_d;
    err = cudaMalloc((void**)&w_d, 176 * sizeof(uint8_t));
    if (err != cudaSuccess) {
        printf("CUDA malloc failed for key: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        return;
    }

    //从内存拷贝至显存
    err = cudaMemcpy(buf_d, buf, numbytes, cudaMemcpyHostToDevice);
    if (err != cudaSuccess) {
        printf("CUDA memcpy failed for buffer: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    err = cudaMemcpy(w_d, w, 176 * sizeof(uint8_t), cudaMemcpyHostToDevice);
    if (err != cudaSuccess) {
        printf("CUDA memcpy failed for key: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    // 计算GRIDSIZE与BLOCKSIZE - 使用二维网格避免维度超限
    unsigned long num_blocks = (numbytes + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE;
    int threads_per_block = calculate_optimal_threads();
    int blocks_per_grid = (num_blocks + threads_per_block - 1) / threads_per_block;

    // 使用二维网格避免gridDim.x超限
    dim3 gridDim;
    gridDim.x = (blocks_per_grid > 65535) ? 65535 : blocks_per_grid;
    gridDim.y = (blocks_per_grid + gridDim.x - 1) / gridDim.x;

    printf("Total blocks: %lu\n", num_blocks);
    printf("Grid size: (%d, %d), Block size: %d\n", gridDim.x, gridDim.y, threads_per_block);

    //对每个数据块进行aes加密
    aes128_encrypt_ecb << <gridDim, threads_per_block >> > (buf_d, numbytes, w_d);

    err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("CUDA kernel error: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    cudaMemcpy(buf, buf_d, numbytes, cudaMemcpyDeviceToHost);

    //记录加密算法结束时间，并计算加密速度
    cudaEventRecord(stop1);
    cudaEventSynchronize(stop1);
    float msecTotal1, total;
    cudaEventElapsedTime(&msecTotal1, start1, stop1);
    total = msecTotal1 / 1000.0f;
    printf("Encryption time: %.9f seconds\n", total);
    printf("Throughput: %f Gbps\n", (numbytes / total) / (1024 * 1024 * 1024) * 8);

    // 释放内存
    free(w);
    cudaFree(buf_d);
    cudaFree(w_d);
    cudaEventDestroy(start1);
    cudaEventDestroy(stop1);
}

// aes解密
void decryptdemo(uint8_t* key, uint8_t* buf, unsigned long numbytes) {
    uint8_t* buf_d;
    uint8_t* w_d;
    uint8_t* w;

    printf("\nBeginning AES-128 decryption with 2D grid\n");

    //记录解密算法开始时间
    cudaEvent_t start1, stop1;
    cudaEventCreate(&start1);
    cudaEventCreate(&stop1);
    cudaEventRecord(start1);

    //为扩展后密钥分配内存空间 - AES-128: 11轮 * 16字节 = 176字节
    w = (uint8_t*)malloc(176 * sizeof(uint8_t));
    if (w == NULL) {
        printf("Memory allocation failed for expanded key\n");
        return;
    }

    aes_key_expansion(key, w);

    //为数据和扩展后的密钥分配显存空间
    cudaError_t err = cudaMalloc((void**)&buf_d, numbytes);
    if (err != cudaSuccess) {
        printf("CUDA malloc failed for buffer: %s\n", cudaGetErrorString(err));
        free(w);
        return;
    }

    err = cudaMalloc((void**)&w_d, 176 * sizeof(uint8_t));
    if (err != cudaSuccess) {
        printf("CUDA malloc failed for key: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        return;
    }

    //从内存拷贝至显存
    err = cudaMemcpy(buf_d, buf, numbytes, cudaMemcpyHostToDevice);
    if (err != cudaSuccess) {
        printf("CUDA memcpy failed for buffer: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    err = cudaMemcpy(w_d, w, 176 * sizeof(uint8_t), cudaMemcpyHostToDevice);
    if (err != cudaSuccess) {
        printf("CUDA memcpy failed for key: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    // 计算GRIDSIZE与BLOCKSIZE - 使用二维网格避免维度超限
    unsigned long num_blocks = (numbytes + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE;
    int threads_per_block = calculate_optimal_threads();
    int blocks_per_grid = (num_blocks + threads_per_block - 1) / threads_per_block;

    // 使用二维网格避免gridDim.x超限
    dim3 gridDim;
    gridDim.x = (blocks_per_grid > 65535) ? 65535 : blocks_per_grid;
    gridDim.y = (blocks_per_grid + gridDim.x - 1) / gridDim.x;

    printf("Total blocks: %lu\n", num_blocks);
    printf("Grid size: (%d, %d), Block size: %d\n", gridDim.x, gridDim.y, threads_per_block);

    //对每个数据块进行aes解密
    aes128_decrypt_ecb << <gridDim, threads_per_block >> > (buf_d, numbytes, w_d);

    err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("CUDA kernel error: %s\n", cudaGetErrorString(err));
        free(w);
        cudaFree(buf_d);
        cudaFree(w_d);
        return;
    }

    cudaMemcpy(buf, buf_d, numbytes, cudaMemcpyDeviceToHost);

    //记录解密算法结束时间，并计算解密速度
    cudaEventRecord(stop1);
    cudaEventSynchronize(stop1);
    float msecTotal1, total;
    cudaEventElapsedTime(&msecTotal1, start1, stop1);
    total = msecTotal1 / 1000.0f;
    printf("Decryption time: %f seconds\n", total);
    printf("Throughput: %f Gbps\n", (numbytes / total) / (1024 * 1024 * 1024) * 8);

    // 释放内存
    free(w);
    cudaFree(buf_d);
    cudaFree(w_d);
    cudaEventDestroy(start1);
    cudaEventDestroy(stop1);
}

__global__ void GPU_init() { }

// 生成随机密钥 - 修改为16字节
void GenerateRandomKey(uint8_t* key, int length) {
    srand((unsigned int)time(NULL));
    for (int i = 0; i < length; i++) {
        key[i] = rand() % 256;
    }
}

// 将十六进制字符串转换为字节数组
int hexStringToBytes(const char* hexString, uint8_t* bytes, int maxLength) {
    int len = strlen(hexString);
    if (len % 2 != 0 || len / 2 > maxLength) {
        return -1; // 无效的十六进制字符串
    }

    for (int i = 0; i < len / 2; i++) {
        sscanf(hexString + 2 * i, "%2hhx", &bytes[i]);
    }
    return len / 2;
}

// 打印用法信息 - 修改为AES-128
void printUsage(const char* programName) {
    printf("Usage: %s filename.txt [-K key] [output_file]\n", programName);
    printf("  filename.txt  - File to encrypt/decrypt\n");
    printf("  -K key        - 16-byte hexadecimal key (32 hex characters)\n");
    printf("                 If not provided, a random key will be generated\n");
    printf("  output_file   - Output file for ciphertext (default: cipher.bin)\n");
}

int main(int argc, char** argv) {

    FILE* file;
    uint8_t* buf;
    unsigned long numbytes;
    const char* input_file = NULL;
    const char* output_file = "cipher.bin";
    int padding;

    uint8_t key[16];  // AES-128: 16字节密钥
    int useCustomKey = 0;

    // 解析命令行参数
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-K") == 0) {
            if (i + 1 < argc) {
                const char* keyStr = argv[i + 1];
                if (strlen(keyStr) == 32) { // 16字节 = 32个十六进制字符
                    if (hexStringToBytes(keyStr, key, 16) == 16) {
                        useCustomKey = 1;
                        i++; // 跳过密钥参数
                    }
                    else {
                        printf("Error: Invalid hexadecimal key format\n");
                        return 1;
                    }
                }
                else {
                    printf("Error: Key must be 32 hexadecimal characters (16 bytes)\n");
                    return 1;
                }
            }
            else {
                printf("Error: -K option requires a key value\n");
                return 1;
            }
        }
        else {
            // 第一个非选项参数作为文件名
            if (input_file == NULL) {
                input_file = argv[i];
            }
            else if (strcmp(output_file, "cipher.bin") == 0) {
                output_file = argv[i];
            }
        }
    }

    if (input_file == NULL) {
        printUsage(argv[0]);
        return 1;
    }

    // 如果没有提供密钥，生成随机密钥
    if (!useCustomKey) {
        GenerateRandomKey(key, 16);
        printf("Generated random key: ");
        for (int i = 0; i < 16; i++) {
            printf("%02x", key[i]);
        }
        printf("\n");
    }
    else {
        printf("Using custom key: ");
        for (int i = 0; i < 16; i++) {
            printf("%02x", key[i]);
        }
        printf("\n");
    }

    // 设置gpu
    int deviceCount = 0;
    cudaError_t error_id = cudaGetDeviceCount(&deviceCount);
    if (error_id != cudaSuccess) {
        printf("Error: %s\n", cudaGetErrorString(error_id));
        printf("Exiting...\n");
        exit(EXIT_FAILURE);
    }
    if (deviceCount == 0) {
        printf("There are no available device(s) that support CUDA\n");
        exit(EXIT_FAILURE);
    }

    // 打开待加密文件（使用二进制模式）
    file = fopen(input_file, "rb");
    if (file == NULL) {
        printf("File %s doesn't exist\n", input_file);
        exit(1);
    }
    printf("Opened file: %s\n", input_file);
    fseek(file, 0L, SEEK_END);
    numbytes = ftell(file);
    printf("File size: %lu bytes\n", numbytes);

    // 将待加密数据读取到内存
    fseek(file, 0L, SEEK_SET);
    buf = (uint8_t*)malloc(numbytes * sizeof(uint8_t));
    if (buf == NULL) {
        printf("Memory allocation failed\n");
        fclose(file);
        exit(1);
    }
    if (fread(buf, 1, numbytes, file) != numbytes)
    {
        printf("Unable to read all bytes from file %s\n", input_file);
        fclose(file);
        free(buf);
        exit(EXIT_FAILURE);
    }
    fclose(file);

    // PKCS#7 填充
    padding = AES_BLOCK_SIZE - (numbytes % AES_BLOCK_SIZE);
    uint8_t* padded_buf = (uint8_t*)malloc(numbytes + padding);
    if (padded_buf == NULL) {
        printf("Memory allocation failed for padded buffer\n");
        free(buf);
        exit(1);
    }
    // 拷贝原始数据
    memcpy(padded_buf, buf, numbytes);
    // 添加PKCS#7填充字节
    for (int i = 0; i < padding; i++) {
        padded_buf[numbytes + i] = (uint8_t)padding;
    }
    free(buf);  // 释放原始缓冲区
    buf = padded_buf;  // 使用填充后的缓冲区
    unsigned long padded_numbytes = numbytes + padding;
    printf("Added %d bytes PKCS#7 padding, new size: %lu bytes\n", padding, padded_numbytes);

    // gpu初始化
    GPU_init << <1, 1 >> > ();
    cudaDeviceSynchronize();

    // 调用加密算法
    encryptdemo(key, buf, padded_numbytes);
    // 将加密后的数据写入输出文件
    file = fopen(output_file, "wb");
    if (file == NULL) {
        printf("Failed to open output file %s\n", output_file);
        free(buf);
        exit(1);
    }
    fwrite(buf, 1, padded_numbytes, file);
    fclose(file);
    printf("Ciphertext saved to %s\n", output_file);

    // 解密
    decryptdemo(key, buf, padded_numbytes);

    // 去除PKCS#7填充
    uint8_t padding_len = buf[padded_numbytes - 1];
    unsigned long original_numbytes = padded_numbytes;
    if (padding_len > 0 && padding_len <= AES_BLOCK_SIZE) {
        // 验证填充是否有效
        int valid_padding = 1;
        for (int i = 0; i < padding_len; i++) {
            if (buf[padded_numbytes - 1 - i] != padding_len) {
                valid_padding = 0;
                break;
            }
        }
        if (valid_padding) {
            original_numbytes = padded_numbytes - padding_len;
            printf("Removed %d bytes PKCS#7 padding\n", padding_len);
        }
        else {
            printf("Warning: Invalid padding detected, keeping all bytes\n");
        }
    }

    // 将解密后的数据写回output.txt
    file = fopen("output.txt", "wb");
    fwrite(buf, 1, original_numbytes, file);
    fclose(file);
    printf("Plaintext saved to output.txt\n");

    free(buf);

    printf("AES-128 encryption/decryption with 2D grid completed successfully!\n");
    return 0;
}