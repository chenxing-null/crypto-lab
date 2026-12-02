/*
 * File Name: aesni-sm4.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 -maes -msse4.1 aesni-sm4.cpp -o aesni-sm4.exe
 */

#include <immintrin.h>
#include <iostream>
#include <fstream>
#include <vector>
#include <cstring>
#include <string>
#include <iomanip>
#include <chrono>

using namespace std;

class SM4_AESNI
{
private:
    __m128i rk[32]; // 轮密钥（SIMD广播格式）

    // 仿射变换矩阵与掩码
    const __m128i C0F = _mm_set1_epi8(0x0F);

    // 逆移位行（在AES指令执行前应用，以抵消副作用）
    const __m128i SHR = _mm_set_epi64x(0x0306090C0F020508, 0x0B0E0104070A0D00);

    // 仿射变换矩阵（预计算用于SM4<->AES域映射）
    const __m128i M1L = _mm_set_epi64x(0xC7C1B4B222245157, 0x9197E2E474720701);
    const __m128i M1H = _mm_set_epi64x(0xF052B91BF95BB012, 0xE240AB09EB49A200);
    const __m128i M2L = _mm_set_epi64x(0xEDD14478172BBE82, 0x5B67F2CEA19D0834);
    const __m128i M2H = _mm_set_epi64x(0x11CDBE62CC1063BF, 0xAE7201DD73AFDC00);

    // 线性变换旋转掩码
    const __m128i R08 = _mm_set_epi64x(0x0E0D0C0F0A09080B, 0x0605040702010003);
    const __m128i R16 = _mm_set_epi64x(0x0D0C0F0E09080B0A, 0x0504070601000302);
    const __m128i R24 = _mm_set_epi64x(0x0C0F0E0D080B0A09, 0x0407060500030201);

    // 字节序翻转掩码
    const __m128i FLP = _mm_set_epi64x(0x0C0D0E0F08090A0B, 0x0405060700010203);

    // 核心轮函数（S盒+线性变换）
    inline void sm4_round_aesni(__m128i &x, __m128i &y)
    {
        // S盒层

        // 前向仿射变换（SM4 -> AES域）
        y = _mm_and_si128(x, C0F);
        y = _mm_shuffle_epi8(M1L, y);
        x = _mm_srli_epi64(x, 4);
        x = _mm_and_si128(x, C0F);
        x = _mm_xor_si128(_mm_shuffle_epi8(M1H, x), y);

        // 逆列混淆/行移位
        x = _mm_shuffle_epi8(x, SHR);

        // 硬件AES指令执行
        x = _mm_aesenclast_si128(x, C0F);

        // 后向仿射变换（AES -> SM4域）
        y = _mm_andnot_si128(x, C0F);
        y = _mm_shuffle_epi8(M2L, y);
        x = _mm_srli_epi64(x, 4);
        x = _mm_and_si128(x, C0F);
        x = _mm_xor_si128(_mm_shuffle_epi8(M2H, x), y);

        // 线性变换层（L）
        // y = x ⊕ rotl(x, 8) ⊕ rotl(x, 16)
        y = _mm_xor_si128(x, _mm_shuffle_epi8(x, R08));
        y = _mm_xor_si128(y, _mm_shuffle_epi8(x, R16));

        // y_rot2 = rotl(y, 2)
        __m128i y_rot2 = _mm_xor_si128(_mm_slli_epi32(y, 2), _mm_srli_epi32(y, 30));

        // x_rot24 = rotl(x, 24)
        __m128i x_rot24 = _mm_shuffle_epi8(x, R24);

        // 最终组合
        x = _mm_xor_si128(x, y_rot2);
        x = _mm_xor_si128(x, x_rot24);
    }

    // SM4密钥扩展
    void sm4_set_key(const uint8_t key[16])
    {
        uint32_t MK[4], k[36];
        auto GET_UINT32_BE = [](const uint8_t *b, int i)
        {
            return (uint32_t(b[i * 4]) << 24) | (uint32_t(b[i * 4 + 1]) << 16) |
                   (uint32_t(b[i * 4 + 2]) << 8) | uint32_t(b[i * 4 + 3]);
        };
        const uint8_t SboxTable[256] = {
            0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
            0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
            0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
            0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
            0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
            0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
            0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
            0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
            0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
            0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
            0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
            0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
            0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
            0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
            0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
            0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48};

        auto sub_word = [&](uint32_t w)
        {
            return (SboxTable[(w >> 24) & 0xFF] << 24) | (SboxTable[(w >> 16) & 0xFF] << 16) |
                   (SboxTable[(w >> 8) & 0xFF] << 8) | SboxTable[w & 0xFF];
        };

        const uint32_t FK[4] = {0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc};
        const uint32_t CK[32] = {
            0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269, 0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
            0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249, 0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
            0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229, 0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
            0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209, 0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279};
        for (int i = 0; i < 4; i++)
            MK[i] = GET_UINT32_BE(key, i);
        for (int i = 0; i < 4; i++)
            k[i] = MK[i] ^ FK[i];
        for (int i = 0; i < 32; i++)
        {
            uint32_t x = k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i];
            uint32_t B = sub_word(x);
            k[i + 4] = k[i] ^ (B ^ ((B << 13) | (B >> 19)) ^ ((B << 23) | (B >> 9)));
            rk[i] = _mm_set1_epi32(k[i + 4]);
        }
    }

public:
    SM4_AESNI(const uint8_t *key)
    {
        sm4_set_key(key);
    }

    // 并行加密4个分组（64字节）
    void Encrypt4Blocks(uint8_t *out, const uint8_t *in)
    {
        // 1. 加载4个分组并翻转字节序（大端转SIMD状态）
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(in)), FLP);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(in + 16)), FLP);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(in + 32)), FLP);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(in + 48)), FLP);

        // 2. 4x4转置（SOA布局）
        __m128i T0 = _mm_unpacklo_epi32(m0, m1);
        __m128i T1 = _mm_unpacklo_epi32(m2, m3);
        __m128i T2 = _mm_unpackhi_epi32(m0, m1);
        __m128i T3 = _mm_unpackhi_epi32(m2, m3);

        __m128i X0 = _mm_unpacklo_epi64(T0, T1);
        __m128i X1 = _mm_unpackhi_epi64(T0, T1);
        __m128i X2 = _mm_unpacklo_epi64(T2, T3);
        __m128i X3 = _mm_unpackhi_epi64(T2, T3);

        __m128i x, y;

        // 3. 32轮循环
        for (int i = 0; i < 32; i++)
        {
            x = _mm_xor_si128(X1, X2);
            x = _mm_xor_si128(x, X3);
            x = _mm_xor_si128(x, rk[i]); // 轮密钥异或

            sm4_round_aesni(x, y); // S盒+线性变换

            x = _mm_xor_si128(X0, x); // 更新状态

            // 状态寄存器轮转: X0=X1, X1=X2, X2=X3, X3=new_x
            X0 = X1;
            X1 = X2;
            X2 = X3;
            X3 = x;
        }

        // 4. 反向转置
        T0 = _mm_unpacklo_epi32(X3, X2);
        T1 = _mm_unpacklo_epi32(X1, X0);
        T2 = _mm_unpackhi_epi32(X3, X2);
        T3 = _mm_unpackhi_epi32(X1, X0);

        m0 = _mm_unpacklo_epi64(T0, T1);
        m1 = _mm_unpackhi_epi64(T0, T1);
        m2 = _mm_unpacklo_epi64(T2, T3);
        m3 = _mm_unpackhi_epi64(T2, T3);

        // 5. 翻转字节序并存储
        _mm_storeu_si128((__m128i *)(out), _mm_shuffle_epi8(m0, FLP));
        _mm_storeu_si128((__m128i *)(out + 16), _mm_shuffle_epi8(m1, FLP));
        _mm_storeu_si128((__m128i *)(out + 32), _mm_shuffle_epi8(m2, FLP));
        _mm_storeu_si128((__m128i *)(out + 48), _mm_shuffle_epi8(m3, FLP));
    }

    // PKCS#7填充
    vector<uint8_t> Encrypt_ECB_PKCS7(const vector<uint8_t> &plaintext)
    {
        // Padding
        vector<uint8_t> padded = plaintext;
        uint8_t pad_len = 16 - (padded.size() % 16);
        for (int i = 0; i < pad_len; i++)
            padded.push_back(pad_len);

        vector<uint8_t> ciphertext(padded.size());
        size_t num_blocks = padded.size() / 16;
        size_t i = 0;

        // 主循环：每次处理4个分组
        for (; i + 4 <= num_blocks; i += 4)
        {
            Encrypt4Blocks(ciphertext.data() + i * 16, padded.data() + i * 16);
        }

        // 尾部处理：通过临时缓冲区处理剩余分组
        if (i < num_blocks)
        {
            uint8_t temp_in[64] = {0};
            uint8_t temp_out[64] = {0};
            size_t rem_blocks = num_blocks - i;
            memcpy(temp_in, padded.data() + i * 16, rem_blocks * 16);

            Encrypt4Blocks(temp_out, temp_in);

            memcpy(ciphertext.data() + i * 16, temp_out, rem_blocks * 16);
        }
        return ciphertext;
    }
};

// 十六进制字符串转字节向量
vector<uint8_t> hex_to_bytes(const string &hex)
{
    vector<uint8_t> bytes;
    for (unsigned int i = 0; i < hex.length(); i += 2)
    {
        string byteString = hex.substr(i, 2);
        bytes.push_back((uint8_t)strtol(byteString.c_str(), NULL, 16));
    }
    return bytes;
}

int main()
{
    try
    {
        string filename;
        cout << "Enter filename to encrypt >>> ";
        cin >> filename;

        ifstream file(filename, ios::binary);
        if (!file)
            throw runtime_error("Cannot open file: " + filename);

        file.seekg(0, ios::end);
        vector<uint8_t> data(file.tellg());
        file.seekg(0, ios::beg);
        file.read((char *)data.data(), data.size());
        file.close();

        string key_hex = "a51d2a772b993cd67f7eb019a376f299";
        vector<uint8_t> key = hex_to_bytes(key_hex);

        SM4_AESNI sm4(key.data());

        cout << "Encrypting " << data.size() << " bytes..." << endl;
        auto start_time = chrono::high_resolution_clock::now();

        vector<uint8_t> enc = sm4.Encrypt_ECB_PKCS7(data);

        auto end_time = chrono::high_resolution_clock::now();
        auto duration = chrono::duration_cast<chrono::microseconds>(end_time - start_time);

        string outname = filename + ".enc.opt";
        ofstream outfile(outname, ios::binary);
        outfile.write((char *)enc.data(), enc.size());
        outfile.close();

        cout << "Done! Saved to: " << outname << endl;
        cout << "Encryption time: " << duration.count() << " microseconds ("
             << duration.count() / 1000.0 << " ms)" << endl;

        if (duration.count() > 0)
        {
            double throughput = (data.size() * 1000000.0) / (duration.count() * 1024 * 1024);
            cout << "Throughput: " << fixed << setprecision(2) << throughput << " MB/s" << endl;
        }
    }
    catch (const exception &e)
    {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}