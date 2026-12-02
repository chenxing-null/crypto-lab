/*
 * File Name: DES-CBC-Optimized-Final.cpp
 * Author: crypto-lab
 * Build:  g++ -O3 -march=native -flto -funroll-loops DES-T-Pro.cpp -o des_t_pro.exe
 * MSVC: cl /O2 /EHsc /arch:AVX2 /GL /Fe:des_t_pro.exe DES-T-Pro.cpp
 */

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <chrono>
#include <random>
#include <iomanip>
#include <cstdint>
#include <array>
#include <cstring>

using namespace std;

namespace DES
{
    // 常量定义保持不变
    const int IP[64] = {
        58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
        64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7};
    const int FP[64] = {
        40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25};
    const int E[48] = {
        32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1};
    const int P[32] = {
        16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25};
    const int S_BOX[8][4][16] = {
        {{14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7}, {0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8}, {4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0}, {15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13}},
        {{15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10}, {3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5}, {0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15}, {13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9}},
        {{10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8}, {13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1}, {13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7}, {1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12}},
        {{7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15}, {13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9}, {10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4}, {3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14}},
        {{2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9}, {14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6}, {4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14}, {11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3}},
        {{12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11}, {10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8}, {9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6}, {4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13}},
        {{4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1}, {13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6}, {1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2}, {6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12}},
        {{13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7}, {1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2}, {7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8}, {2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11}}};
    const int PC1[56] = {
        57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4};
    const int PC2[48] = {
        14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32};
    const int SHIFT_SCHEDULE[16] = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};
}

// 全局预计算表 - 优化内存布局
alignas(64) static uint64_t ip_lookup[8][256];
alignas(64) static uint64_t fp_lookup[8][256];
alignas(64) static uint64_t exp_lookup[4][256];
alignas(64) static uint32_t T[8][64]; // S盒和P盒的复合表

// 字节序转换函数（跨平台）
inline uint64_t byteswap64(uint64_t x)
{
#ifdef _MSC_VER
    return _byteswap_uint64(x);
#else
    return __builtin_bswap64(x);
#endif
}

// 优化的置换函数
static inline uint64_t permute_u64_generic(uint64_t data, const int *table, int n)
{
    uint64_t result = 0;
    for (int i = 0; i < n; ++i)
    {
        result |= ((data >> (64 - table[i])) & 1) << (n - 1 - i);
    }
    return result;
}

static inline uint32_t permute_u32_generic(uint32_t data, const int *table, int n = 32)
{
    uint32_t res = 0;
    for (int i = 0; i < n; ++i)
    {
        res |= ((data >> (32 - table[i])) & 1) << (n - 1 - i);
    }
    return res;
}

// 预计算T表（S盒和P盒复合）
static void precompute_T_tables()
{
    for (int i = 0; i < 8; ++i)
    {
        int sbox_idx = 7 - i;
        int nibble_pos = i;
        for (int v = 0; v < 64; ++v)
        {
            uint8_t sixbits = static_cast<uint8_t>(v);
            int row = ((sixbits & 0x20) >> 4) | (sixbits & 0x01);
            int col = (sixbits >> 1) & 0x0F;
            uint8_t sval = static_cast<uint8_t>(DES::S_BOX[sbox_idx][row][col]);
            uint32_t s_concat = static_cast<uint32_t>(sval) << (4 * nibble_pos);
            T[i][v] = permute_u32_generic(s_concat, DES::P, 32);
        }
    }
}

// 一次性预计算所有表
static void precompute_all_tables()
{
    // 预计算IP和FP表
    for (int pos = 0; pos < 8; ++pos)
    {
        for (int b = 0; b < 256; ++b)
        {
            uint64_t data = (uint64_t(b) << (56 - 8 * pos));
            ip_lookup[pos][b] = permute_u64_generic(data, DES::IP, 64);
            fp_lookup[pos][b] = permute_u64_generic(data, DES::FP, 64);
        }
    }

    // 预计算扩展表
    for (int pos = 0; pos < 4; ++pos)
    {
        for (int b = 0; b < 256; ++b)
        {
            uint64_t data = (uint64_t(b) << (56 - 8 * pos));
            exp_lookup[pos][b] = permute_u64_generic(data, DES::E, 48);
        }
    }

    // 预计算T表
    precompute_T_tables();
}

class Utils
{
public:
    static uint64_t generateRandom64()
    {
        static random_device rd;
        static mt19937_64 gen(rd());
        return gen();
    }

    static void printHex(uint64_t data, const string &label)
    {
        ios_base::fmtflags f(cout.flags());
        cout << label << ": 0x" << hex << setw(16) << setfill('0') << data << dec << endl;
        cout.flags(f);
    }

    static void writeToFile(const string &filename, const vector<uint8_t> &data)
    {
        ofstream file(filename, ios::binary);
        file.write(reinterpret_cast<const char *>(data.data()), data.size());
    }

    // 极致优化的关键函数
    static inline uint64_t expand32to48_fast(uint32_t r32)
    {
        return exp_lookup[0][(r32 >> 24) & 0xFF] |
               exp_lookup[1][(r32 >> 16) & 0xFF] |
               exp_lookup[2][(r32 >> 8) & 0xFF] |
               exp_lookup[3][r32 & 0xFF];
    }

    static inline uint64_t apply_IP_fast(uint64_t block)
    {
        return ip_lookup[0][(block >> 56) & 0xFF] ^
               ip_lookup[1][(block >> 48) & 0xFF] ^
               ip_lookup[2][(block >> 40) & 0xFF] ^
               ip_lookup[3][(block >> 32) & 0xFF] ^
               ip_lookup[4][(block >> 24) & 0xFF] ^
               ip_lookup[5][(block >> 16) & 0xFF] ^
               ip_lookup[6][(block >> 8) & 0xFF] ^
               ip_lookup[7][block & 0xFF];
    }

    static inline uint64_t apply_FP_fast(uint64_t block)
    {
        return fp_lookup[0][(block >> 56) & 0xFF] ^
               fp_lookup[1][(block >> 48) & 0xFF] ^
               fp_lookup[2][(block >> 40) & 0xFF] ^
               fp_lookup[3][(block >> 32) & 0xFF] ^
               fp_lookup[4][(block >> 24) & 0xFF] ^
               fp_lookup[5][(block >> 16) & 0xFF] ^
               fp_lookup[6][(block >> 8) & 0xFF] ^
               fp_lookup[7][block & 0xFF];
    }
};

class DESOptimized
{
private:
    alignas(64) uint64_t subkeys[16];

    // 优化的密钥生成
    void generateSubkeys(uint64_t key)
    {
        uint64_t pc1 = 0;
        // 手动展开PC1置换
        for (int i = 0; i < 56; ++i)
        {
            pc1 |= ((key >> (64 - DES::PC1[i])) & 1) << (55 - i);
        }

        uint32_t left = static_cast<uint32_t>((pc1 >> 28) & 0x0FFFFFFF);
        uint32_t right = static_cast<uint32_t>(pc1 & 0x0FFFFFFF);

        for (int i = 0; i < 16; ++i)
        {
            int shift = DES::SHIFT_SCHEDULE[i];
            left = ((left << shift) | (left >> (28 - shift))) & 0x0FFFFFFF;
            right = ((right << shift) | (right >> (28 - shift))) & 0x0FFFFFFF;

            uint64_t combined = (static_cast<uint64_t>(left) << 28) | right;
            subkeys[i] = 0;
            // 手动展开PC2置换
            for (int j = 0; j < 48; ++j)
            {
                subkeys[i] |= (((combined << 8) >> (64 - DES::PC2[j])) & 1ULL) << (47 - j);
            }
        }
    }

    // 优化的Feistel函数 - 使用T表
    inline uint32_t feistel(uint32_t right, uint64_t subkey) const
    {
        const uint64_t expanded = Utils::expand32to48_fast(right);
        const uint64_t xor_result = expanded ^ subkey;

        // 展开的T表查询
        return T[0][(xor_result >> 0) & 0x3F] ^
               T[1][(xor_result >> 6) & 0x3F] ^
               T[2][(xor_result >> 12) & 0x3F] ^
               T[3][(xor_result >> 18) & 0x3F] ^
               T[4][(xor_result >> 24) & 0x3F] ^
               T[5][(xor_result >> 30) & 0x3F] ^
               T[6][(xor_result >> 36) & 0x3F] ^
               T[7][(xor_result >> 42) & 0x3F];
    }

public:
    DESOptimized(uint64_t key)
    {
        generateSubkeys(key);
    }

    // 优化的加密块函数
    uint64_t encryptBlock(uint64_t block)
    {
        block = Utils::apply_IP_fast(block);
        uint32_t left = static_cast<uint32_t>((block >> 32) & 0xFFFFFFFF);
        uint32_t right = static_cast<uint32_t>(block & 0xFFFFFFFF);

        // 展开的16轮加密
        uint32_t temp;
        temp = right;
        right = left ^ feistel(right, subkeys[0]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[1]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[2]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[3]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[4]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[5]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[6]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[7]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[8]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[9]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[10]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[11]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[12]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[13]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[14]);
        left = temp;
        temp = right;
        right = left ^ feistel(right, subkeys[15]);
        left = temp;

        uint64_t result = (static_cast<uint64_t>(right) << 32) | left;
        return Utils::apply_FP_fast(result);
    }
};

class DESCBC_Optimized
{
private:
    DESOptimized des;
    uint64_t iv;

public:
    DESCBC_Optimized(uint64_t key, uint64_t initialization_vector)
        : des(key), iv(initialization_vector) {}

    vector<uint8_t> encrypt(const vector<uint8_t> &plaintext)
    {
        const size_t original_size = plaintext.size();
        const size_t padded_size = (original_size + 8) & ~7; // 对齐到8字节
        vector<uint8_t> padded_data(plaintext);
        const uint8_t padding = static_cast<uint8_t>(padded_size - original_size);
        padded_data.insert(padded_data.end(), padding, padding);

        vector<uint8_t> ciphertext(padded_size);
        uint64_t previous_block = iv;

        const uint8_t *input = padded_data.data();
        uint8_t *output = ciphertext.data();
        const size_t block_count = padded_size / 8;

        // 优化的数据块处理
        for (size_t i = 0; i < block_count; ++i)
        {
            // 直接构造64位块
            uint64_t block =
                (static_cast<uint64_t>(input[i * 8]) << 56) |
                (static_cast<uint64_t>(input[i * 8 + 1]) << 48) |
                (static_cast<uint64_t>(input[i * 8 + 2]) << 40) |
                (static_cast<uint64_t>(input[i * 8 + 3]) << 32) |
                (static_cast<uint64_t>(input[i * 8 + 4]) << 24) |
                (static_cast<uint64_t>(input[i * 8 + 5]) << 16) |
                (static_cast<uint64_t>(input[i * 8 + 6]) << 8) |
                static_cast<uint64_t>(input[i * 8 + 7]);

            block ^= previous_block;
            uint64_t encrypted_block = des.encryptBlock(block);
            previous_block = encrypted_block;

            // 直接写入结果
            output[i * 8] = static_cast<uint8_t>((encrypted_block >> 56) & 0xFF);
            output[i * 8 + 1] = static_cast<uint8_t>((encrypted_block >> 48) & 0xFF);
            output[i * 8 + 2] = static_cast<uint8_t>((encrypted_block >> 40) & 0xFF);
            output[i * 8 + 3] = static_cast<uint8_t>((encrypted_block >> 32) & 0xFF);
            output[i * 8 + 4] = static_cast<uint8_t>((encrypted_block >> 24) & 0xFF);
            output[i * 8 + 5] = static_cast<uint8_t>((encrypted_block >> 16) & 0xFF);
            output[i * 8 + 6] = static_cast<uint8_t>((encrypted_block >> 8) & 0xFF);
            output[i * 8 + 7] = static_cast<uint8_t>(encrypted_block & 0xFF);
        }

        return ciphertext;
    }
};

int main()
{
    // 预计算所有表
    auto start_precompute = chrono::high_resolution_clock::now();
    precompute_all_tables();
    auto end_precompute = chrono::high_resolution_clock::now();

    cout << "Table precomputation time: "
         << chrono::duration_cast<chrono::microseconds>(end_precompute - start_precompute).count()
         << " microseconds" << endl;

    uint64_t key = Utils::generateRandom64();
    uint64_t iv = Utils::generateRandom64();
    Utils::printHex(key, "Key");
    Utils::printHex(iv, "IV ");

    // 保存密钥和IV
    vector<uint8_t> key_data(8), iv_data(8);
    for (int i = 0; i < 8; ++i)
    {
        key_data[i] = static_cast<uint8_t>((key >> (56 - 8 * i)) & 0xFF);
        iv_data[i] = static_cast<uint8_t>((iv >> (56 - 8 * i)) & 0xFF);
    }
    Utils::writeToFile("key.bin", key_data);
    Utils::writeToFile("iv.bin", iv_data);

    string filename;
    cout << "Please enter plaintext filename to encrypt:>>> ";
    cin >> filename;

    ifstream file(filename, ios::binary | ios::ate);
    if (!file)
    {
        cerr << "Error: cannot open file " << filename << endl;
        return 1;
    }

    size_t file_size = file.tellg();
    file.seekg(0);
    vector<uint8_t> plaintext(file_size);
    file.read(reinterpret_cast<char *>(plaintext.data()), file_size);
    file.close();

    cout << "Plaintext size: " << plaintext.size() << " bytes" << endl;

    // 实例化加密器
    DESCBC_Optimized des_cbc(key, iv);

    auto start_time = chrono::high_resolution_clock::now();
    vector<uint8_t> ciphertext = des_cbc.encrypt(plaintext);
    auto end_time = chrono::high_resolution_clock::now();
    auto duration = chrono::duration_cast<chrono::microseconds>(end_time - start_time);

    cout << "Encryption finished." << endl;
    cout << "Ciphertext size: " << ciphertext.size() << " bytes" << endl;
    cout << "Encryption time: " << duration.count() << " microseconds ("
         << duration.count() / 1000.0 << " ms)" << endl;

    double throughput = (plaintext.size() * 1000000.0) / (duration.count() * 1024 * 1024);
    cout << "Throughput: " << fixed << setprecision(2) << throughput << " MB/s" << endl;

    Utils::writeToFile("ciphertext.bin", ciphertext);
    cout << "Ciphertext saved to ciphertext.bin" << endl;

    return 0;
}