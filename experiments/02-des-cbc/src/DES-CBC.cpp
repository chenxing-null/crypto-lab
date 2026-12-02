/*
 * File Name: DES-Table.cpp
 * Author: crypto-lab
 * Build:  g++ -O3 DES-CBC.cpp -o des_cbc.exe
 * MSVC: cl /O2 /EHsc /Fe:des_cbc.exe DES-CBC.cpp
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

using namespace std;

// DES 常量定义
namespace DES
{
    // IP, FP, E, P, S_BOX, PC1, PC2, SHIFT_SCHEDULE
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

static uint64_t ip_lookup[8][256];
static uint64_t fp_lookup[8][256];
static uint64_t exp_lookup[4][256];

static uint64_t permute_u64_generic(uint64_t data, const int *table, int n)
{
    uint64_t result = 0;
    for (int i = 0; i < n; ++i)
    {
        if (data & (1ULL << (64 - table[i])))
            result |= (1ULL << (n - 1 - i));
    }
    return result;
}
static uint32_t permute_u32_generic(uint32_t data, const int *table, int n = 32)
{
    uint32_t res = 0;
    for (int i = 0; i < n; ++i)
    {
        int from = table[i];
        if (data & (1u << (32 - from)))
            res |= (1u << (n - 1 - i));
    }
    return res;
}

static void precompute_perm_tables()
{
    for (int pos = 0; pos < 8; ++pos)
    {
        int shift = 56 - 8 * pos;
        for (int b = 0; b < 256; ++b)
        {
            uint64_t data = (uint64_t(b) << shift);
            ip_lookup[pos][b] = permute_u64_generic(data, DES::IP, 64);
        }
    }
    for (int pos = 0; pos < 8; ++pos)
    {
        int shift = 56 - 8 * pos;
        for (int b = 0; b < 256; ++b)
        {
            uint64_t data = (uint64_t(b) << shift);
            fp_lookup[pos][b] = permute_u64_generic(data, DES::FP, 64);
        }
    }
    for (int pos = 0; pos < 4; ++pos)
    {
        int shift = 56 - 8 * pos;
        for (int b = 0; b < 256; ++b)
        {
            uint64_t data = (uint64_t(b) << shift);
            uint64_t val48 = permute_u64_generic(data, DES::E, 48);
            exp_lookup[pos][b] = val48;
        }
    }
}

class Utils
{
public:
    static uint64_t generateRandom64()
    {
        random_device rd;
        mt19937_64 gen(rd());
        uniform_int_distribution<uint64_t> dis;
        return dis(gen);
    }
    static void printHex(uint64_t data, const string &label)
    {
        cout << label << ": 0x" << hex << setw(16) << setfill('0') << data << dec << endl;
    }
    static void writeToFile(const string &filename, const vector<uint8_t> &data)
    {
        ofstream file(filename, ios::binary);
        file.write(reinterpret_cast<const char *>(data.data()), data.size());
        file.close();
    }
    static uint64_t expand32to48_fast(uint32_t r32)
    {
        uint8_t b0 = static_cast<uint8_t>((r32 >> 24) & 0xFF);
        uint8_t b1 = static_cast<uint8_t>((r32 >> 16) & 0xFF);
        uint8_t b2 = static_cast<uint8_t>((r32 >> 8) & 0xFF);
        uint8_t b3 = static_cast<uint8_t>(r32 & 0xFF);
        return exp_lookup[0][b0] | exp_lookup[1][b1] | exp_lookup[2][b2] | exp_lookup[3][b3];
    }
    static uint64_t apply_IP_fast(uint64_t block)
    {
        uint8_t b0 = static_cast<uint8_t>((block >> 56) & 0xFF);
        uint8_t b1 = static_cast<uint8_t>((block >> 48) & 0xFF);
        uint8_t b2 = static_cast<uint8_t>((block >> 40) & 0xFF);
        uint8_t b3 = static_cast<uint8_t>((block >> 32) & 0xFF);
        uint8_t b4 = static_cast<uint8_t>((block >> 24) & 0xFF);
        uint8_t b5 = static_cast<uint8_t>((block >> 16) & 0xFF);
        uint8_t b6 = static_cast<uint8_t>((block >> 8) & 0xFF);
        uint8_t b7 = static_cast<uint8_t>(block & 0xFF);
        return ip_lookup[0][b0] ^ ip_lookup[1][b1] ^ ip_lookup[2][b2] ^ ip_lookup[3][b3] ^ ip_lookup[4][b4] ^ ip_lookup[5][b5] ^ ip_lookup[6][b6] ^ ip_lookup[7][b7];
    }
    static uint64_t apply_FP_fast(uint64_t block)
    {
        uint8_t b0 = static_cast<uint8_t>((block >> 56) & 0xFF);
        uint8_t b1 = static_cast<uint8_t>((block >> 48) & 0xFF);
        uint8_t b2 = static_cast<uint8_t>((block >> 40) & 0xFF);
        uint8_t b3 = static_cast<uint8_t>((block >> 32) & 0xFF);
        uint8_t b4 = static_cast<uint8_t>((block >> 24) & 0xFF);
        uint8_t b5 = static_cast<uint8_t>((block >> 16) & 0xFF);
        uint8_t b6 = static_cast<uint8_t>((block >> 8) & 0xFF);
        uint8_t b7 = static_cast<uint8_t>(block & 0xFF);
        return fp_lookup[0][b0] ^ fp_lookup[1][b1] ^ fp_lookup[2][b2] ^ fp_lookup[3][b3] ^ fp_lookup[4][b4] ^ fp_lookup[5][b5] ^ fp_lookup[6][b6] ^ fp_lookup[7][b7];
    }
};

class DESTable
{
private:
    uint64_t subkeys[16];
    static uint64_t permute_pc1_or_pc2(uint64_t data, const int *table, int n)
    {
        return permute_u64_generic(data, table, n);
    }
    void generateSubkeys(uint64_t key)
    {
        uint64_t pc1 = permute_pc1_or_pc2(key, DES::PC1, 56);
        uint32_t left = static_cast<uint32_t>((pc1 >> 28) & 0x0FFFFFFF);
        uint32_t right = static_cast<uint32_t>(pc1 & 0x0FFFFFFF);
        for (int i = 0; i < 16; ++i)
        {
            left = ((left << DES::SHIFT_SCHEDULE[i]) & 0x0FFFFFFF) | (left >> (28 - DES::SHIFT_SCHEDULE[i]));
            right = ((right << DES::SHIFT_SCHEDULE[i]) & 0x0FFFFFFF) | (right >> (28 - DES::SHIFT_SCHEDULE[i]));
            uint64_t combined = (static_cast<uint64_t>(left) << 28) | right;
            subkeys[i] = permute_pc1_or_pc2(combined << 8, DES::PC2, 48);
        }
    }
    uint32_t feistel(uint32_t right, uint64_t subkey)
    {
        uint64_t expanded = Utils::expand32to48_fast(right);
        expanded ^= subkey;
        uint32_t sbox_output = 0;
        for (int i = 0; i < 8; ++i)
        {
            int box_num = 7 - i;
            uint8_t six_bits = static_cast<uint8_t>((expanded >> (6 * i)) & 0x3F);
            int row = ((six_bits & 0x20) >> 4) | (six_bits & 0x01);
            int col = (six_bits >> 1) & 0x0F;
            uint8_t sval = static_cast<uint8_t>(DES::S_BOX[box_num][row][col]);
            sbox_output |= (static_cast<uint32_t>(sval) << (4 * i));
        }
        return permute_u32_generic(sbox_output, DES::P, 32);
    }

public:
    DESTable(uint64_t key) { generateSubkeys(key); }
    uint64_t encryptBlock(uint64_t block)
    {
        block = Utils::apply_IP_fast(block);
        uint32_t left = static_cast<uint32_t>((block >> 32) & 0xFFFFFFFF);
        uint32_t right = static_cast<uint32_t>(block & 0xFFFFFFFF);
        for (int i = 0; i < 16; ++i)
        {
            uint32_t temp = right;
            right = left ^ feistel(right, subkeys[i]);
            left = temp;
        }
        uint64_t result = (static_cast<uint64_t>(right) << 32) | left;
        return Utils::apply_FP_fast(result);
    }
};

class DESCBC
{
private:
    DESTable des;
    uint64_t iv;

public:
    DESCBC(uint64_t key, uint64_t initialization_vector) : des(key), iv(initialization_vector) {}
    vector<uint8_t> encrypt(const vector<uint8_t> &plaintext)
    {
        vector<uint8_t> ciphertext;
        uint64_t previous_block = iv;
        vector<uint8_t> padded_data = plaintext;
        size_t padding = 8 - (padded_data.size() % 8);
        if (padding != 8)
            padded_data.insert(padded_data.end(), padding, static_cast<uint8_t>(padding));
        else
            padded_data.insert(padded_data.end(), 8, 0x08);
        for (size_t i = 0; i < padded_data.size(); i += 8)
        {
            uint64_t block = 0;
            for (int j = 0; j < 8; ++j)
                block = (block << 8) | padded_data[i + j];
            block ^= previous_block;
            uint64_t encrypted_block = des.encryptBlock(block);
            previous_block = encrypted_block;
            for (int j = 7; j >= 0; --j)
                ciphertext.push_back(static_cast<uint8_t>((encrypted_block >> (8 * j)) & 0xFF));
        }
        return ciphertext;
    }
};

int main()
{
    precompute_perm_tables();

    uint64_t key = Utils::generateRandom64();
    uint64_t iv = Utils::generateRandom64();
    Utils::printHex(key, "key:");
    Utils::printHex(iv, "iv: ");
    vector<uint8_t> key_data;
    for (int i = 7; i >= 0; --i)
        key_data.push_back(static_cast<uint8_t>((key >> (8 * i)) & 0xFF));
    Utils::writeToFile("key.bin", key_data);
    vector<uint8_t> iv_data;
    for (int i = 7; i >= 0; --i)
        iv_data.push_back(static_cast<uint8_t>((iv >> (8 * i)) & 0xFF));
    Utils::writeToFile("iv.bin", iv_data);

    string filename;
    cout << "Please enter plaintext filename to encrypt:>>> ";
    cin >> filename;
    ifstream file(filename, ios::binary);
    if (!file)
    {
        cerr << "Error: cannot open file " << filename << endl;
        return 1;
    }
    vector<uint8_t> plaintext((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
    file.close();
    cout << "Plaintext size: " << plaintext.size() << " bytes." << endl;

    DESCBC des_cbc(key, iv);

    auto start_time = chrono::high_resolution_clock::now();
    vector<uint8_t> ciphertext = des_cbc.encrypt(plaintext);
    auto end_time = chrono::high_resolution_clock::now();
    auto duration = chrono::duration_cast<chrono::microseconds>(end_time - start_time);

    cout << "Encryption finished." << endl;
    cout << "Ciphertext size: " << ciphertext.size() << " bytes" << endl;
    cout << "Encryption time: " << duration.count() << " microseconds (" << duration.count() / 1000.0 << " ms)" << endl;

    double throughput = (plaintext.size() * 1000000.0) / (duration.count() * 1024 * 1024);
    cout << "Throughput: " << fixed << setprecision(2) << throughput << " MB/s" << endl;

    Utils::writeToFile("ciphertext.bin", ciphertext);
    cout << "Ciphertext saved to ciphertext.bin" << endl;
    return 0;
}
