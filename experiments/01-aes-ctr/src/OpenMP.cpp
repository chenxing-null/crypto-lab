/*
 * File Name: OpenMp.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 -fopenmp OpenMp.cpp -o openmp.exe
 * MSVC: cl /O2 /openmp /EHsc /Fe:openmp.exe OpenMp.cpp
 */

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <algorithm>
#include <omp.h>

using namespace std;

class AES128_CTR
{
private:
    uint8_t key[16];
    uint8_t counter[16];
    uint8_t keySchedule[176];

    // S-box
    const uint8_t sbox[256] = {
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16};

    // Rcon table
    const uint8_t Rcon[11] = {
        0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36};

    void KeyExpansion(const uint8_t *key)
    {
        uint32_t temp;

        // First 16 bytes are the original key
        for (int i = 0; i < 4; i++)
        {
            keySchedule[i * 4] = key[i * 4];
            keySchedule[i * 4 + 1] = key[i * 4 + 1];
            keySchedule[i * 4 + 2] = key[i * 4 + 2];
            keySchedule[i * 4 + 3] = key[i * 4 + 3];
        }

        // Generate the rest of the key schedule
        for (int i = 4; i < 44; i++)
        {
            temp = *((uint32_t *)&keySchedule[(i - 1) * 4]);

            if (i % 4 == 0)
            {
                // RotWord
                temp = (temp >> 8) | (temp << 24);

                // SubWord
                uint8_t *bytes = (uint8_t *)&temp;
                bytes[0] = sbox[bytes[0]];
                bytes[1] = sbox[bytes[1]];
                bytes[2] = sbox[bytes[2]];
                bytes[3] = sbox[bytes[3]];

                // XOR with Rcon
                bytes[0] ^= Rcon[i / 4];
            }

            *((uint32_t *)&keySchedule[i * 4]) = *((uint32_t *)&keySchedule[(i - 4) * 4]) ^ temp;
        }
    }

    void SubBytes(uint8_t *state)
    {
        for (int i = 0; i < 16; i++)
        {
            state[i] = sbox[state[i]];
        }
    }

    void ShiftRows(uint8_t *state)
    {
        uint8_t temp;

        // Row 1: shift left 1
        temp = state[1];
        state[1] = state[5];
        state[5] = state[9];
        state[9] = state[13];
        state[13] = temp;

        // Row 2: shift left 2
        temp = state[2];
        state[2] = state[10];
        state[10] = temp;
        temp = state[6];
        state[6] = state[14];
        state[14] = temp;

        // Row 3: shift left 3 (or right 1)
        temp = state[15];
        state[15] = state[11];
        state[11] = state[7];
        state[7] = state[3];
        state[3] = temp;
    }

    uint8_t gf_mult(uint8_t a, uint8_t b)
    {
        uint8_t p = 0;
        for (int i = 0; i < 8; i++)
        {
            if (b & 1)
                p ^= a;
            bool hi_bit = a & 0x80;
            a <<= 1;
            if (hi_bit)
                a ^= 0x1B;
            b >>= 1;
        }
        return p;
    }

    void MixColumns(uint8_t *state)
    {
        uint8_t temp[16];

        for (int i = 0; i < 4; i++)
        {
            temp[i * 4] = gf_mult(0x02, state[i * 4]) ^ gf_mult(0x03, state[i * 4 + 1]) ^ state[i * 4 + 2] ^ state[i * 4 + 3];
            temp[i * 4 + 1] = state[i * 4] ^ gf_mult(0x02, state[i * 4 + 1]) ^ gf_mult(0x03, state[i * 4 + 2]) ^ state[i * 4 + 3];
            temp[i * 4 + 2] = state[i * 4] ^ state[i * 4 + 1] ^ gf_mult(0x02, state[i * 4 + 2]) ^ gf_mult(0x03, state[i * 4 + 3]);
            temp[i * 4 + 3] = gf_mult(0x03, state[i * 4]) ^ state[i * 4 + 1] ^ state[i * 4 + 2] ^ gf_mult(0x02, state[i * 4 + 3]);
        }

        for (int i = 0; i < 16; i++)
        {
            state[i] = temp[i];
        }
    }

    void AddRoundKey(uint8_t *state, const uint8_t *roundKey)
    {
        for (int i = 0; i < 16; i++)
        {
            state[i] ^= roundKey[i];
        }
    }

    void EncryptBlock(uint8_t *input, uint8_t *output)
    {
        uint8_t state[16];

        // Copy input to state
        for (int i = 0; i < 16; i++)
        {
            state[i] = input[i];
        }

        // Initial round
        AddRoundKey(state, &keySchedule[0]);

        // Main rounds
        for (int round = 1; round < 10; round++)
        {
            SubBytes(state);
            ShiftRows(state);
            MixColumns(state);
            AddRoundKey(state, &keySchedule[round * 16]);
        }

        // Final round
        SubBytes(state);
        ShiftRows(state);
        AddRoundKey(state, &keySchedule[10 * 16]);

        // Copy state to output
        for (int i = 0; i < 16; i++)
        {
            output[i] = state[i];
        }
    }

    void CalculateCounter(uint8_t *local_counter, uint64_t block_index)
    {
        uint64_t carry = block_index;

        // 128-bit big-endian ???:?? block_index,???????
        for (int j = 15; j >= 0 && carry != 0; j--)
        {
            uint16_t sum = (uint16_t)local_counter[j] + (uint16_t)(carry & 0xFF);
            local_counter[j] = (uint8_t)(sum & 0xFF);
            carry = (carry >> 8) + (sum >> 8);
        }
    }

    void ProcessSingleBlock(const uint8_t *input, uint8_t *output,
                            const uint8_t *base_counter, size_t block_index)
    {
        uint8_t local_counter[16];
        uint8_t local_keystream[16];

        // 复制基础计数器
        copy(base_counter, base_counter + 16, local_counter);

        // 计算当前块的计数器值
        CalculateCounter(local_counter, block_index);

        // 加密计数器生成密钥流
        EncryptBlock(local_counter, local_keystream);

        // XOR操作
        for (int j = 0; j < 16; j++)
        {
            output[block_index * 16 + j] = input[block_index * 16 + j] ^ local_keystream[j];
        }
    }

    void ProcessRemainingBytes(const uint8_t *input, uint8_t *output,
                               size_t blocks, size_t remainder)
    {
        uint8_t local_counter[16];
        uint8_t keystream[16];

        copy(counter, counter + 16, local_counter);
        CalculateCounter(local_counter, blocks);
        EncryptBlock(local_counter, keystream);

        for (size_t j = 0; j < remainder; j++)
        {
            output[blocks * 16 + j] = input[blocks * 16 + j] ^ keystream[j];
        }
    }

public:
    AES128_CTR(const uint8_t *userKey, const uint8_t *iv)
    {
        // Copy key and IV
        for (int i = 0; i < 16; i++)
        {
            key[i] = userKey[i];
            counter[i] = iv[i];
        }

        // Generate key schedule
        KeyExpansion(key);
    }

    void ProcessCTR(const uint8_t *input, uint8_t *output, size_t length)
    {
        size_t blocks = length / 16;
        size_t remainder = length % 16;

        // 预计算基础计数器的副本（避免在并行区域内重复复制）
        uint8_t base_counter[16];
        copy(counter, counter + 16, base_counter);

        // 统一使用OpenMP static固定调度（因为CTR工作模式每一块的大小一致）
#pragma omp parallel for schedule(static)
        for (int i = 0; i < blocks; i++)
        {
            ProcessSingleBlock(input, output, base_counter, i);
        }

        // 处理剩余字节（串行方式）
        if (remainder > 0)
        {
            ProcessRemainingBytes(input, output, blocks, remainder);
        }
    }
};

vector<uint8_t> ReadFile(const string &filename)
{
    ifstream file(filename, ios::binary);
    if (!file)
    {
        throw runtime_error("无法打开文件: " + filename);
    }

    file.seekg(0, ios::end);
    size_t size = file.tellg();
    file.seekg(0, ios::beg);

    vector<uint8_t> buffer(size);
    file.read(reinterpret_cast<char *>(buffer.data()), size);

    return buffer;
}

void WriteFile(const string &filename, const vector<uint8_t> &data)
{
    ofstream file(filename, ios::binary);
    if (!file)
    {
        throw runtime_error("无法创建文件: " + filename);
    }

    file.write(reinterpret_cast<const char *>(data.data()), data.size());
}

void GenerateRandomBytes(uint8_t *buffer, size_t length)
{
    // 伪随机数发生器， 参照CTF赛题完成
    static unsigned int seed = static_cast<unsigned int>(chrono::system_clock::now().time_since_epoch().count());
    for (size_t i = 0; i < length; i++)
    {
        seed = seed * 1103515245 + 12345;
        buffer[i] = (seed >> 16) & 0xFF;
    }
}

string BytesToHex(const vector<uint8_t> &bytes)
{
    stringstream ss;
    ss << hex << setfill('0');
    for (uint8_t byte : bytes)
    {
        ss << setw(2) << static_cast<int>(byte);
    }
    return ss.str();
}

int main()
{
    try
    {
        // 设置OpenMP线程数 我的计算机硬件正常可支持16的线程数
        int max_threads = omp_get_max_threads();
        omp_set_num_threads(max_threads);
        cout << "Number of threads used: " << max_threads << endl;

        // 获取文件名
        string filename;
        cout << "Please enter the file name you want to encrypt >>> ";
        cin >> filename;

        // 读取文件内容
        vector<uint8_t> plaintext = ReadFile(filename);
        cout << "The size of the file: " << plaintext.size() << " Byte" << endl;
        cout << "The number of blocks: " << (plaintext.size() + 15) / 16 << endl;

        // 生成随机密钥和IV -- 16-Byte
        uint8_t key[16];
        uint8_t iv[16];
        GenerateRandomBytes(key, 16);
        GenerateRandomBytes(iv, 16);

        cout << "KEY: " << BytesToHex(vector<uint8_t>(key, key + 16)) << endl;
        cout << "IV :  " << BytesToHex(vector<uint8_t>(iv, iv + 16)) << endl;

        // 创建AES-CTR实例
        AES128_CTR aes(key, iv);

        // 加密
        vector<uint8_t> ciphertext(plaintext.size());

        // 其他部件可供大家自行修改，此处一定要保证中间除了加密，不要有别的操作，保证计时准确性
        auto start_time = chrono::high_resolution_clock::now();
        aes.ProcessCTR(plaintext.data(), ciphertext.data(), plaintext.size());
        auto end_time = chrono::high_resolution_clock::now();

        // 计算加密时间
        auto duration = chrono::duration_cast<chrono::microseconds>(end_time - start_time);

        cout << "Encryption time: " << duration.count() << " microseconds (" << duration.count() / 1000.0 << " ms)" << endl;

        // 计算吞吐量
        double throughput = (plaintext.size() * 1000000.0) / (duration.count() * 1024 * 1024);
        cout << "Throughput: " << fixed << setprecision(2) << throughput << " MB/s" << endl;

        cout << "Encryption completed!" << endl;

        WriteFile("ciphertext.txt", ciphertext);

        // 保存KEY和IV
        ofstream keyfile("key_iv.bin", ios::binary);
        keyfile.write(reinterpret_cast<const char *>(key), 16);
        keyfile.write(reinterpret_cast<const char *>(iv), 16);
    }
    catch (const exception &e)
    {
        cerr << "错误: " << e.what() << endl;
        return 1;
    }

    return 0;
}