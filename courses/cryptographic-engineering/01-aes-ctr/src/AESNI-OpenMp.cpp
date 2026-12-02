/*
 * File Name: AESNI-OpenMp.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 -maes -mpclmul -msse4.1 -fopenmp AESNI-OpenMp.cpp -o aesni_openmp.exe
 * MSVC: cl /O2 /openmp /EHsc /Fe:aesni_openmp.exe AESNI-OpenMp.cpp
 */

#include <immintrin.h>
#include <wmmintrin.h>
#include <emmintrin.h>
#include <smmintrin.h>

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <cstring>
#include <stdexcept>
#include <cstdint>
#include <algorithm>

#ifdef _OPENMP
#include <omp.h>
#endif

using namespace std;

static inline uint64_t be64_to_u64(const uint8_t *b)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i)
        v = (v << 8) | b[i];
    return v;
}
static inline void u64_to_be64(uint8_t *b, uint64_t v)
{
    for (int i = 7; i >= 0; --i)
    {
        b[i] = (uint8_t)(v & 0xFF);
        v >>= 8;
    }
}

static inline void add_u128_be(uint8_t ctr[16], uint64_t n)
{
    uint64_t low = be64_to_u64(ctr + 8);
    uint64_t newlow = low + n;
    uint64_t carry = (newlow < low) ? 1ULL : 0ULL;
    u64_to_be64(ctr + 8, newlow);

    if (carry)
    {
        uint64_t high = be64_to_u64(ctr + 0);
        high += carry;
        u64_to_be64(ctr + 0, high);
    }
}

static inline void increment_be(uint8_t ctr[16])
{
    for (int i = 15; i >= 0; --i)
    {
        if (++ctr[i] != 0)
            break;
    }
}

static inline void AES_128_Key_Expansion(const uint8_t *userKey, __m128i *roundKeys /* 11 entries */)
{
    __m128i temp1, temp2;
    temp1 = _mm_loadu_si128((const __m128i *)userKey);
    roundKeys[0] = temp1;

    // 第1轮：rcon = 0x01
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x01);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[1] = temp1;

    // 第2轮：rcon = 0x02
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x02);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[2] = temp1;

    // 第3轮：rcon = 0x04
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x04);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[3] = temp1;

    // 第4轮：rcon = 0x08
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x08);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[4] = temp1;

    // 第5轮：rcon = 0x10
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x10);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[5] = temp1;

    // 第6轮：rcon = 0x20
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x20);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[6] = temp1;

    // 第7轮：rcon = 0x40
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x40);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[7] = temp1;

    // 第8轮：rcon = 0x80
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x80);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[8] = temp1;

    // 第9轮：rcon = 0x1B
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x1B);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[9] = temp1;

    // 第10轮：rcon = 0x36
    temp2 = _mm_aeskeygenassist_si128(temp1, 0x36);
    temp2 = _mm_shuffle_epi32(temp2, _MM_SHUFFLE(3, 3, 3, 3));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, _mm_slli_si128(temp1, 4));
    temp1 = _mm_xor_si128(temp1, temp2);
    roundKeys[10] = temp1;
}

static inline __m128i aes128_encrypt_block(__m128i block, const __m128i *rk)
{
    __m128i tmp = _mm_xor_si128(block, rk[0]);
    tmp = _mm_aesenc_si128(tmp, rk[1]);
    tmp = _mm_aesenc_si128(tmp, rk[2]);
    tmp = _mm_aesenc_si128(tmp, rk[3]);
    tmp = _mm_aesenc_si128(tmp, rk[4]);
    tmp = _mm_aesenc_si128(tmp, rk[5]);
    tmp = _mm_aesenc_si128(tmp, rk[6]);
    tmp = _mm_aesenc_si128(tmp, rk[7]);
    tmp = _mm_aesenc_si128(tmp, rk[8]);
    tmp = _mm_aesenc_si128(tmp, rk[9]);
    tmp = _mm_aesenclast_si128(tmp, rk[10]);
    return tmp;
}

class AES128_CTR_AESNI
{
private:
    __m128i roundKeys[11];
    uint8_t iv_counter[16];

public:
    AES128_CTR_AESNI(const uint8_t *userKey, const uint8_t *iv)
    {
        memcpy(iv_counter, iv, 16);
        AES_128_Key_Expansion(userKey, roundKeys);
    }

    void ProcessCTR(const uint8_t *input, uint8_t *output, size_t length)
    {
        const size_t blockBytes = 16;
        size_t blocks = length / blockBytes;
        size_t rem = length % blockBytes;

        constexpr size_t CHUNK_BLOCKS = 4096;

        if (blocks == 0)
        {
            uint8_t ctr_tmp[16];
            memcpy(ctr_tmp, iv_counter, 16);
            add_u128_be(ctr_tmp, 0);
            __m128i in = _mm_loadu_si128((const __m128i *)ctr_tmp);
            __m128i enc = aes128_encrypt_block(in, roundKeys);
            uint8_t ks[16];
            _mm_storeu_si128((__m128i *)ks, enc);
            for (size_t i = 0; i < rem; ++i)
                output[i] = input[i] ^ ks[i];
            add_u128_be(iv_counter, 1);
            return;
        }

#pragma omp parallel for schedule(static)
        for (size_t chunkStart = 0; chunkStart < blocks; chunkStart += CHUNK_BLOCKS)
        {
            // 每一个线程开始的计数器的值为 iv_counter + chunkStart
            uint8_t local_ctr[16];
            memcpy(local_ctr, iv_counter, 16);
            add_u128_be(local_ctr, (uint64_t)chunkStart);

            size_t chunkSize = std::min(CHUNK_BLOCKS, blocks - chunkStart);

            size_t bi = 0;
            for (; bi + 3 < chunkSize; bi += 4)
            {
                uint8_t c0[16], c1[16], c2[16], c3[16];
                memcpy(c0, local_ctr, 16);
                increment_be(local_ctr);
                memcpy(c1, local_ctr, 16);
                increment_be(local_ctr);
                memcpy(c2, local_ctr, 16);
                increment_be(local_ctr);
                memcpy(c3, local_ctr, 16);
                increment_be(local_ctr);

                __m128i v0 = _mm_loadu_si128((const __m128i *)c0);
                __m128i v1 = _mm_loadu_si128((const __m128i *)c1);
                __m128i v2 = _mm_loadu_si128((const __m128i *)c2);
                __m128i v3 = _mm_loadu_si128((const __m128i *)c3);

                v0 = aes128_encrypt_block(v0, roundKeys);
                v1 = aes128_encrypt_block(v1, roundKeys);
                v2 = aes128_encrypt_block(v2, roundKeys);
                v3 = aes128_encrypt_block(v3, roundKeys);

                size_t globalBlockIndex = chunkStart + bi;
                size_t outOff = globalBlockIndex * blockBytes;

                __m128i in0 = _mm_loadu_si128((const __m128i *)(input + outOff));
                __m128i in1 = _mm_loadu_si128((const __m128i *)(input + outOff + 16));
                __m128i in2 = _mm_loadu_si128((const __m128i *)(input + outOff + 32));
                __m128i in3 = _mm_loadu_si128((const __m128i *)(input + outOff + 48));

                _mm_storeu_si128((__m128i *)(output + outOff), _mm_xor_si128(in0, v0));
                _mm_storeu_si128((__m128i *)(output + outOff + 16), _mm_xor_si128(in1, v1));
                _mm_storeu_si128((__m128i *)(output + outOff + 32), _mm_xor_si128(in2, v2));
                _mm_storeu_si128((__m128i *)(output + outOff + 48), _mm_xor_si128(in3, v3));
            }

            for (; bi < chunkSize; ++bi)
            {
                uint8_t c0[16];
                memcpy(c0, local_ctr, 16);
                increment_be(local_ctr);

                __m128i v0 = _mm_loadu_si128((const __m128i *)c0);
                v0 = aes128_encrypt_block(v0, roundKeys);
                size_t globalBlockIndex = chunkStart + bi;
                size_t outOff = globalBlockIndex * blockBytes;
                __m128i in0 = _mm_loadu_si128((const __m128i *)(input + outOff));
                _mm_storeu_si128((__m128i *)(output + outOff), _mm_xor_si128(in0, v0));
            }
        } // end parallel

        if (rem > 0)
        {
            uint8_t last_ctr[16];
            memcpy(last_ctr, iv_counter, 16);
            add_u128_be(last_ctr, (uint64_t)blocks);

            __m128i v = _mm_loadu_si128((const __m128i *)last_ctr);
            v = aes128_encrypt_block(v, roundKeys);
            uint8_t ks[16];
            _mm_storeu_si128((__m128i *)ks, v);

            size_t outOff = blocks * blockBytes;
            for (size_t i = 0; i < rem; ++i)
                output[outOff + i] = input[outOff + i] ^ ks[i];
        }

        add_u128_be(iv_counter, (uint64_t)blocks + (rem ? 1ULL : 0ULL));
    }
};

// 文件处理函数
vector<uint8_t> ReadFile(const string &filename)
{
    ifstream file(filename, ios::binary);
    if (!file)
        throw runtime_error("无法打开文件: " + filename);
    file.seekg(0, ios::end);
    size_t size = (size_t)file.tellg();
    file.seekg(0, ios::beg);
    vector<uint8_t> buffer(size);
    file.read(reinterpret_cast<char *>(buffer.data()), size);
    return buffer;
}
void WriteFile(const string &filename, const vector<uint8_t> &data)
{
    ofstream file(filename, ios::binary);
    if (!file)
        throw runtime_error("无法创建文件: " + filename);
    file.write(reinterpret_cast<const char *>(data.data()), data.size());
}
void GenerateRandomBytes(uint8_t *buffer, size_t length)
{
    static unsigned int seed = (unsigned int)chrono::system_clock::now().time_since_epoch().count();
    for (size_t i = 0; i < length; ++i)
    {
        seed = seed * 1103515245 + 12345;
        buffer[i] = (seed >> 16) & 0xFF;
    }
}
string BytesToHex(const vector<uint8_t> &bytes)
{
    stringstream ss;
    ss << hex << setfill('0');
    for (uint8_t b : bytes)
        ss << setw(2) << (int)b;
    return ss.str();
}

int main()
{
    try
    {
        string filename;
        cout << "Please enter the file name you want to encrypt >>> ";
        cin >> filename;

        vector<uint8_t> plaintext = ReadFile(filename);
        cout << "The size of the file: " << plaintext.size() << " Byte" << endl;

        uint8_t key[16] = {0};
        uint8_t iv[16] = {0};

        GenerateRandomBytes(key, 16);
        GenerateRandomBytes(iv, 16);

        cout << "KEY: " << BytesToHex(vector<uint8_t>(key, key + 16)) << endl;
        cout << "IV :  " << BytesToHex(vector<uint8_t>(iv, iv + 16)) << endl;

        AES128_CTR_AESNI aes(key, iv);

        vector<uint8_t> ciphertext(plaintext.size());

        auto start_time = chrono::high_resolution_clock::now();
        aes.ProcessCTR(plaintext.data(), ciphertext.data(), plaintext.size());
        auto end_time = chrono::high_resolution_clock::now();

        auto duration = chrono::duration_cast<chrono::microseconds>(end_time - start_time);
        cout << "Encryption time: " << duration.count() << " microseconds (" << duration.count() / 1000.0 << " ms)" << endl;
        double throughput = (plaintext.size() * 1000000.0) / (duration.count() * 1024 * 1024);
        cout << "Throughput: " << fixed << setprecision(2) << throughput << " MB/s" << endl;

        WriteFile("ciphertext.bin", ciphertext);

        ofstream keyfile("key_iv.bin", ios::binary);
        keyfile.write(reinterpret_cast<const char *>(key), 16);
        keyfile.write(reinterpret_cast<const char *>(iv), 16);
        cout << "Encryption completed!" << endl;
    }
    catch (const exception &e)
    {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }
    return 0;
}
