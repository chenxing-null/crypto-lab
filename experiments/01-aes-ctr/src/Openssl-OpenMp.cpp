/*
 * File Name: Openssl-OpenMp.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 -fopenmp Openssl-OpenMp.cpp -o openss_openmp.exe -lcrypto
 * MSVC: cl /O2 /openmp /EHsc /Fe:openssl_openmp.exe Openssl-OpenMp.cpp /link "libcrypto.lib" /LIBPATH:*******
 */

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <cstring>
#include <stdexcept>
#include <climits>

#ifdef _OPENMP
#include <omp.h>
#endif

using namespace std;

class PreciseOpenSSLBenchmark
{
private:
    uint8_t key[16];
    uint8_t iv[16];
    EVP_CIPHER_CTX *ctx;

    void InitializeCipher()
    {
        ctx = EVP_CIPHER_CTX_new();
        if (!ctx)
            throw runtime_error("Failed to create EVP context");

        if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("Failed to initialize cipher");
        }
    }

    // 将 add_blocks (作为 64-bit 值) 加到 iv（big-endian 128-bit）
    static void iv_add_blocks_be_full(uint8_t iv_out[16], uint64_t add_blocks)
    {
        // 把 add_blocks 加到 iv_out 的最低 64 位（iv_out[8..15] 表示低 64 位 big-endian）
        int i = 15;
        uint64_t carry = add_blocks;
        while (i >= 0 && carry)
        {
            uint8_t add_byte = (uint8_t)(carry & 0xFFULL);
            uint16_t sum = (uint16_t)iv_out[i] + (uint16_t)add_byte;
            iv_out[i] = (uint8_t)(sum & 0xFFU);
            carry = (carry >> 8) + (sum >> 8);
            --i;
        }
    }

public:
    PreciseOpenSSLBenchmark()
    {
        if (RAND_bytes(key, 16) != 1)
            throw runtime_error("Failed to generate key");
        if (RAND_bytes(iv, 16) != 1)
            throw runtime_error("Failed to generate IV");
        InitializeCipher();
    }

    PreciseOpenSSLBenchmark(const uint8_t *user_key, const uint8_t *user_iv)
    {
        memcpy(key, user_key, 16);
        memcpy(iv, user_iv, 16);
        InitializeCipher();
    }

    ~PreciseOpenSSLBenchmark()
    {
        if (ctx)
            EVP_CIPHER_CTX_free(ctx);
    }

    // 精确测试单个数据块的加密时间 — 维持原实现
    long long BenchmarkSingleBlock(const vector<uint8_t> &plaintext, int iterations = 1000)
    {
        if (plaintext.empty())
            return 0;

        vector<uint8_t> ciphertext(plaintext.size());
        long long total_time = 0;

        for (int i = 0; i < iterations; i++)
        {
            // 重置IV以确保每次加密相同
            if (EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv) != 1)
            {
                throw runtime_error("Failed to reinitialize IV");
            }

            auto start = chrono::high_resolution_clock::now();

            int len;
            if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), (int)plaintext.size()) != 1)
            {
                throw runtime_error("Encryption failed");
            }

            int final_len;
            if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &final_len) != 1)
            {
                throw runtime_error("Final encryption failed");
            }

            auto end = chrono::high_resolution_clock::now();
            total_time += chrono::duration_cast<chrono::nanoseconds>(end - start).count();
        }

        return total_time / iterations; // 返回平均纳秒数
    }

    // 测试不同数据块大小的性能（仿照openssl speed） — 保持原实现
    void BenchmarkMultipleSizes(int seconds = 3)
    {
        vector<size_t> block_sizes = {16, 64, 256, 1024, 8192, 16384};

        cout << "OpenSSL AES-128-CTR Performance Benchmark" << endl;
        cout << "=========================================" << endl;
        cout << "Block Size |    Time (ns) |  Throughput (MB/s)" << endl;
        cout << "-----------------------------------------" << endl;

        for (size_t block_size : block_sizes)
        {
            vector<uint8_t> test_data(block_size, 0xAA); // 测试数据

            auto start_time = chrono::steady_clock::now();
            long long operations = 0;

            // 运行指定时间
            while (chrono::duration_cast<chrono::seconds>(
                       chrono::steady_clock::now() - start_time)
                       .count() < seconds)
            {

                // 重置IV
                EVP_EncryptInit_ex(ctx, NULL, NULL, NULL, iv);

                int len;
                vector<uint8_t> ciphertext(block_size);
                EVP_EncryptUpdate(ctx, ciphertext.data(), &len, test_data.data(), (int)block_size);
                EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len);

                operations++;
            }

            auto end_time = chrono::steady_clock::now();
            auto duration_ns = chrono::duration_cast<chrono::nanoseconds>(end_time - start_time).count();

            double avg_time_per_op = duration_ns / (double)operations;
            double throughput = (operations * block_size * 1e9) / (duration_ns * 1024 * 1024);

            cout << setw(10) << block_size << " | "
                 << setw(12) << fixed << setprecision(2) << avg_time_per_op << " | "
                 << setw(15) << fixed << setprecision(2) << throughput << endl;
        }
    }

    // 原始单线程文件加密（保持原实现的时间口径：返回 microseconds）
    long long BenchmarkFileEncryption(const vector<uint8_t> &file_data)
    {
        vector<uint8_t> ciphertext(file_data.size());

        // 重置上下文
        if (EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, key, iv) != 1)
        {
            throw runtime_error("Failed to reinitialize cipher");
        }

        // 使用wall-clock时间（类似 -elapsed 选项）
        auto start = chrono::steady_clock::now();

        int len;
        if (file_data.size() > 0)
        {
            if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, file_data.data(), (int)file_data.size()) != 1)
            {
                throw runtime_error("Encryption update failed");
            }
        }

        int final_len;
        if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &final_len) != 1)
        {
            throw runtime_error("Encryption final failed");
        }

        auto end = chrono::steady_clock::now();

        return chrono::duration_cast<chrono::microseconds>(end - start).count();
    }

    // -----------------------
    // 使用 OpenMP 并行（16 线程）对文件进行分段并行加密
    // 返回值：总加密用时（microseconds），时间统计口径与 BenchmarkFileEncryption 一致
    // -----------------------
    long long BenchmarkFileEncryptionOpenMP16(const vector<uint8_t> &file_data)
    {
        const unsigned num_threads = 16u;

        size_t total = file_data.size();
        if (total == 0)
            return 0;

        vector<uint8_t> ciphertext(total);

        // 计算每线程块大小（向上取整并对齐到 16 字节）
        size_t base_chunk = (total + num_threads - 1) / num_threads;
        size_t chunk_bytes = ((base_chunk + 15) / 16) * 16; // 向上对齐 16 字节

        // 错误标志（线程内若失败则置位）
        volatile bool thread_error = false;

#ifdef _OPENMP
        omp_set_num_threads((int)num_threads);
#endif

        // 计时开始（与原来保持一致）
        auto start = chrono::steady_clock::now();

        // OpenMP 并行 for，每个迭代处理一个段
#pragma omp parallel for schedule(static) num_threads((int)num_threads)
        for (int t = 0; t < (int)num_threads; ++t)
        {
            if (thread_error)
                continue; // 早退（若其他线程发现错误）
            size_t start_idx = (size_t)t * chunk_bytes;
            if (start_idx >= total)
                continue;
            size_t end_idx = std::min(total, start_idx + chunk_bytes);
            size_t len = end_idx - start_idx;

            // 计算该段的初始 IV： base_iv + (start_idx / 16)
            uint8_t iv_thread[16];
            memcpy(iv_thread, iv, 16);
            uint64_t start_block = start_idx / 16;
            iv_add_blocks_be_full(iv_thread, start_block);

            // 每线程单独创建 ctx
            EVP_CIPHER_CTX *local_ctx = EVP_CIPHER_CTX_new();
            if (!local_ctx)
            {
                thread_error = true;
                continue;
            }
            if (EVP_EncryptInit_ex(local_ctx, EVP_aes_128_ctr(), NULL, key, iv_thread) != 1)
            {
                EVP_CIPHER_CTX_free(local_ctx);
                thread_error = true;
                continue;
            }

            // 为了保险，若 len > INT_MAX，则循环分片调用 EVP_EncryptUpdate
            size_t processed = 0;
            while (processed < len && !thread_error)
            {
                size_t to_proc = std::min((size_t)INT_MAX, len - processed);
                int outlen = 0;
                if (to_proc > 0)
                {
                    if (EVP_EncryptUpdate(local_ctx,
                                          ciphertext.data() + start_idx + processed,
                                          &outlen,
                                          file_data.data() + start_idx + processed,
                                          (int)to_proc) != 1)
                    {
                        thread_error = true;
                        break;
                    }
                }
                processed += to_proc;
            }

            if (!thread_error)
            {
                int finallen = 0;
                if (EVP_EncryptFinal_ex(local_ctx, ciphertext.data() + start_idx + processed, &finallen) != 1)
                {
                    thread_error = true;
                }
            }

            EVP_CIPHER_CTX_free(local_ctx);
        } // end parallel for

        auto end = chrono::steady_clock::now();

        if (thread_error)
        {
            throw runtime_error("One or more threads failed during OpenMP encryption");
        }

        return chrono::duration_cast<chrono::microseconds>(end - start).count();
    }
};

int main()
{
    try
    {
        // 测试1: 使用openssl speed风格的基准测试（单线程逻辑保持不变）
        PreciseOpenSSLBenchmark bench1;
        cout << "=== OpenSSL Speed Style Benchmark ===" << endl;
        bench1.BenchmarkMultipleSizes(3);

        cout << endl
             << "=== File Encryption Benchmark (OpenMP 16 threads) ===" << endl;

        // 测试2: 文件加密测试（使用 OpenMP 16 线程）
        string filename;
        cout << "Please enter the file name you want to encrypt >>> ";
        cin >> filename;

        vector<uint8_t> file_data = [&]()
        {
            ifstream file(filename, ios::binary);
            if (!file)
                throw runtime_error("无法打开文件: " + filename);
            file.seekg(0, ios::end);
            size_t size = (size_t)file.tellg();
            file.seekg(0, ios::beg);
            vector<uint8_t> buffer(size);
            if (size > 0)
                file.read(reinterpret_cast<char *>(buffer.data()), (streamsize)size);
            return buffer;
        }();

        cout << "File size: " << file_data.size() << " bytes" << endl;

        PreciseOpenSSLBenchmark bench2;
        long long encryption_time = bench2.BenchmarkFileEncryptionOpenMP16(file_data);

        cout << "Precise Encryption time: " << encryption_time << " microseconds" << endl;
        cout << "Throughput: " << fixed << setprecision(2)
             << (file_data.size() * 1000000.0) / (encryption_time * 1024 * 1024) << " MB/s" << endl;
    }
    catch (const exception &e)
    {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }

    return 0;
}
