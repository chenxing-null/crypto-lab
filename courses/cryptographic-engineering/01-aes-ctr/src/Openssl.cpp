/*
 * File Name: Openssl.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 -o openssl.exe Openssl.cpp -lcrypto
 * MSVC: cl /O2 /EHsc /Fe:openssl.exe Openssl.cpp /link "libcrypto.lib" /LIBPATH:******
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

public:
    PreciseOpenSSLBenchmark()
    {
        // 生成随机密钥和IV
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

    // 精确测试单个数据块的加密时间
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
            if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, plaintext.data(), plaintext.size()) != 1)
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

    // 严格测试文件加密时间（使用-elapsed类似的方法）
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
        if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, file_data.data(), file_data.size()) != 1)
        {
            throw runtime_error("Encryption update failed");
        }

        int final_len;
        if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &final_len) != 1)
        {
            throw runtime_error("Encryption final failed");
        }

        auto end = chrono::steady_clock::now();

        return chrono::duration_cast<chrono::microseconds>(end - start).count();
    }
};

int main()
{
    try
    {
        string filename;
        cout << "Please enter the file name you want to encrypt >>> ";
        cin >> filename;

        vector<uint8_t> file_data = [&]()
        {
            ifstream file(filename, ios::binary);
            if (!file)
                throw runtime_error("无法打开文件: " + filename);
            file.seekg(0, ios::end);
            size_t size = file.tellg();
            file.seekg(0, ios::beg);
            vector<uint8_t> buffer(size);
            file.read(reinterpret_cast<char *>(buffer.data()), size);
            return buffer;
        }();

        cout << "File size: " << file_data.size() << " bytes" << endl;

        PreciseOpenSSLBenchmark bench2;
        long long encryption_time = bench2.BenchmarkFileEncryption(file_data);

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