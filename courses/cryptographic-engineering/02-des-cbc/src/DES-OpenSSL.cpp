/*
 * File Name: Openssl.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 DES-OpenSSL.cpp -o des_openssl.exe -lcrypto
 * MSVC: cl /O2 /EHsc /Fe:des_openssl.exe DES-OpenSSL.cpp /link "libcrypto.lib" /LIBPATH:******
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
#include <openssl/provider.h>

using namespace std;

class PreciseOpenSSLBenchmark
{
private:
    uint8_t key[8]; // DES密钥为8字节
    uint8_t iv[8];  // DES IV为8字节
    EVP_CIPHER_CTX *ctx;
    OSSL_PROVIDER *legacy_provider;
    OSSL_PROVIDER *default_provider;

    void InitializeCipher()
    {
        // 加载legacy provider以支持DES
        legacy_provider = OSSL_PROVIDER_load(NULL, "legacy");
        if (legacy_provider == NULL)
        {
            throw runtime_error("Failed to load legacy provider");
        }

        default_provider = OSSL_PROVIDER_load(NULL, "default");
        if (default_provider == NULL)
        {
            OSSL_PROVIDER_unload(legacy_provider);
            throw runtime_error("Failed to load default provider");
        }

        ctx = EVP_CIPHER_CTX_new();
        if (!ctx)
        {
            OSSL_PROVIDER_unload(legacy_provider);
            OSSL_PROVIDER_unload(default_provider);
            throw runtime_error("Failed to create EVP context");
        }

        if (EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, key, iv) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            OSSL_PROVIDER_unload(legacy_provider);
            OSSL_PROVIDER_unload(default_provider);
            throw runtime_error("Failed to initialize cipher");
        }
    }

public:
    PreciseOpenSSLBenchmark() : legacy_provider(NULL), default_provider(NULL)
    {
        // 生成随机密钥和IV
        if (RAND_bytes(key, 8) != 1)
            throw runtime_error("Failed to generate key");
        if (RAND_bytes(iv, 8) != 1)
            throw runtime_error("Failed to generate IV");

        // 输出生成的密钥和IV（用于验证）
        cout << "Generated Key: ";
        for (int i = 0; i < 8; i++)
        {
            cout << hex << setw(2) << setfill('0') << (int)key[i];
        }
        cout << endl;

        cout << "Generated IV: ";
        for (int i = 0; i < 8; i++)
        {
            cout << hex << setw(2) << setfill('0') << (int)iv[i];
        }
        cout << endl;

        InitializeCipher();
    }

    PreciseOpenSSLBenchmark(const uint8_t *user_key, const uint8_t *user_iv)
        : legacy_provider(NULL), default_provider(NULL)
    {
        memcpy(key, user_key, 8);
        memcpy(iv, user_iv, 8);
        InitializeCipher();
    }

    ~PreciseOpenSSLBenchmark()
    {
        if (ctx)
            EVP_CIPHER_CTX_free(ctx);
        if (legacy_provider)
            OSSL_PROVIDER_unload(legacy_provider);
        if (default_provider)
            OSSL_PROVIDER_unload(default_provider);
    }

    // 加密文件并保存到磁盘，返回加密时间
    long long EncryptAndSaveFile(const vector<uint8_t> &file_data, const string &output_filename)
    {
        // DES-CBC需要填充，分配足够的空间
        vector<uint8_t> ciphertext(file_data.size() + 8);

        // 重置上下文
        if (EVP_EncryptInit_ex(ctx, EVP_des_cbc(), NULL, key, iv) != 1)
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

        // 计算实际密文长度
        int ciphertext_len = len + final_len;

        // 保存加密后的文件
        ofstream outfile(output_filename, ios::binary);
        if (!outfile)
        {
            throw runtime_error("Failed to create output file: " + output_filename);
        }
        outfile.write(reinterpret_cast<const char *>(ciphertext.data()), ciphertext_len);
        outfile.close();

        cout << "Encrypted file saved as: " << output_filename << " (" << ciphertext_len << " bytes)" << endl;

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

        // 生成输出文件名
        string output_filename = filename + ".bin";

        PreciseOpenSSLBenchmark bench;
        long long encryption_time = bench.EncryptAndSaveFile(file_data, output_filename);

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