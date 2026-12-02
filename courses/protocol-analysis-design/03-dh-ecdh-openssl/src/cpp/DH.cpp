#include <openssl/dh.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <iostream>
#include <vector>
#include <memory>
#include <string>
#include <cstring>

// 自动释放OpenSSL对象资源的辅助类
struct DHDeleter
{
    void operator()(DH *dh) const { DH_free(dh); }
};
struct BIODeleter
{
    void operator()(BIO *bio) const { BIO_free(bio); }
};

using DH_ptr = std::unique_ptr<DH, DHDeleter>;
using BIO_ptr = std::unique_ptr<BIO, BIODeleter>;

// 将BIGNUM转换为十六进制字符串以便于显示
std::string bn2hex(const BIGNUM *bn)
{
    if (!bn)
        return "";
    BIO_ptr bio(BIO_new(BIO_s_mem()));
    BN_print(bio.get(), bn);
    char *data = nullptr;
    long len = BIO_get_mem_data(bio.get(), &data);
    return std::string(data, len);
}

int main()
{
    // 初始化OpenSSL
    OpenSSL_add_all_algorithms();

    std::cout << "=== Diffie-Hellman Key Exchange Example ===" << std::endl;

    // 1. 使用预定义的2048位DH参数
    std::cout << "\n1. Using predefined DH parameters..." << std::endl;
    DH_ptr dh_params(DH_get_2048_256()); // DH_get_2048_256() 获得 2048 位的 DH 密钥协商参数
    if (!dh_params)
    {
        std::cerr << "Error: Failed to get predefined DH parameters" << std::endl;
        return 1;
    }

    // 2. Alice生成自己的密钥对
    std::cout << "\n2. Alice is generating key pair..." << std::endl;
    DH_ptr dh_a(DH_new());      // DH_new() 创建并且初始换一个 DH 结构体
    if (DH_set0_pqg(dh_a.get(), // DH_set0_pqg(dh, p, q, g) 设置 DH 结构体的质数 p、子质数 q 和生成元 g 参数。
                                // BN_dup() 复制一个 BIGNUM 对象（用于大数操作）
                    BN_dup(DH_get0_p(dh_params.get())),
                    nullptr, // 第二个参数q设为nullptr
                    BN_dup(DH_get0_g(dh_params.get()))) != 1)
    {
        std::cerr << "Error: Failed to set Alice's DH parameters" << std::endl;
        return 1;
    }

    if (DH_generate_key(dh_a.get()) != 1) // DH_generate_key() 为指定的 DH 参数生成一对新的公私钥。
    {
        std::cerr << "Error: Alice's key generation failed" << std::endl;
        return 1;
    }

    // 3. Bob使用相同的参数生成密钥对
    std::cout << "\n3. Bob is generating key pair..." << std::endl;
    DH_ptr dh_b(DH_new());
    // 修正：同样传递三个参数
    if (DH_set0_pqg(dh_b.get(), BN_dup(DH_get0_p(dh_params.get())),
                    nullptr, // q参数设为NULL
                    BN_dup(DH_get0_g(dh_params.get()))) != 1)
    {
        std::cerr << "Error: Failed to set Bob's DH parameters" << std::endl;
        return 1;
    }

    if (DH_generate_key(dh_b.get()) != 1)
    {
        std::cerr << "Error: Bob's key generation failed" << std::endl;
        return 1;
    }

    // 4. 计算共享密钥
    std::cout << "\n4. Computing shared secret..." << std::endl;

    // Alice使用Bob的公钥计算共享密钥
    std::vector<unsigned char> key_a(DH_size(dh_a.get()));
    int key_len_a = DH_compute_key(key_a.data(), DH_get0_pub_key(dh_b.get()), dh_a.get());
    // DH_compyte_key() 使用己方私钥和对方公钥计算共享密钥。
    // DH_get0_pub_key() 获取 DH 结构体中的公钥。

    // Bob使用Alice的公钥计算共享密钥
    std::vector<unsigned char> key_b(DH_size(dh_b.get()));
    int key_len_b = DH_compute_key(key_b.data(), DH_get0_pub_key(dh_a.get()), dh_b.get());

    if (key_len_a <= 0 || key_len_b <= 0)
    {
        std::cerr << "Error: Shared secret computation failed" << std::endl;
        return 1;
    }

    // 5. 验证共享密钥是否相同
    std::cout << "\n5. Verification result:" << std::endl;
    std::cout << "Alice's shared secret length: " << key_len_a << " bytes" << std::endl;
    std::cout << "Bob's shared secret length: " << key_len_b << " bytes" << std::endl;

    bool keys_match = (key_len_a == key_len_b) &&
                      (memcmp(key_a.data(), key_b.data(), key_len_a) == 0);
    std::cout << "Shared secrets match: " << (keys_match ? "Success" : "Failure") << std::endl;

    // 6. 显示DH参数信息
    std::cout << "\n6. DH parameters information:" << std::endl;
    std::cout << "Prime p: " << bn2hex(DH_get0_p(dh_params.get())).substr(0, 40) << "..." << std::endl;
    std::cout << "Generator g: " << bn2hex(DH_get0_g(dh_params.get())) << std::endl;
    std::cout << "Alice's public key: " << bn2hex(DH_get0_pub_key(dh_a.get())).substr(0, 40) << "..." << std::endl;
    std::cout << "Bob's public key: " << bn2hex(DH_get0_pub_key(dh_b.get())).substr(0, 40) << "..." << std::endl;

    return 0;
}