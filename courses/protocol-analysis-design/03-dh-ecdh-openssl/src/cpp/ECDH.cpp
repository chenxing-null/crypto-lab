/*
 * File Name: ECDH.cpp
 * Author: crypto-lab
 */

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <iostream>
#include <vector>
#include <memory>
#include <iomanip>
#include <cstring>

using namespace std;

// 自动释放 OpenSSL 对象资源的辅助类
struct ECDeleter
{
    void operator()(EC_KEY *key) const { EC_KEY_free(key); }
};
using EC_ptr = unique_ptr<EC_KEY, ECDeleter>;

// 将 BIGNUM 转为十六进制字符串
string bn2hex(const BIGNUM *bn)
{
    if (!bn)
        return "";
    char *hex = BN_bn2hex(bn);
    string s(hex);
    OPENSSL_free(hex);
    return s;
}

int main()
{
    OpenSSL_add_all_algorithms();
    cout << "-------- \t示例用户 --------" << endl;
    cout << "-------- ECDH 椭圆曲线密钥交换 Demo --------" << endl;

    // 1. 选择椭圆曲线 prime256v1 (secp256r1)
    cout << "[1] 选择曲线 prime256v1" << endl;
    EC_ptr ec_a(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    EC_ptr ec_b(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
    if (!ec_a || !ec_b)
    {
        cerr << "错误: 无法创建椭圆曲线密钥结构" << endl;
        return 1;
    }

    // 2. 生成密钥对
    cout << "[2] Alice 生成密钥对" << endl;
    if (EC_KEY_generate_key(ec_a.get()) != 1)
    {
        cerr << "错误: Alice 密钥生成失败" << endl;
        return 1;
    }

    cout << "[3] Bob 生成密钥对" << endl;
    if (EC_KEY_generate_key(ec_b.get()) != 1)
    {
        cerr << "错误: Bob 密钥生成失败" << endl;
        return 1;
    }

    // 3. 计算共享密钥
    cout << "[4] 双方计算共享密钥" << endl;
    const EC_POINT *pub_a = EC_KEY_get0_public_key(ec_a.get());
    const EC_POINT *pub_b = EC_KEY_get0_public_key(ec_b.get());
    const EC_GROUP *group = EC_KEY_get0_group(ec_a.get());

    vector<unsigned char> key_a((EC_GROUP_get_degree(group) + 7) / 8);
    vector<unsigned char> key_b((EC_GROUP_get_degree(group) + 7) / 8);

    int len_a = ECDH_compute_key(key_a.data(), key_a.size(), pub_b, ec_a.get(), nullptr);
    int len_b = ECDH_compute_key(key_b.data(), key_b.size(), pub_a, ec_b.get(), nullptr);

    if (len_a <= 0 || len_b <= 0)
    {
        cerr << "错误: ECDH 计算失败" << endl;
        return 1;
    }

    key_a.resize(len_a);
    key_b.resize(len_b);

    // 4. 验证共享密钥是否一致
    bool same = (len_a == len_b && memcmp(key_a.data(), key_b.data(), len_a) == 0);
    cout << "[5] 验证结果: " << (same ? "Successfully exchange key." : "Failed.") << endl;

    // 5. 打印部分参数与密钥信息
    const BIGNUM *priv_a = EC_KEY_get0_private_key(ec_a.get());
    cout << "[6] 参数与公钥信息:" << endl;
    cout << "曲线名称: prime256v1" << endl;
    // cout << "Alice 私钥: " << bn2hex(priv_a).substr(0, 40) << "..." << endl;

    EC_POINT *pub = EC_POINT_dup(pub_a, group);
    BIGNUM *x = BN_new();
    BIGNUM *y = BN_new();
    EC_POINT_get_affine_coordinates(group, pub, x, y, nullptr);
    cout << "Alice\t公钥 X: " << bn2hex(x).substr(0, 40) << "..." << endl;
    cout << "Bob\t公钥 X: " << bn2hex(EC_POINT_point2bn(group, pub_b, POINT_CONVERSION_UNCOMPRESSED, nullptr, nullptr)).substr(0, 40) << "..." << endl;

    cout << "共享密钥 (前16字节): ";
    for (int i = 0; i < min(16, len_a); i++)
        cout << hex << setw(2) << setfill('0') << (int)key_a[i];
    cout << dec << endl;

    BN_free(x);
    BN_free(y);
    EC_POINT_free(pub);

    return 0;
}