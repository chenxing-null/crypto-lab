#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/err.h>
#include <openssl/bio.h>
#include <iostream>
#include <vector>
#include <memory>
#include <string>
#include <fstream>
#include <iomanip>

using namespace std;

// 自动释放 OpenSSL 对象资源的辅助类
struct RSA_Deleter {
    void operator()(RSA* rsa) const { RSA_free(rsa); }
};
struct BIO_Deleter {
    void operator()(BIO* bio) const { BIO_free(bio); }
};
struct EVP_PKEY_Deleter {
    void operator()(EVP_PKEY* pkey) const { EVP_PKEY_free(pkey); }
};

using RSA_ptr = unique_ptr<RSA, RSA_Deleter>;
using BIO_ptr = unique_ptr<BIO, BIO_Deleter>;
using EVP_PKEY_ptr = unique_ptr<EVP_PKEY, EVP_PKEY_Deleter>;

// 错误处理
void handle_openssl_error() {
    char err_buf[512];
    ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf));
    cerr << "OpenSSL Error: " << err_buf << endl;
}

// 读取文件内容
vector<unsigned char> read_file(const string& filename) {
    ifstream file(filename, ios::binary);
    if (!file) {
        throw runtime_error("Cannot open file: " + filename);
    }
    
    file.seekg(0, ios::end);
    size_t size = file.tellg();
    file.seekg(0, ios::beg);
    
    vector<unsigned char> buffer(size);
    file.read(reinterpret_cast<char*>(buffer.data()), size);
    return buffer;
}

// 写入文件内容
void write_file(const string& filename, const vector<unsigned char>& data) {
    ofstream file(filename, ios::binary);
    file.write(reinterpret_cast<const char*>(data.data()), data.size());
}

// 计算SHA256哈希
vector<unsigned char> sha256_hash(const vector<unsigned char>& data) {
    vector<unsigned char> hash(SHA256_DIGEST_LENGTH);
    SHA256(data.data(), data.size(), hash.data());
    return hash;
}

// 字节数组转十六进制字符串
string bytes_to_hex(const vector<unsigned char>& data) {
    stringstream ss;
    ss << hex << setfill('0');
    for (unsigned char byte : data) {
        ss << setw(2) << static_cast<int>(byte);
    }
    return ss.str();
}

int main() {
    // 初始化OpenSSL
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();
    
    cout << "-------- \t示例用户 --------" << endl;
    cout << "-------- RSA 数字签名 Demo --------" << endl << endl;

    try {
        // 1. 生成RSA密钥对
        cout << "[1] 生成RSA密钥对 (2048位)" << endl;
        RSA_ptr rsa(RSA_new());
        BIGNUM* bn = BN_new();
        BN_set_word(bn, RSA_F4); // 使用公共指数 65537
        
        if (RSA_generate_key_ex(rsa.get(), 2048, bn, nullptr) != 1) {
            BN_free(bn);
            throw runtime_error("Failed to generate RSA key pair");
        }
        BN_free(bn);
        
        // 将RSA密钥转换为EVP_PKEY格式以便使用
        EVP_PKEY_ptr pkey(EVP_PKEY_new());
        if (EVP_PKEY_assign_RSA(pkey.get(), rsa.release()) != 1) {
            throw runtime_error("Failed to assign RSA to EVP_PKEY");
        }
        
        cout << "✓ RSA密钥对生成成功" << endl << endl;

        // 2. 准备待签名数据
        cout << "[2] 准备待签名数据" << endl;
        string message = "Alice applies to use 5,000 yuan to purchase desks and chairs for the school.";
        vector<unsigned char> message_data(message.begin(), message.end());
        write_file("message.txt", message_data);
        cout << "消息内容: " << message << endl;
        cout << "✓ 消息已保存到 message.txt" << endl << endl;

        // 3. 计算消息的SHA256哈希值
        cout << "[3] 计算消息的SHA256哈希值" << endl;
        vector<unsigned char> message_hash = sha256_hash(message_data);
        write_file("message_hash.bin", message_hash);
        cout << "消息哈希: " << bytes_to_hex(message_hash) << endl;
        cout << "✓ 哈希值已保存到 message_hash.bin" << endl << endl;

        // 4. 使用私钥对哈希值进行签名
        cout << "[4] 使用私钥对哈希值进行签名" << endl;
        EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
        if (!sign_ctx) {
            throw runtime_error("Failed to create sign context");
        }
        
        // 初始化签名操作
        if (EVP_DigestSignInit(sign_ctx, nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) {
            EVP_MD_CTX_free(sign_ctx);
            throw runtime_error("Failed to initialize signing");
        }
        
        // 计算签名长度
        size_t signature_len;
        if (EVP_DigestSign(sign_ctx, nullptr, &signature_len, message_data.data(), message_data.size()) != 1) {
            EVP_MD_CTX_free(sign_ctx);
            throw runtime_error("Failed to get signature length");
        }
        
        // 执行签名
        vector<unsigned char> signature(signature_len);
        if (EVP_DigestSign(sign_ctx, signature.data(), &signature_len, message_data.data(), message_data.size()) != 1) {
            EVP_MD_CTX_free(sign_ctx);
            throw runtime_error("Failed to create signature");
        }
        
        signature.resize(signature_len); // 调整到实际长度
        EVP_MD_CTX_free(sign_ctx);
        
        write_file("signature.bin", signature);
        cout << "签名长度: " << signature_len << " 字节" << endl;
        cout << "✓ 签名已保存到 signature.bin" << endl << endl;

        // 5. 验证签名
        cout << "[5] 验证签名" << endl;
        EVP_MD_CTX* verify_ctx = EVP_MD_CTX_new();
        if (!verify_ctx) {
            throw runtime_error("Failed to create verify context");
        }
        
        // 初始化验证操作
        if (EVP_DigestVerifyInit(verify_ctx, nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) {
            EVP_MD_CTX_free(verify_ctx);
            throw runtime_error("Failed to initialize verification");
        }
        
        // 执行验证
        int verify_result = EVP_DigestVerify(verify_ctx, signature.data(), signature.size(), 
                                           message_data.data(), message_data.size());
        
        EVP_MD_CTX_free(verify_ctx);
        
        if (verify_result == 1) {
            cout << "✓ 签名验证成功！" << endl;
        } else if (verify_result == 0) {
            cout << "✗ 签名验证失败！" << endl;
        } else {
            throw runtime_error("Error during signature verification");
        }
        cout << endl;

        // 6. 演示篡改检测
        cout << "[6] 演示篡改检测" << endl;
        vector<unsigned char> tampered_message = message_data;
        tampered_message[0] ^= 0xFF; // 篡改第一个字节
        
        EVP_MD_CTX* tamper_ctx = EVP_MD_CTX_new();
        if (!tamper_ctx) {
            throw runtime_error("Failed to create tamper verify context");
        }
        
        if (EVP_DigestVerifyInit(tamper_ctx, nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) {
            EVP_MD_CTX_free(tamper_ctx);
            throw runtime_error("Failed to initialize tamper verification");
        }
        
        int tamper_result = EVP_DigestVerify(tamper_ctx, signature.data(), signature.size(), tampered_message.data(), tampered_message.size());
        
        EVP_MD_CTX_free(tamper_ctx);
        
        if (tamper_result == 1) {
            cout << "✗ 篡改检测失败（异常）" << endl;
        } else {
            cout << "✓ 成功检测到数据篡改" << endl;
        }

    } catch (const exception& e) {
        cerr << "错误: " << e.what() << endl;
        handle_openssl_error();
        return 1;
    }

    // 清理OpenSSL
    EVP_cleanup();
    ERR_free_strings();
    
    cout << endl << "-------- RSA 签名演示完成 --------" << endl;
    return 0;
}