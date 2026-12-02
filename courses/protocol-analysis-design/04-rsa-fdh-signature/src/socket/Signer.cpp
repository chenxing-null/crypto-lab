/*
 * File Name: Signer.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 Signer.cpp -o Signer -lssl -lcrypto
 */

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
#include <cstring>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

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

// 颜色宏定义
#define COLOR_RESET "\033[0m"
#define COLOR_RED "\033[31m"
#define COLOR_GREEN "\033[32m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_BLUE "\033[34m"
#define COLOR_MAGENTA "\033[35m"
#define COLOR_CYAN "\033[36m"

class RSASigner {
private:
    EVP_PKEY_ptr pkey;
    int server_fd, client_fd;

public:
    RSASigner() : server_fd(-1), client_fd(-1) {
        OpenSSL_add_all_algorithms();
        ERR_load_crypto_strings();
    }

    ~RSASigner() {
        if (client_fd != -1) close(client_fd);
        if (server_fd != -1) close(server_fd);
        EVP_cleanup();
        ERR_free_strings();
    }

    bool initializeServer(int port) {
        // 创建socket
        server_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (server_fd == -1) {
            cerr << COLOR_RED << "创建socket失败" << COLOR_RESET << endl;
            return false;
        }

        // 设置socket选项
        int opt = 1;
        if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
            cerr << COLOR_RED << "设置socket选项失败" << COLOR_RESET << endl;
            return false;
        }

        // 绑定地址
        sockaddr_in address;
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = INADDR_ANY;
        address.sin_port = htons(port);

        if (bind(server_fd, (sockaddr*)&address, sizeof(address)) < 0) {
            cerr << COLOR_RED << "绑定端口 " << port << " 失败" << COLOR_RESET << endl;
            return false;
        }

        // 监听连接
        if (listen(server_fd, 3) < 0) {
            cerr << COLOR_RED << "监听失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_CYAN << "等待验证者连接在端口 " << port << "..." << COLOR_RESET << endl;

        // 接受连接
        sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        client_fd = accept(server_fd, (sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) {
            cerr << COLOR_RED << "接受连接失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "验证者已连接: " << inet_ntoa(client_addr.sin_addr) << COLOR_RESET << endl;
        return true;
    }

    bool generateKeyPair() {
        cout << COLOR_YELLOW << "生成RSA密钥对 (2048位)..." << COLOR_RESET << endl;

        RSA_ptr rsa(RSA_new());
        BIGNUM* bn = BN_new();
        BN_set_word(bn, RSA_F4);

        if (RSA_generate_key_ex(rsa.get(), 2048, bn, nullptr) != 1) {
            BN_free(bn);
            cerr << COLOR_RED << "生成RSA密钥对失败" << COLOR_RESET << endl;
            return false;
        }
        BN_free(bn);

        pkey.reset(EVP_PKEY_new());
        if (EVP_PKEY_assign_RSA(pkey.get(), rsa.release()) != 1) {
            cerr << COLOR_RED << "Failed to assign RSA to EVP_PKEY" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "RSA密钥对生成成功" << COLOR_RESET << endl;
        return true;
    }

    bool sendPublicKey() {
        // 将公钥转换为PEM格式
        BIO_ptr bio(BIO_new(BIO_s_mem()));
        if (PEM_write_bio_PUBKEY(bio.get(), pkey.get()) != 1) {
            cerr << COLOR_RED << "Failed to write public key to BIO" << COLOR_RESET << endl;
            return false;
        }

        // 获取PEM数据
        char* pem_data;
        long pem_len = BIO_get_mem_data(bio.get(), &pem_data);
        if (pem_len <= 0) {
            cerr << COLOR_RED << "Failed to get PEM data" << COLOR_RESET << endl;
            return false;
        }

        // 发送公钥长度
        uint32_t net_len = htonl(pem_len);
        if (send(client_fd, &net_len, sizeof(net_len), 0) != sizeof(net_len)) {
            cerr << COLOR_RED << "发送公钥长度失败" << COLOR_RESET << endl;
            return false;
        }

        // 发送公钥数据
        if (send(client_fd, pem_data, pem_len, 0) != pem_len) {
            cerr << COLOR_RED << "发送公钥数据失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "已发送RSA公钥给验证者" << COLOR_RESET << endl;
        return true;
    }

    vector<unsigned char> sha256_hash(const vector<unsigned char>& data) {
        vector<unsigned char> hash(SHA256_DIGEST_LENGTH);
        SHA256(data.data(), data.size(), hash.data());
        return hash;
    }

    bool createSignature(const vector<unsigned char>& message, vector<unsigned char>& signature) {
        vector<unsigned char> message_hash = sha256_hash(message);

        EVP_MD_CTX* sign_ctx = EVP_MD_CTX_new();
        if (!sign_ctx) {
            cerr << COLOR_RED << "Failed to create sign context" << COLOR_RESET << endl;
            return false;
        }

        // 初始化签名操作
        if (EVP_DigestSignInit(sign_ctx, nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) {
            EVP_MD_CTX_free(sign_ctx);
            cerr << COLOR_RED << "Failed to initialize signing" << COLOR_RESET << endl;
            return false;
        }

        // 计算签名长度
        size_t signature_len;
        if (EVP_DigestSign(sign_ctx, nullptr, &signature_len, message_hash.data(), message_hash.size()) != 1) {
            EVP_MD_CTX_free(sign_ctx);
            cerr << COLOR_RED << "Failed to get signature length" << COLOR_RESET << endl;
            return false;
        }

        // 执行签名
        signature.resize(signature_len);
        if (EVP_DigestSign(sign_ctx, signature.data(), &signature_len, message_hash.data(), message_hash.size()) != 1) {
            EVP_MD_CTX_free(sign_ctx);
            cerr << COLOR_RED << "Failed to create signature" << COLOR_RESET << endl;
            return false;
        }

        signature.resize(signature_len);
        EVP_MD_CTX_free(sign_ctx);
        return true;
    }

    bool sendMessageAndSignature(const vector<unsigned char>& message, const vector<unsigned char>& signature) {
        // 发送消息长度和消息
        uint32_t msg_len = htonl(message.size());
        if (send(client_fd, &msg_len, sizeof(msg_len), 0) != sizeof(msg_len)) {
            cerr << COLOR_RED << "发送消息长度失败" << COLOR_RESET << endl;
            return false;
        }

        if (send(client_fd, message.data(), message.size(), 0) != (ssize_t)message.size()) {
            cerr << COLOR_RED << "发送消息失败" << COLOR_RESET << endl;
            return false;
        }

        // 发送签名长度和签名
        uint32_t sig_len = htonl(signature.size());
        if (send(client_fd, &sig_len, sizeof(sig_len), 0) != sizeof(sig_len)) {
            cerr << COLOR_RED << "发送签名长度失败" << COLOR_RESET << endl;
            return false;
        }

        if (send(client_fd, signature.data(), signature.size(), 0) != (ssize_t)signature.size()) {
            cerr << COLOR_RED << "发送签名失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "已发送消息和签名给验证者" << COLOR_RESET << endl;
        return true;
    }

    string bytes_to_hex(const vector<unsigned char>& data) {
        stringstream ss;
        ss << hex << setfill('0');
        for (unsigned char byte : data) {
            ss << setw(2) << static_cast<int>(byte);
        }
        return ss.str();
    }

    void run(int port) {
        cout << COLOR_CYAN << "-------- RSA 数字签名 - 签名者 --------" << COLOR_RESET << endl;
        cout << COLOR_CYAN << "---------  示例用户 ---------" << COLOR_RESET << endl;

        if (!initializeServer(port)) {
            return;
        }

        if (!generateKeyPair()) {
            return;
        }

        if (!sendPublicKey()) {
            return;
        }

        // 准备待签名数据
        string message = "Alice applies to use 5,000 yuan to purchase desks and chairs for the school.";
        vector<unsigned char> message_data(message.begin(), message.end());
        
        cout << COLOR_YELLOW << "待签名消息: " << COLOR_RESET << message << endl;

        // 计算哈希
        vector<unsigned char> message_hash = sha256_hash(message_data);
        cout << COLOR_YELLOW << "消息哈希: " << COLOR_RESET << bytes_to_hex(message_hash) << endl;

        // 创建签名
        vector<unsigned char> signature;
        if (!createSignature(message_data, signature)) {
            cerr << COLOR_RED << "创建签名失败" << COLOR_RESET << endl;
            return;
        }

        cout << COLOR_YELLOW << "签名长度: " << COLOR_RESET << signature.size() << " 字节" << endl;

        // 发送消息和签名
        if (!sendMessageAndSignature(message_data, signature)) {
            return;
        }

        cout << COLOR_GREEN << "RSA签名流程完成!" << COLOR_RESET << endl;
        cout << COLOR_YELLOW << "连接结束" << COLOR_RESET << endl;
    }
};

int main() {
    RSASigner signer;
    signer.run(8080);
    return 0;
}