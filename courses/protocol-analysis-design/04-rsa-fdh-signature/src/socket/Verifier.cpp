/*
 * File Name: Verifier.cpp
 * Author: crypto-lab
 * GCC:  g++ -O3 Verifier.cpp -o Verfier -lssl -lcrypto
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

class RSAVerifier {
private:
    EVP_PKEY_ptr pkey;
    int client_fd;

public:
    RSAVerifier() : client_fd(-1) {
        OpenSSL_add_all_algorithms();
        ERR_load_crypto_strings();
    }

    ~RSAVerifier() {
        if (client_fd != -1) close(client_fd);
        EVP_cleanup();
        ERR_free_strings();
    }

    bool connectToServer(const string& host, int port) {
        client_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (client_fd == -1) {
            cerr << COLOR_RED << "创建socket失败" << COLOR_RESET << endl;
            return false;
        }

        sockaddr_in server_addr;
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(port);

        if (inet_pton(AF_INET, host.c_str(), &server_addr.sin_addr) <= 0) {
            cerr << COLOR_RED << "无效的服务器地址" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_CYAN << "连接到签名者 (" << host << ":" << port << ")..." << COLOR_RESET << endl;

        if (connect(client_fd, (sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
            cerr << COLOR_RED << "连接服务器失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "成功连接到签名者" << COLOR_RESET << endl;
        return true;
    }

    bool receivePublicKey() {
        // 接收公钥长度
        uint32_t net_len;
        if (recv(client_fd, &net_len, sizeof(net_len), 0) != sizeof(net_len)) {
            cerr << COLOR_RED << "接收公钥长度失败" << COLOR_RESET << endl;
            return false;
        }
        size_t pem_len = ntohl(net_len);

        // 接收公钥数据
        vector<unsigned char> pem_data(pem_len);
        if (recv(client_fd, pem_data.data(), pem_len, 0) != (ssize_t)pem_len) {
            cerr << COLOR_RED << "接收公钥数据失败" << COLOR_RESET << endl;
            return false;
        }

        // 从PEM数据加载公钥
        BIO_ptr bio(BIO_new_mem_buf(pem_data.data(), pem_len));
        pkey.reset(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
        if (!pkey) {
            cerr << COLOR_RED << "Failed to load public key from PEM" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "已接收RSA公钥" << COLOR_RESET << endl;
        return true;
    }

    bool receiveMessageAndSignature(vector<unsigned char>& message, vector<unsigned char>& signature) {
        // 接收消息长度和消息
        uint32_t net_msg_len;
        if (recv(client_fd, &net_msg_len, sizeof(net_msg_len), 0) != sizeof(net_msg_len)) {
            cerr << COLOR_RED << "接收消息长度失败" << COLOR_RESET << endl;
            return false;
        }
        size_t msg_len = ntohl(net_msg_len);

        message.resize(msg_len);
        if (recv(client_fd, message.data(), msg_len, 0) != (ssize_t)msg_len) {
            cerr << COLOR_RED << "接收消息失败" << COLOR_RESET << endl;
            return false;
        }

        // 接收签名长度和签名
        uint32_t net_sig_len;
        if (recv(client_fd, &net_sig_len, sizeof(net_sig_len), 0) != sizeof(net_sig_len)) {
            cerr << COLOR_RED << "接收签名长度失败" << COLOR_RESET << endl;
            return false;
        }
        size_t sig_len = ntohl(net_sig_len);

        signature.resize(sig_len);
        if (recv(client_fd, signature.data(), sig_len, 0) != (ssize_t)sig_len) {
            cerr << COLOR_RED << "接收签名失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "已接收消息和签名" << COLOR_RESET << endl;
        return true;
    }

    vector<unsigned char> sha256_hash(const vector<unsigned char>& data) {
        vector<unsigned char> hash(SHA256_DIGEST_LENGTH);
        SHA256(data.data(), data.size(), hash.data());
        return hash;
    }

    bool verifySignature(const vector<unsigned char>& message, const vector<unsigned char>& signature) {
        vector<unsigned char> message_hash = sha256_hash(message);

        EVP_MD_CTX* verify_ctx = EVP_MD_CTX_new();
        if (!verify_ctx) {
            cerr << COLOR_RED << "Failed to create verify context" << COLOR_RESET << endl;
            return false;
        }

        // 初始化验证操作
        if (EVP_DigestVerifyInit(verify_ctx, nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) {
            EVP_MD_CTX_free(verify_ctx);
            cerr << COLOR_RED << "Failed to initialize verification" << COLOR_RESET << endl;
            return false;
        }

        // 执行验证
        int verify_result = EVP_DigestVerify(verify_ctx, signature.data(), signature.size(),
                                           message_hash.data(), message_hash.size());

        EVP_MD_CTX_free(verify_ctx);
        return (verify_result == 1);
    }

    string bytes_to_hex(const vector<unsigned char>& data) {
        stringstream ss;
        ss << hex << setfill('0');
        for (unsigned char byte : data) {
            ss << setw(2) << static_cast<int>(byte);
        }
        return ss.str();
    }

    void run(const string& host, int port) {
        cout << COLOR_BLUE << "-------- RSA 数字签名 - 验证者 --------" << COLOR_RESET << endl;
        cout << COLOR_BLUE << "---------  示例用户 ---------" << COLOR_RESET << endl;

        if (!connectToServer(host, port)) {
            return;
        }

        if (!receivePublicKey()) {
            return;
        }

        vector<unsigned char> message, signature;
        if (!receiveMessageAndSignature(message, signature)) {
            return;
        }

        // 显示接收到的消息
        string message_str(message.begin(), message.end());
        cout << COLOR_YELLOW << "接收到的消息: " << COLOR_RESET << message_str << endl;

        // 计算并显示哈希
        vector<unsigned char> message_hash = sha256_hash(message);
        cout << COLOR_YELLOW << "消息哈希: " << COLOR_RESET << bytes_to_hex(message_hash) << endl;
        cout << COLOR_YELLOW << "签名长度: " << COLOR_RESET << signature.size() << " 字节" << endl;

        // 验证签名
        cout << COLOR_YELLOW << "验证签名..." << COLOR_RESET << endl;
        bool is_valid = verifySignature(message, signature);

        if (is_valid) {
            cout << COLOR_GREEN << "✓ 签名验证成功！消息完整且可信。" << COLOR_RESET << endl;
        } else {
            cout << COLOR_RED << "✗ 签名验证失败！消息可能被篡改。" << COLOR_RESET << endl;
        }

        // 演示篡改检测
        cout << endl << COLOR_YELLOW << "演示篡改检测..." << COLOR_RESET << endl;
        vector<unsigned char> tampered_message = message;
        if (!tampered_message.empty()) {
            tampered_message[0] ^= 0xFF; // 篡改第一个字节
        }

        bool tamper_result = verifySignature(tampered_message, signature);
        if (!tamper_result) {
            cout << COLOR_GREEN << "✓ 成功检测到数据篡改" << COLOR_RESET << endl;
        } else {
            cout << COLOR_RED << "✗ 篡改检测失败（异常）" << COLOR_RESET << endl;
        }

        cout << COLOR_YELLOW << "连接结束" << COLOR_RESET << endl;
    }
};

int main() {
    RSAVerifier verifier;
    verifier.run("127.0.0.1", 8080);
    return 0;
}