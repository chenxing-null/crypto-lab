/*
 * File Name: Bob.cpp
 * Author: crypto-lab
 * Description: TLS加密聊天 - Bob (客户端)
 */

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <iostream>
#include <vector>
#include <memory>
#include <iomanip>
#include <thread>
#include <atomic>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <signal.h>

using namespace std;

// 颜色定义
#define COLOR_RESET "\033[0m"
#define COLOR_RED "\033[31m"
#define COLOR_GREEN "\033[32m"
#define COLOR_YELLOW "\033[33m"
#define COLOR_BLUE "\033[34m"
#define COLOR_MAGENTA "\033[35m"
#define COLOR_CYAN "\033[36m"

class TLSBob
{
private:
    SSL_CTX *ctx;
    int client_fd;
    atomic<bool> running;

public:
    TLSBob() : ctx(nullptr), client_fd(-1), running(false) {}

    ~TLSBob()
    {
        cleanup();
    }

    bool initialize()
    {
        cout << COLOR_BLUE << "-------- TLS加密聊天 - Bob --------" << COLOR_RESET << endl;
        cout << COLOR_BLUE << "---------  示例用户 ---------" << COLOR_RESET << endl;

        // 初始化OpenSSL
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_all_algorithms();

        // 创建SSL上下文
        cout << COLOR_YELLOW << "初始化TLS上下文..." << COLOR_RESET << endl;
        ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx)
        {
            cerr << COLOR_RED << "创建SSL上下文失败" << COLOR_RESET << endl;
            ERR_print_errors_fp(stderr);
            return false;
        }

        // 配置TLS版本和密码套件
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256");

        // 对于演示目的，不验证证书（生产环境必须验证！）
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);

        // 加载证书和私钥（可选，用于双向认证）
        SSL_CTX_use_certificate_file(ctx, "certs/bob.crt", SSL_FILETYPE_PEM);
        SSL_CTX_use_PrivateKey_file(ctx, "certs/bob.key", SSL_FILETYPE_PEM);

        cout << COLOR_GREEN << "TLS初始化完成" << COLOR_RESET << endl;
        return true;
    }

    bool connectToServer(const string &host, int port)
    {
        // 创建socket
        client_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (client_fd == -1)
        {
            cerr << COLOR_RED << "创建socket失败" << COLOR_RESET << endl;
            return false;
        }

        // 设置服务器地址
        sockaddr_in server_addr;
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(port);

        if (inet_pton(AF_INET, host.c_str(), &server_addr.sin_addr) <= 0)
        {
            cerr << COLOR_RED << "无效的服务器地址" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_CYAN << "连接到Alice (" << host << ":" << port << ")..." << COLOR_RESET << endl;

        // 连接服务器
        if (connect(client_fd, (sockaddr *)&server_addr, sizeof(server_addr)) < 0)
        {
            cerr << COLOR_RED << "连接服务器失败" << COLOR_RESET << endl;
            return false;
        }

        cout << COLOR_GREEN << "成功连接到Alice" << COLOR_RESET << endl;
        return true;
    }

    bool performTLSHandshake(SSL *ssl)
    {
        cout << COLOR_YELLOW << "进行TLS握手..." << COLOR_RESET << endl;

        if (SSL_connect(ssl) <= 0)
        {
            cerr << COLOR_RED << "TLS握手失败" << COLOR_RESET << endl;
            ERR_print_errors_fp(stderr);
            return false;
        }

        cout << COLOR_GREEN << "TLS握手成功完成!" << COLOR_RESET << endl;

        // 显示连接信息
        printConnectionInfo(ssl);
        return true;
    }

    void printConnectionInfo(SSL *ssl)
    {
        const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
        X509 *cert = SSL_get_peer_certificate(ssl);

        cout << COLOR_MAGENTA << "TLS连接信息:" << COLOR_RESET << endl;
        cout << "┌─────────────────────────────────────────────┐" << endl;
        cout << "│ " << COLOR_CYAN << "协议版本:" << COLOR_RESET << " " << SSL_get_version(ssl) << endl;
        cout << "│ " << COLOR_CYAN << "密码套件:" << COLOR_RESET << " " << SSL_CIPHER_get_name(cipher) << endl;
        cout << "│ " << COLOR_CYAN << "密钥交换:" << COLOR_RESET << " ECDHE" << endl;

        if (cert)
        {
            X509_NAME *subject = X509_get_subject_name(cert);
            char buffer[256];
            X509_NAME_oneline(subject, buffer, sizeof(buffer));
            cout << "│ " << COLOR_CYAN << "服务器身份:" << COLOR_RESET << " " << buffer << endl;
            X509_free(cert);
        }

        cout << "│ " << COLOR_CYAN << "加密算法:" << COLOR_RESET << " AES-128-GCM" << endl;
        cout << "└─────────────────────────────────────────────┘" << endl;
    }

    void chatLoop(SSL *ssl)
    {
        cout << COLOR_GREEN << "加密聊天开始! (输入 'quit' 退出)" << COLOR_RESET << endl;

        running = true;
        thread receiver(&TLSBob::receiveMessages, this, ssl);

        // 发送消息循环
        string message;
        while (running)
        {
            cout << COLOR_YELLOW << "Bob: " << COLOR_RESET;
            getline(cin, message);

            if (message == "quit")
            {
                running = false;
                break;
            }

            if (SSL_write(ssl, message.c_str(), message.length()) <= 0)
            {
                cerr << COLOR_RED << "发送消息失败" << COLOR_RESET << endl;
                break;
            }
        }

        receiver.join();
    }

    void receiveMessages(SSL *ssl)
    {
        char buffer[1024];

        while (running)
        {
            int bytes = SSL_read(ssl, buffer, sizeof(buffer) - 1);
            if (bytes > 0)
            {
                buffer[bytes] = '\0';
                cout << "\r" << COLOR_BLUE << "Alice: " << COLOR_RESET << buffer << endl;
                cout << COLOR_YELLOW << "Bob: " << COLOR_RESET << flush;
            }
            else if (bytes <= 0)
            {
                if (running)
                {
                    cout << COLOR_RED << "连接已断开" << COLOR_RESET << endl;
                }
                running = false;
                break;
            }
        }
    }

    void cleanup()
    {
        running = false;

        if (client_fd != -1)
        {
            close(client_fd);
            client_fd = -1;
        }

        if (ctx)
        {
            SSL_CTX_free(ctx);
            ctx = nullptr;
        }
    }

    void run(const string &host, int port)
    {
        if (!initialize())
        {
            return;
        }

        if (!connectToServer(host, port))
        {
            return;
        }

        // 创建SSL对象
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client_fd);

        if (!performTLSHandshake(ssl))
        {
            SSL_free(ssl);
            return;
        }

        // 开始聊天
        chatLoop(ssl);

        // 清理
        SSL_shutdown(ssl);
        SSL_free(ssl);

        cout << COLOR_YELLOW << "聊天结束" << COLOR_RESET << endl;
    }
};

int main()
{
    TLSBob bob;
    bob.run("127.0.0.1", 8443); // 连接到本地Alice
    return 0;
}