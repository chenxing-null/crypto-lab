/*
 * File Name: Alice.cpp  
 * Author: crypto-lab
 * Description: TLS加密聊天 - Alice (服务器)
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
#define COLOR_RESET   "\033[0m"
#define COLOR_RED     "\033[31m"
#define COLOR_GREEN   "\033[32m"
#define COLOR_YELLOW  "\033[33m"
#define COLOR_BLUE    "\033[34m"
#define COLOR_MAGENTA "\033[35m"
#define COLOR_CYAN    "\033[36m"

class TLSAlice {
private:
    SSL_CTX* ctx;
    int server_fd, client_fd;
    atomic<bool> running;
    
public:
    TLSAlice() : ctx(nullptr), server_fd(-1), client_fd(-1), running(false) {}
    
    ~TLSAlice() {
        cleanup();
    }
    
    bool initialize() {
        cout << COLOR_CYAN << "-------- TLS加密聊天 - Alice --------" << COLOR_RESET << endl;
        cout << COLOR_CYAN << "---------  示例用户 ---------" << COLOR_RESET << endl;
        
        // 初始化OpenSSL
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_all_algorithms();
        
        // 创建SSL上下文
        cout << COLOR_YELLOW << "初始化TLS上下文..." << COLOR_RESET << endl;
        ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) {
            cerr << COLOR_RED << "创建SSL上下文失败" << COLOR_RESET << endl;
            ERR_print_errors_fp(stderr);
            return false;
        }
        
        // 配置TLS版本和密码套件
        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES128-GCM-SHA256");
        
        // 加载证书和私钥
        cout << COLOR_YELLOW << "加载证书和私钥..." << COLOR_RESET << endl;
        if (SSL_CTX_use_certificate_file(ctx, "certs/alice.crt", SSL_FILETYPE_PEM) <= 0) {
            cerr << COLOR_RED << "加载证书失败" << COLOR_RESET << endl;
            ERR_print_errors_fp(stderr);
            return false;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, "certs/alice.key", SSL_FILETYPE_PEM) <= 0) {
            cerr << COLOR_RED << "加载私钥失败" << COLOR_RESET << endl;
            ERR_print_errors_fp(stderr);
            return false;
        }
        if (!SSL_CTX_check_private_key(ctx)) {
            cerr << COLOR_RED << "证书和私钥不匹配" << COLOR_RESET << endl;
            return false;
        }
        
        cout << COLOR_GREEN << "TLS初始化完成" << COLOR_RESET << endl;
        return true;
    }
    
    bool startServer(int port) {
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
        
        cout << COLOR_CYAN << "等待Bob连接在端口 " << port << "..." << COLOR_RESET << endl;
        
        // 接受连接
        sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        client_fd = accept(server_fd, (sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) {
            cerr << COLOR_RED << "接受连接失败" << COLOR_RESET << endl;
            return false;
        }
        
        cout << COLOR_GREEN << "Bob已连接: " << inet_ntoa(client_addr.sin_addr) << COLOR_RESET << endl;
        return true;
    }
    
    bool performTLSHandshake(SSL* ssl) {
        cout << COLOR_YELLOW << "进行TLS握手..." << COLOR_RESET << endl;
        
        if (SSL_accept(ssl) <= 0) {
            cerr << COLOR_RED << "TLS握手失败" << COLOR_RESET << endl;
            ERR_print_errors_fp(stderr);
            return false;
        }
        
        cout << COLOR_GREEN << "TLS握手成功完成!" << COLOR_RESET << endl;
        
        // 显示连接信息
        printConnectionInfo(ssl);
        return true;
    }
    
    void printConnectionInfo(SSL* ssl) {
        const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
        
        cout << COLOR_MAGENTA << "TLS连接信息:" << COLOR_RESET << endl;
        cout << "┌─────────────────────────────────────────────┐" << endl;
        cout << "│ " << COLOR_CYAN << "协议版本:" << COLOR_RESET << " " << SSL_get_version(ssl) << endl;
        cout << "│ " << COLOR_CYAN << "密码套件:" << COLOR_RESET << " " << SSL_CIPHER_get_name(cipher) << endl;
        cout << "│ " << COLOR_CYAN << "密钥交换:" << COLOR_RESET << " ECDHE" << endl;
        cout << "│ " << COLOR_CYAN << "身份验证:" << COLOR_RESET << " ECDSA" << endl;
        cout << "│ " << COLOR_CYAN << "加密算法:" << COLOR_RESET << " AES-128-GCM" << endl;
        cout << "└─────────────────────────────────────────────┘" << endl;
    }
    
    void chatLoop(SSL* ssl) {
        cout << COLOR_GREEN << "加密聊天开始! (输入 'quit' 退出)" << COLOR_RESET << endl;
        
        running = true;
        thread receiver(&TLSAlice::receiveMessages, this, ssl);
        
        // 发送消息循环
        string message;
        while (running) {
            cout << COLOR_BLUE << "Alice: " << COLOR_RESET;
            getline(cin, message);
            
            if (message == "quit") {
                running = false;
                break;
            }
            
            if (SSL_write(ssl, message.c_str(), message.length()) <= 0) {
                cerr << COLOR_RED << "发送消息失败" << COLOR_RESET << endl;
                break;
            }
        }
        
        receiver.join();
    }
    
    void receiveMessages(SSL* ssl) {
        char buffer[1024];
        
        while (running) {
            int bytes = SSL_read(ssl, buffer, sizeof(buffer) - 1);
            if (bytes > 0) {
                buffer[bytes] = '\0';
                cout << "\r" << COLOR_YELLOW << "Bob: " << COLOR_RESET << buffer << endl;
                cout << COLOR_BLUE << "Alice: " << COLOR_RESET << flush;
            } else if (bytes <= 0) {
                if (running) {
                    cout << COLOR_RED << "连接已断开" << COLOR_RESET << endl;
                }
                running = false;
                break;
            }
        }
    }
    
    void cleanup() {
        running = false;
        
        if (client_fd != -1) {
            close(client_fd);
            client_fd = -1;
        }
        
        if (server_fd != -1) {
            close(server_fd);
            server_fd = -1;
        }
        
        if (ctx) {
            SSL_CTX_free(ctx);
            ctx = nullptr;
        }
    }
    
    void run(int port) {
        if (!initialize()) {
            return;
        }
        
        if (!startServer(port)) {
            return;
        }
        
        // 创建SSL对象
        SSL* ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client_fd);
        
        if (!performTLSHandshake(ssl)) {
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

int main() {
    TLSAlice alice;
    alice.run(8443);  // 使用8443端口
    return 0;
}