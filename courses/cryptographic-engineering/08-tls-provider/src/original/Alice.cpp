/*
 * File Name: Alice.cpp
 * Author: crypto-lab
 */

#include "custom_crypto.hpp"
#include <iostream>
#include <thread>
#include <atomic>
#include <vector>
#include <fstream>
#include <filesystem>
#include <unistd.h>
#include <arpa/inet.h>

using namespace std;
namespace fs = std::filesystem;

const string STORAGE_DIR = "./server_storage";

// 证书验证回调
void keylog_callback(const SSL *ssl, const char *line)
{
    const char *filename = getenv("SSLKEYLOGFILE");
    if (filename)
    {
        FILE *fp = fopen(filename, "a");
        if (fp)
        {
            fprintf(fp, "%s\n", line);
            fclose(fp);
        }
    }
}

int verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    if (!preverify_ok)
    {
        int err = X509_STORE_CTX_get_error(x509_ctx);
        cerr << "\033[31m[Alice] Client Cert Verification Failed: "
             << X509_verify_cert_error_string(err) << "\033[0m" << endl;
        return 0;
    }
    return 1;
}

class TLSAlice
{
    SSL_CTX *ctx;
    int server_fd;
    atomic<bool> running;

public:
    TLSAlice() : ctx(nullptr), server_fd(-1), running(false)
    {
        // 确保存储目录存在
        if (!fs::exists(STORAGE_DIR))
            fs::create_directory(STORAGE_DIR);
    }
    ~TLSAlice() { cleanup(); }

    void run(int port)
    {
        cout << "--- Alice (Server) Starting ---" << endl;

        // 1. 加载 Provider (自定义加密)
        OSSL_PROVIDER_add_builtin(NULL, "custom_aes_provider", my_provider_init);
        OSSL_PROVIDER_load(NULL, "custom_aes_provider");
        OSSL_PROVIDER_load(NULL, "default");
        EVP_set_default_properties(NULL, "?provider=custom_aes_provider");

        // 2. 初始化 Context
        ctx = SSL_CTX_new(TLS_server_method());
        SSL_CTX_set_keylog_callback(ctx, keylog_callback);
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256");

        // 3. 加载证书
        if (SSL_CTX_use_certificate_file(ctx, "server-cert.pem", SSL_FILETYPE_PEM) <= 0)
        {
            cerr << "Failed to load server cert" << endl;
            return;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, "server-key.pem", SSL_FILETYPE_PEM) <= 0)
        {
            cerr << "Failed to load server key" << endl;
            return;
        }
        if (!SSL_CTX_load_verify_locations(ctx, "ca-cert.pem", NULL))
        {
            cerr << "Failed to load CA cert" << endl;
            return;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_callback);

        // 4. Socket
        server_fd = socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1;
        setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr = {AF_INET, htons(port), {INADDR_ANY}};

        if (bind(server_fd, (sockaddr *)&addr, sizeof(addr)) < 0)
        {
            perror("Bind failed");
            return;
        }
        listen(server_fd, 10); // 允许排队10个

        cout << "\033[36mAlice listening on port " << port << "...\033[0m" << endl;

        running = true;
        while (running)
        {
            sockaddr_in cli_addr;
            socklen_t len = sizeof(cli_addr);
            int client_fd = accept(server_fd, (sockaddr *)&cli_addr, &len);

            if (client_fd >= 0)
            {
                char cli_ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &(cli_addr.sin_addr), cli_ip, INET_ADDRSTRLEN);
                cout << "[Main] New connection from " << cli_ip << endl;

                // 启动新线程处理客户端
                thread([this, client_fd, cli_ip]()
                       { this->handle_client(client_fd, cli_ip); })
                    .detach();
            }
        }
    }

    // 处理单个客户端的完整生命周期
    void handle_client(int fd, string ip)
    {
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, fd);

        if (SSL_accept(ssl) <= 0)
        {
            cerr << "\033[31m[" << ip << "] Handshake Failed\033[0m" << endl;
            ERR_print_errors_fp(stderr);
        }
        else
        {
            cout << "\033[32m[" << ip << "] TLS Ready. Waiting for files...\033[0m" << endl;
            receive_files(ssl, ip);
        }

        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(fd);
        cout << "[" << ip << "] Disconnected." << endl;
    }

    // 确实读取 N 个字节，处理粘包
    bool read_n_bytes(SSL *ssl, char *buf, int n)
    {
        int total = 0;
        while (total < n)
        {
            int ret = SSL_read(ssl, buf + total, n - total);
            if (ret <= 0)
                return false;
            total += ret;
        }
        return true;
    }

    // 文件接收循环
    void receive_files(SSL *ssl, string ip)
    {
        while (true)
        {
            // 1. 读取文件名长度 (4 bytes)
            uint32_t name_len_net;
            if (!read_n_bytes(ssl, (char *)&name_len_net, 4))
                break;
            uint32_t name_len = ntohl(name_len_net);

            // 2. 读取文件名
            if (name_len > 1024)
                break; // 安全保护
            vector<char> name_buf(name_len + 1);
            if (!read_n_bytes(ssl, name_buf.data(), name_len))
                break;
            name_buf[name_len] = 0;
            string filename = name_buf.data();

            // 3. 读取文件内容长度 (8 bytes)
            uint64_t file_size_net[1]; // 使用数组避免对齐问题
            if (!read_n_bytes(ssl, (char *)file_size_net, 8))
                break;
            uint64_t file_size = 0;
            unsigned char *p = (unsigned char *)file_size_net;
            for (int i = 0; i < 8; i++)
                file_size = (file_size << 8) | p[i];

            cout << "\033[33m[" << ip << "] Receiving: " << filename << " (" << file_size << " bytes)\033[0m" << endl;

            // 4. 读取文件内容并写入
            fs::path dest_path = fs::path(STORAGE_DIR) / fs::path(filename).filename(); // 仅使用文件名，防目录遍历
            ofstream outfile(dest_path, ios::binary);

            char buffer[4096];
            uint64_t remain = file_size;
            while (remain > 0)
            {
                int to_read = (remain > sizeof(buffer)) ? sizeof(buffer) : remain;
                int ret = SSL_read(ssl, buffer, to_read);
                if (ret <= 0)
                    break;
                outfile.write(buffer, ret);
                remain -= ret;
            }
            outfile.close();

            if (remain == 0) {
                cout << "\033[32m[" << ip << "] Saved to: " << dest_path.string() << "\033[0m" << endl;
                system("./analysis");
            }
            else {
                cerr << "\033[31m[" << ip << "] File transfer incomplete!\033[0m" << endl;
            }
        }
    }

    void cleanup()
    {
        running = false;
        if (server_fd != -1)
            close(server_fd);
        if (ctx)
            SSL_CTX_free(ctx);
    }
};

int main()
{
    TLSAlice alice;
    alice.run(8443);
    return 0;
}