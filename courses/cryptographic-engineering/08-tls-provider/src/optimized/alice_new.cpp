/*
 * File Name: Alice.cpp
 * Author: crypto-lab
 */

#include "gcm_provider.hpp"
#include <iostream>
#include <thread>
#include <atomic>
#include <vector>
#include <fstream>
#include <filesystem>
#include <unistd.h>
#include <arpa/inet.h>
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
        if (getenv("NO_CUSTOM") == NULL) {
            OSSL_PROVIDER_add_builtin(NULL, "custom_gcm", custom_gcm_provider_init);
            OSSL_PROVIDER_load(NULL, "custom_gcm");
            OSSL_PROVIDER_load(NULL, "default");
            EVP_set_default_properties(NULL, "?provider=custom_gcm");
        } else {
            OSSL_PROVIDER_load(NULL, "default");
        }

        EVP_CIPHER *ci = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
        EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", NULL);
        printf("[provider] AES-128-GCM <- %s\n", ci ? OSSL_PROVIDER_get0_name(EVP_CIPHER_get0_provider(ci)) : "none");
        printf("[provider] SHA2-256    <- %s\n", md ? OSSL_PROVIDER_get0_name(EVP_MD_get0_provider(md)) : "none");
        EVP_CIPHER_free(ci); EVP_MD_free(md);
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
            uint32_t name_len_net;
            if (!read_n_bytes(ssl, (char *)&name_len_net, 4))
                break;
            uint32_t name_len = ntohl(name_len_net);
            if (name_len == 0 || name_len > 1024)
                break;

            vector<char> name_buf(name_len + 1);
            if (!read_n_bytes(ssl, name_buf.data(), name_len))
                break;
            name_buf[name_len] = 0;
            string filename = name_buf.data();

            unsigned char size_buf[8];
            if (!read_n_bytes(ssl, (char *)size_buf, 8))
                break;
            uint64_t file_size = 0;
            for (int i = 0; i < 8; i++)
                file_size = (file_size << 8) | size_buf[i];

            unsigned char want[32];
            if (!read_n_bytes(ssl, (char *)want, 32))
                break;

            if (file_size > (1ULL << 30))
                break;

            cout << "[33m[" << ip << "] Receiving: " << filename
                 << " (" << file_size << " bytes)[0m" << endl;

            fs::path dest = fs::path(STORAGE_DIR) / fs::path(filename).filename();
            fs::path tmp = dest;
            tmp += ".part";

            ofstream outfile(tmp, ios::binary);
            EVP_MD_CTX *md = EVP_MD_CTX_new();
            EVP_MD *sha = EVP_MD_fetch(NULL, "SHA2-256", NULL);
            EVP_DigestInit_ex2(md, sha, NULL);

            char buffer[16384];
            uint64_t remain = file_size;
            bool ok = true;
            while (remain > 0) {
                int to_read = (remain > sizeof(buffer)) ? sizeof(buffer) : (int)remain;
                int ret = SSL_read(ssl, buffer, to_read);
                if (ret <= 0) { ok = false; break; }
                outfile.write(buffer, ret);
                EVP_DigestUpdate(md, buffer, ret);
                remain -= ret;
            }
            outfile.close();

            unsigned char got[32];
            unsigned int gotlen = 0;
            EVP_DigestFinal_ex(md, got, &gotlen);
            EVP_MD_CTX_free(md);
            EVP_MD_free(sha);

            if (ok && remain == 0 && memcmp(got, want, 32) == 0) {
                fs::rename(tmp, dest);
                SSL_write(ssl, "1", 1);
                cout << "[32m[" << ip << "] Saved to: " << dest.string()
                     << " (SHA-256 verified)[0m" << endl;
            } else {
                fs::remove(tmp);
                SSL_write(ssl, "0", 1);
                cerr << "[31m[" << ip << "] Integrity check failed: "
                     << filename << "[0m" << endl;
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