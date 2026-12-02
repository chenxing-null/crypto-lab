/*
 * File Name: Bob.cpp
 * Author: crypto-lab
 */

#include "gcm_provider.hpp"
#include <iostream>
#include <fstream>
#include <filesystem>
#include <vector>
#include <unistd.h>
#include <arpa/inet.h>
#include <thread>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <vector>
#include <unistd.h>
#include <arpa/inet.h>
#include <thread>

using namespace std;
namespace fs = std::filesystem;

// 文件夹配置
const string UPLOAD_DIR = "./client_upload";
const string ARCHIVE_DIR = "./client_archive";

void keylog_callback(const SSL *ssl, const char *line)
{
}

int verify_callback(int preverify_ok, X509_STORE_CTX *x509_ctx)
{
    if (!preverify_ok)
    {
        int err = X509_STORE_CTX_get_error(x509_ctx);
        cerr << "\033[31m[Bob] Server Cert Verification Failed: "
             << X509_verify_cert_error_string(err) << "\033[0m" << endl;
        return 0;
    }
    return 1;
}

class TLSBob
{
    SSL_CTX *ctx;
    int client_fd;
    SSL *ssl;

public:
    TLSBob() : ctx(nullptr), client_fd(-1), ssl(nullptr)
    {
        // 创建所需目录
        if (!fs::exists(UPLOAD_DIR))
            fs::create_directory(UPLOAD_DIR);
        if (!fs::exists(ARCHIVE_DIR))
            fs::create_directory(ARCHIVE_DIR);
    }
    ~TLSBob() { cleanup(); }

    void cleanup()
    {
        if (ssl)
        {
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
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

    bool connect_server(const string &host, int port)
    {

        if (ctx)
            SSL_CTX_free(ctx);
        ctx = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
        SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256"); // 协商 AES-GCM

        if (SSL_CTX_use_certificate_file(ctx, "client-cert.pem", SSL_FILETYPE_PEM) <= 0)
        {
            cerr << "Failed to load client cert" << endl;
            return false;
        }
        if (SSL_CTX_use_PrivateKey_file(ctx, "client-key.pem", SSL_FILETYPE_PEM) <= 0)
        {
            cerr << "Failed to load client key" << endl;
            return false;
        }
        if (!SSL_CTX_load_verify_locations(ctx, "ca-cert.pem", NULL))
        {
            cerr << "Failed to load CA cert" << endl;
            return false;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verify_callback);

        client_fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr = {AF_INET, htons(port)};
        inet_pton(AF_INET, host.c_str(), &addr.sin_addr);

        cout << "Connecting to " << host << ":" << port << "..." << endl;
        if (connect(client_fd, (sockaddr *)&addr, sizeof(addr)) < 0)
        {
            perror("Connect failed");
            return false;
        }

        ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client_fd);
        SSL_set_tlsext_host_name(ssl, "localhost");

        auto th0 = chrono::steady_clock::now();
        if (SSL_connect(ssl) <= 0)
        {
            ERR_print_errors_fp(stderr);
            return false;
        }
        auto th1 = chrono::steady_clock::now();
        cout << "\033[32mTLS Handshake Success! Ready to upload.\033[0m"
             << " handshake=" << chrono::duration<double, milli>(th1 - th0).count() << " ms" << endl;
        return true;
    }

    void run(const string &host, int port)
    {
        // 加载默认 Provider
        if (getenv("NO_CUSTOM") == NULL) {
            OSSL_PROVIDER_add_builtin(NULL, "custom_gcm", custom_gcm_provider_init);
            OSSL_PROVIDER_load(NULL, "custom_gcm");
            OSSL_PROVIDER_load(NULL, "default");
            EVP_set_default_properties(NULL, "?provider=custom_gcm");
        } else {
            OSSL_PROVIDER_load(NULL, "default");
        }

        // 保持连接，持续扫描
        while (true)
        {
            if (!ssl)
            {
                if (!connect_server(host, port))
                {
                    cout << "Connection failed. Retrying in 5s..." << endl;
                    sleep(5);
                    continue;
                }
            }

            scan_and_send();
            sleep(2); // 2秒扫描一次
        }
    }

    void scan_and_send()
    {
        try
        {
            for (const auto &entry : fs::directory_iterator(UPLOAD_DIR))
            {
                if (entry.is_regular_file())
                {
                    string filename = entry.path().filename().string();
                    uint64_t filesize = entry.file_size();

                    cout << "Found file: " << filename << " (" << filesize << " bytes). Sending..." << endl;

                    auto t0 = chrono::steady_clock::now();
                    bool sent = send_file_protocol(entry.path().string(), filename, filesize);
                    auto t1 = chrono::steady_clock::now();
                    if (sent && filesize > 0) {
                        double sec = chrono::duration<double>(t1 - t0).count();
                        printf("THROUGHPUT %s %.2f MB/s\n", filename.c_str(), filesize / sec / 1e6);
                    }
                    if (sent)
                    {
                        // 发送成功，移动到归档目录
                        fs::rename(entry.path(), fs::path(ARCHIVE_DIR) / filename);
                        cout << "Moved to archive: " << filename << endl;
                    }
                    else
                    {
                        cerr << "Failed to send " << filename << ". Will retry." << endl;
                        // 连接断开处理
                        cleanup();
                        return;
                    }
                }
            }
        }
        catch (const fs::filesystem_error &e)
        {
            cerr << "Filesystem error: " << e.what() << endl;
        }
    }


    bool send_file_protocol(string filepath, string filename, uint64_t filesize)
    {
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        EVP_MD *sha = EVP_MD_fetch(NULL, "SHA2-256", NULL);
        EVP_DigestInit_ex2(md, sha, NULL);

        ifstream infile(filepath, ios::binary);
        char hashbuf[16384];
        while (infile.read(hashbuf, sizeof(hashbuf)) || infile.gcount() > 0)
            EVP_DigestUpdate(md, hashbuf, (size_t)infile.gcount());
        unsigned char digest[32];
        unsigned int dlen = 0;
        EVP_DigestFinal_ex(md, digest, &dlen);
        EVP_MD_CTX_free(md);
        EVP_MD_free(sha);
        infile.clear();
        infile.seekg(0);

        uint32_t name_len = htonl((uint32_t)filename.length());
        if (SSL_write(ssl, &name_len, 4) <= 0)
            return false;
        if (SSL_write(ssl, filename.c_str(), (int)filename.length()) <= 0)
            return false;

        unsigned char size_buf[8];
        uint64_t sz = filesize;
        for (int i = 7; i >= 0; i--) { size_buf[i] = sz & 0xFF; sz >>= 8; }
        if (SSL_write(ssl, size_buf, 8) <= 0)
            return false;
        if (SSL_write(ssl, digest, 32) <= 0)
            return false;

        char buffer[16384];
        while (infile.read(buffer, sizeof(buffer)) || infile.gcount() > 0) {
            int n = (int)infile.gcount();
            if (SSL_write(ssl, buffer, n) != n)
                return false;
        }

        char ack = 0;
        int r = SSL_read(ssl, &ack, 1);
        return r == 1 && ack == '1';
    }

};

int main(int argc, char *argv[])
{
    TLSBob bob;
    string ip = "127.0.0.1";
    if (argc > 1)
        ip = argv[1];
    bob.run(ip, 8443);
    return 0;
}