/*
 * File Name: server.cpp
 * Author: crypto-lab
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#pragma comment(lib, "ws2_32.lib") 

typedef struct {
    SSL_CTX* ctx;
    SOCKET client_fd;
} ClientArgs;

void* client_handler(void* arg) {
    ClientArgs* args = (ClientArgs*)arg;
    pthread_detach(pthread_self());

    // 3. SSL 对象创建与绑定
    SSL* ssl = SSL_new(args->ctx);
    SSL_set_fd(ssl, (int)args->client_fd); // OpenSSL 接受 int 类型的 fd

    // 4. 执行 TLS 握手
    if (SSL_accept(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
    } else {
        // 握手成功日志
        printf("[Thread %lu] Handshake Success! Cipher: %s\n", pthread_self(), SSL_get_cipher(ssl));
        printf("[Thread %lu] Processing business logic... (Sleeping 5s)\n", pthread_self());

        Sleep(5000); // 模拟并发休眠
        printf("[Thread %lu] Work done. Reading data...\n", pthread_self());

        // 4. 数据交互
        char buf[1024] = { 0 };
        int len = SSL_read(ssl, buf, sizeof(buf) - 1);
        if (len > 0) {
            printf("[Thread %lu] Recv: %s\n", pthread_self(), buf);
            
            // 发送回复
            const char* reply = "Hello from Windows Concurrent Secure Server!";
            SSL_write(ssl, reply, strlen(reply));
        }
    }

    // 4. 资源清理 (Windows 使用 closesocket)
    SSL_shutdown(ssl);
    SSL_free(ssl);
    closesocket(args->client_fd); 
    free(args);
    return NULL;
}

int main() {
    // 0. Windows Winsock 初始化
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("WSAStartup failed\n");
        return 1;
    }

    // 1. OpenSSL 初始化
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) { ERR_print_errors_fp(stderr); return 1; }

    // 2.加载证书和私钥 (cert.pem 和 key.pem)
    if (SSL_CTX_use_certificate_file(ctx, "cert.pem", SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, "key.pem", SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr); return 1;
    }

    // 2. 创建监听 Socket
    SOCKET server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == INVALID_SOCKET) {
        printf("Socket creation failed: %d\n", WSAGetLastError());
        return 1;
    }

    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(8888);
    addr.sin_addr.s_addr = INADDR_ANY;

    // 端口复用配置 (Windows 下参数是指针)
    char opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (bind(server_fd, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("Bind failed: %d\n", WSAGetLastError());
        return 1;
    }

    listen(server_fd, 10);
    printf("Server listening on 8888 (Windows Multi-thread)...\n");

    // 3. 主循环：接受连接并分发线程
    while (1) {
        struct sockaddr_in client_addr;
        int len = sizeof(client_addr);
        
        // 主线程阻塞在这里等待新连接
        SOCKET client_fd = accept(server_fd, (struct sockaddr*)&client_addr, &len);

        if (client_fd != INVALID_SOCKET) {
            // 准备参数
            ClientArgs* args = malloc(sizeof(ClientArgs));
            args->ctx = ctx;
            args->client_fd = client_fd;

            pthread_t tid;
            // 创建新线程处理该连接
            pthread_create(&tid, NULL, client_handler, args);
        }
    }

    // 4. 清理
    closesocket(server_fd);
    SSL_CTX_free(ctx);
    WSACleanup();
    return 0;
}