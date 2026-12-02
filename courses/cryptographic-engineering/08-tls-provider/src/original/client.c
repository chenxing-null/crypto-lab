/*
 * File Name: client.cpp
 * Author: crypto-lab
 */

#include <stdio.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#pragma comment(lib, "ws2_32.lib")

int main() {
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        printf("WSAStartup failed\n");
        return 1;
    }

    // 1.初始化 OpenSSL 上下文
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        ERR_print_errors_fp(stderr);
        WSACleanup();
        return 1;
    }
    
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == INVALID_SOCKET) {
        printf("Socket creation failed: %d\n", WSAGetLastError());
        SSL_CTX_free(ctx);
        WSACleanup();
        return 1;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(8888);
    
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    
    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("TCP Connect failed: %d\n", WSAGetLastError());
        closesocket(sock);
        SSL_CTX_free(ctx);
        WSACleanup();
        return 1;
    }

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, (int)sock);

    if (SSL_connect(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
    } else {
        printf("Connected with encryption: %s\n", SSL_get_cipher(ssl));

        const char* msg = "This is a secret message via TLS from Windows Client.";
        SSL_write(ssl, msg, (int)strlen(msg));

        char buf[1024] = {0};
        int len = SSL_read(ssl, buf, sizeof(buf) - 1);
        if (len > 0) {
            buf[len] = 0;
            printf("Server reply: %s\n", buf);
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    closesocket(sock);
    SSL_CTX_free(ctx);
    WSACleanup();
    return 0;
}