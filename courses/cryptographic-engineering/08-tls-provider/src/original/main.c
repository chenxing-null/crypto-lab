/*
 * File Name: main.c
 * Author: crypto-lab
 */

#include <stdio.h>
#include <string.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>

void handleErrors() {
    ERR_print_errors_fp(stderr);
    abort();
}

int main() {
    OSSL_PROVIDER *def = NULL;
    OSSL_PROVIDER *chen = NULL;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;

    // 1. 加载 Default Provider
    def = OSSL_PROVIDER_load(NULL, "default");
    if (!def) handleErrors();

    // 2. DLL Provider
    // ChenZucProvider.dll
    chen = OSSL_PROVIDER_load(NULL, "ChenZucProvider");
    printf("Provider 'ChenZucProvider' loaded successfully!\n");

    // 3. Fetch 算法
    // 使用 "provider=chen_zuc" 属性筛选
    cipher = EVP_CIPHER_fetch(NULL, "ZUC", "provider=chen_zuc");
    printf("Algorithm ZUC fetched from provider!\n");

    unsigned char key[16] = { // 128-bit key
        0x3d, 0x4c, 0x4b, 0xe9, 0x6a, 0x82, 0xfd, 0xae,
        0xb5, 0x8f, 0x64, 0x1d, 0xb1, 0x7b, 0x45, 0x5b
    };
    unsigned char iv[16] = { // 128-bit IV
        0x84, 0x31, 0x9a, 0xa8, 0xde, 0x69, 0x15, 0xca,
        0x1f, 0x6b, 0xda, 0x6b, 0xfb, 0xd8, 0xc7, 0x66
    };
    unsigned char plaintext[] = "Hello, OpenSSL Provider! ZUC is running.";
    unsigned char ciphertext[128] = {0};
    unsigned char decryptedtext[128] = {0};
    int len;
    int ciphertext_len;
    int decryptedtext_len;

    // 5. 执行加密
    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) handleErrors();

    // Init: 1 表示加密
    if (1 != EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, 1)) handleErrors();

    // Update
    if (1 != EVP_CipherUpdate(ctx, ciphertext, &len, plaintext, strlen((char *)plaintext)))
        handleErrors();
    ciphertext_len = len;

    // Final
    if (1 != EVP_CipherFinal_ex(ctx, ciphertext + len, &len)) handleErrors();
    ciphertext_len += len;

    printf("Encryption Success.\n");
    printf("Ciphertext (Hex): ");
    for(int i=0; i<ciphertext_len; i++) printf("%02x ", ciphertext[i]);
    printf("\n");

    // 6. 执行解密 (重用 Context 或 New 一个新的)
    EVP_CIPHER_CTX_reset(ctx); // 重置上下文
    // Init: 0 表示解密
    if (1 != EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, 0)) handleErrors();

    if (1 != EVP_CipherUpdate(ctx, decryptedtext, &len, ciphertext, ciphertext_len))
        handleErrors();
    decryptedtext_len = len;

    if (1 != EVP_CipherFinal_ex(ctx, decryptedtext + len, &len)) handleErrors();
    decryptedtext_len += len;

    decryptedtext[decryptedtext_len] = '\0'; // 补零以便打印字符串

    printf("Decryption Success.\n");
    printf("Recovered Text: %s\n", decryptedtext);

    // 7. 清理
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    OSSL_PROVIDER_unload(chen);
    OSSL_PROVIDER_unload(def);

    return 0;
}