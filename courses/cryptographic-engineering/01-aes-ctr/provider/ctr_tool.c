/*
 * ctr_tool.c -- 用 provider 中指定的算法加解密一个文件
 *   用法: ctr_tool <算法名> <输入文件> <输出文件> <keyhex> <ivhex>
 * 例:   ctr_tool AES-128-CTR-OMP plain.bin out.bin 000102...0f f0f1...ff
 * 目的: 生成可与 `openssl enc -aes-128-ctr` 直接对比的密文文件。
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/err.h>

static int hex2bin(const char *hex, unsigned char *out, int n)
{
    int i;
    if ((int)strlen(hex) != n * 2)
        return 0;
    for (i = 0; i < n; i++) {
        unsigned int v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            return 0;
        out[i] = (unsigned char)v;
    }
    return 1;
}

int main(int argc, char **argv)
{
    const char *providers[] = { "default", "aesctr_sw", "aesctr_ni",
                                "aesctr_omp", "aesctr_niomp" };
    unsigned char key[16], iv[16];
    unsigned char inbuf[65536], outbuf[65536 + 32];
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    FILE *fi = NULL, *fo = NULL;
    int outl, ok = 0;
    size_t i, n;

    if (argc != 6) {
        fprintf(stderr,
                "用法: %s <算法名> <输入文件> <输出文件> <keyhex> <ivhex>\n",
                argv[0]);
        return 2;
    }
    if (!hex2bin(argv[4], key, 16) || !hex2bin(argv[5], iv, 16)) {
        fprintf(stderr, "key/iv 必须是 32 个十六进制字符\n");
        return 2;
    }

    for (i = 0; i < sizeof(providers) / sizeof(providers[0]); i++)
        OSSL_PROVIDER_load(NULL, providers[i]);

    cipher = EVP_CIPHER_fetch(NULL, argv[1], NULL);
    if (cipher == NULL) {
        fprintf(stderr, "找不到算法 %s\n", argv[1]);
        ERR_print_errors_fp(stderr);
        return 1;
    }
    if (EVP_CIPHER_get_key_length(cipher) != 16
        || EVP_CIPHER_get_iv_length(cipher) != 16) {
        fprintf(stderr, "该算法不是 128-bit key / 128-bit iv 的 CTR\n");
        return 1;
    }

    fi = fopen(argv[2], "rb");
    if (fi == NULL) {
        perror("打开输入文件");
        return 1;
    }
    fo = fopen(argv[3], "wb");
    if (fo == NULL) {
        perror("打开输出文件");
        fclose(fi);
        return 1;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL || !EVP_CipherInit_ex2(ctx, cipher, key, iv, 1, NULL))
        goto done;

    while ((n = fread(inbuf, 1, sizeof(inbuf), fi)) > 0) {
        if (!EVP_CipherUpdate(ctx, outbuf, &outl, inbuf, (int)n))
            goto done;
        if (fwrite(outbuf, 1, (size_t)outl, fo) != (size_t)outl)
            goto done;
    }
    if (!EVP_CipherFinal_ex(ctx, outbuf, &outl))
        goto done;
    if (outl > 0 && fwrite(outbuf, 1, (size_t)outl, fo) != (size_t)outl)
        goto done;

    ok = 1;
done:
    if (!ok)
        ERR_print_errors_fp(stderr);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    if (fi) fclose(fi);
    if (fo) fclose(fo);
    return ok ? 0 : 1;
}
