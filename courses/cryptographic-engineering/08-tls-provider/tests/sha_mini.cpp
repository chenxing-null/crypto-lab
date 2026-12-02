#include "gcm_provider.hpp"
#include <cstdio>
#include <cstring>
#include <openssl/provider.h>
#include <openssl/evp.h>

int main() {
    OSSL_PROVIDER_add_builtin(NULL, "custom_gcm", custom_gcm_provider_init);
    OSSL_PROVIDER_load(NULL, "custom_gcm");
    OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_load(NULL, "sha_prov");
    EVP_MD *md = EVP_MD_fetch(NULL, "SHA2-256", "provider=crypto_sha");
    if (!md) { printf("fetch sha fail\n"); return 1; }
    unsigned char out[32];
    unsigned int outl = 0;
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    EVP_DigestInit_ex2(c, md, NULL);
    EVP_DigestUpdate(c, "abc", 3);
    EVP_DigestFinal_ex(c, out, &outl);
    printf("abc = ");
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");
    printf("expect ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n");
    EVP_MD_CTX_free(c);
    EVP_MD_free(md);
    return 0;
}
