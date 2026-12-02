/* AES-NI SM4-ECB (4-block pipeline, experiment 5) as an OpenSSL provider */
#define main orig_main
#include "../src/aesni-sm4.cpp"
#undef main

struct Impl {
    SM4_AESNI s;
    explicit Impl(const unsigned char *k) : s(k) {}
    void blocks(unsigned char *out, const unsigned char *in, size_t n)
    {
        size_t i = 0;
        unsigned char ti[64], to[64];
        for (; i + 4 <= n; i += 4)
            s.Encrypt4Blocks(out + 16 * i, in + 16 * i);
        if (i < n) {
            memset(ti, 0, sizeof(ti));
            memset(to, 0, sizeof(to));
            memcpy(ti, in + 16 * i, (n - i) * 16);
            s.Encrypt4Blocks(to, ti);
            memcpy(out + 16 * i, to, (n - i) * 16);
        }
    }
};

#define CIPHER_NAME "SM4-ECB-AESNI"
#include "prov_sm4.hpp"
