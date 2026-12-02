/* Baseline table-based SM4-ECB (experiment 5) as an OpenSSL provider */
#define main orig_main
#include "../src/sm4.cpp"
#undef main

struct Impl {
    uint32_t rk[SM4_KEY_SCHEDULE];
    explicit Impl(const unsigned char *k) { sm4_key_schedule(k, rk); }
    void blocks(unsigned char *out, const unsigned char *in, size_t n)
    {
        for (size_t i = 0; i < n; i++)
            sm4_encrypt_block(rk, in + 16 * i, out + 16 * i);
    }
};

#define CIPHER_NAME "SM4-ECB-REF"
#include "prov_sm4.hpp"
