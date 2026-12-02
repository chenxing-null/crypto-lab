/* Baseline CPU AES-128-ECB (experiment 4) as an OpenSSL provider */
#define main orig_main
#include "../src/cpu/aes_cpu.cpp"
#undef main

#define CIPHER_NAME "AES-128-ECB-CPU"
#define IMPL_ENCRYPT(buf, n, key) do { \
    unsigned char _w[176]; \
    aes_key_expansion((key), _w); \
    for (unsigned long _b = 0; _b < (unsigned long)(n) / 16; _b++) \
        aes128_encrypt_block((buf) + _b * 16, _w); \
} while (0)
#include "prov_ecb_cpu.hpp"
