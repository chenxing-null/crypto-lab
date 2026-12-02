/* T-table CPU AES-128-ECB (experiment 4) as an OpenSSL provider */
#define main orig_main
#include "../src/cpu/aes_t_cpu.cpp"
#undef main

#define CIPHER_NAME "AES-128-ECB-TCPU"
#define IMPL_ENCRYPT(buf, n, key) encrypt_aes_optimized((key), (buf), (n))
#define IMPL_INIT() initT_tables()
#include "prov_ecb_cpu.hpp"
