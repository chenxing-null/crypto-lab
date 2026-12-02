#define restrict __restrict
/* Software SHA-256 (experiment 7) as an OpenSSL digest provider */
#define main orig_main
#include "../src/sha256/sha256.c"
#undef main
#define CIPHER_NAME "SHA256-SW"
#include "prov_sha256.hpp"
