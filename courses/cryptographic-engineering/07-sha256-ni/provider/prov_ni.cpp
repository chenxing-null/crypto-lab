#define restrict __restrict
/* SHA-NI SHA-256 (experiment 7) as an OpenSSL digest provider */
#define main orig_main
#include "../src/shani/sha256.c"
#undef main
#define CIPHER_NAME "SHA256-NI"
#include "prov_sha256.hpp"
