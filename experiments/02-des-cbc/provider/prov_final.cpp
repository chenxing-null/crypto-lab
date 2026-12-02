/* DES-CBC-Final.cpp (OpenSSL-style final version) as an OpenSSL provider */
#define IMPL_CLASS  DES_OpenSSL_Style
#define CIPHER_NAME "DES-CBC-FINAL"
#include "../src/DES-CBC-Final.cpp"
#define IMPL_INIT() precompute_all_tables()
#include "prov_des_common.hpp"
