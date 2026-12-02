/* DES-T.cpp (T-table) as an OpenSSL provider */
#define IMPL_CLASS  DESTableT
#define CIPHER_NAME "DES-CBC-T"
#include "../src/DES-T.cpp"
#define IMPL_INIT() precompute_perm_tables()
#include "prov_des_common.hpp"
