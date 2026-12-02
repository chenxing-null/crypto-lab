/* DES-CBC.cpp (baseline S-box table) as an OpenSSL provider */
#define IMPL_CLASS  DESTable
#define CIPHER_NAME "DES-CBC-SW"
#include "../src/DES-CBC.cpp"
#define IMPL_INIT() precompute_perm_tables()
#include "prov_des_common.hpp"
