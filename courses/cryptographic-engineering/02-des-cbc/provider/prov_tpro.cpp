/* DES-T-Pro.cpp (optimised T-table) as an OpenSSL provider */
#define IMPL_CLASS  DESOptimized
#define CIPHER_NAME "DES-CBC-TPRO"
#include "../src/DES-T-Pro.cpp"
#define IMPL_INIT() precompute_all_tables()
#include "prov_des_common.hpp"
