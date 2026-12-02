/*
 * prov_niomp.cpp -- AES-NI + OpenMP 实现（AESNI-OpenMp.cpp）的 provider 包装
 * 该实现内部会推进 iv_counter，因此 IMPL_STATELESS = 0
 */
#define IMPL_CLASS      AES128_CTR_AESNI
#define CIPHER_NAME     "AES-128-CTR-NIOMP"
#define IMPL_STATELESS  0

#include "../src/AESNI-OpenMp.cpp"
#include "prov_common.hpp"
