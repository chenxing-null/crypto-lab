/*
 * prov_ni.cpp -- AES-NI 实现（AESNI.cpp）的 provider 包装
 * 该实现内部会推进 iv_counter，因此 IMPL_STATELESS = 0
 */
#define IMPL_CLASS      AES128_CTR_AESNI
#define CIPHER_NAME     "AES-128-CTR-NI"
#define IMPL_STATELESS  0

#include "../src/AESNI.cpp"
#include "prov_common.hpp"
