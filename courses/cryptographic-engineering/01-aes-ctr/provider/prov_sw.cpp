/*
 * prov_sw.cpp -- 基准软件实现（AES-128-CTR.cpp）的 provider 包装
 * 该实现内部会推进 counter，因此 IMPL_STATELESS = 0
 */
#define IMPL_CLASS      AES128_CTR
#define CIPHER_NAME     "AES-128-CTR-SW"
#define IMPL_STATELESS  0

/* 直接复用原始算法文件，不做任何修改 */
#include "../src/AES-128-CTR.cpp"
#include "prov_common.hpp"
