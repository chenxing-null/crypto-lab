/*
 * prov_omp.cpp -- OpenMP 实现（OpenMP.cpp）的 provider 包装
 *
 * 注意：OpenMP.cpp 的 ProcessCTR 使用成员 counter 作为"基址"，
 *       按 block_index 计算 base+i，但计算完并不回写 counter。
 *       因此这里 IMPL_STATELESS = 1：包装层维护自己的计数器，
 *       每次按当前计数器重新构造对象后再计算。
 *       （只增加一次密钥扩展的开销，不改动原算法任何一行。）
 */
#define IMPL_CLASS      AES128_CTR
#define CIPHER_NAME     "AES-128-CTR-OMP"
#define IMPL_STATELESS  1

#include "../src/OpenMP.cpp"
#include "prov_common.hpp"
