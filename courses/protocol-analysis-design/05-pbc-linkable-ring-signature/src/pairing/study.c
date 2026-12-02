#include <pbc/pbc.h>
#include <string.h>
#include <stdio.h>

#define TYPEA_PARAMS                                           \
    "type a\n"                                                 \
    "q 87807107996633125224377819847540498158068831994142082"  \
    "1102865339926647563088022295707862517942266222142315585"  \
    "8769582317459277713367317481324925129998224791\n"         \
    "h 12016012264891146079388821366740534204802954401251311"  \
    "822919615131047207289359704531102844802183906537786776\n" \
    "r 730750818665451621361119245571504901405976559617\n"     \
    "exp2 159\n"                                               \
    "exp1 107\n"                                               \
    "sign1 1\n"                                                \
    "sign0 1\n"
int main() {
    pairing_t pairing;
    pairing_init_set_buf(pairing, TYPEA_PARAMS, strlen(TYPEA_PARAMS));
    // 定义群元素
    element_t g, h, result1, result2, result3;
    element_t a, b;
  
    // 初始化群元素
    element_init_G1(g, pairing);
    element_init_G1(h, pairing);
    element_init_GT(result1, pairing);
    element_init_GT(result2, pairing);
    element_init_GT(result3, pairing);
    element_init_Zr(a, pairing);
    element_init_Zr(b, pairing);
  
    // 生成随机元素
    element_random(g);
    element_random(h);
    element_random(a);
    element_random(b);
     
    // 计算e(g,h)^(a*b)
    pairing_apply(result3, g, h, pairing);
    element_pow_zn(result3, result3, a);
    element_pow_zn(result3, result3, b);
  
    // 计算g^a和g^b
    element_pow_zn(g, g, a);
    element_pow_zn(h, h, b);
  
    // 计算e(g^a, h^b)
    pairing_apply(result1, g, h, pairing);
    pairing_apply(result2, h, g, pairing);
  
  
  
    // 输出结果
    printf("Result of pairing e(g^a, h^b): ");
    element_printf("%B\n", result1);
  
    printf("Result of pairing e(h^b, g^a): ");
    element_printf("%B\n", result2);
  
    printf("Result of pairing e(g, h)^(a*b): ");
    element_printf("%B\n", result3);
  
    // 清理元素
    element_clear(g);
    element_clear(h);
    element_clear(result1);
    element_clear(result2);
    element_clear(result3);
    element_clear(a);
    element_clear(b);
    pairing_clear(pairing);
  
    return 0;
}