#ifndef SHA256_H
#define SHA256_H

#include <stdint.h>
#include <string.h>
#include <stddef.h>

#define SHA256_DIGEST_LENGTH 32 // 摘要输出长度
#define SHA256_CBLOCK 64 // SHA256消息分组长度 64-Bytes = 512-bits

typedef struct {
	uint32_t h[8]; // 算法中间状态/寄存器 H0...H7
	uint64_t total_bits;// 保存输入消息的长度信息
	uint8_t data[SHA256_CBLOCK]; // 消息输入缓冲区，处理不满 64-Bytes 的参与数据
	unsigned int num; // 当前缓冲区待处理的字节数
} SHA256_CTX;

void SHA256_Init(SHA256_CTX* c); // 初始化上下文
void SHA256_Update(SHA256_CTX* c, const void* data, size_t len); // 数据更新，迭代函数
void SHA256_Final(unsigned char* md, SHA256_CTX* c); // 结果导出

#endif // !SHA256_H