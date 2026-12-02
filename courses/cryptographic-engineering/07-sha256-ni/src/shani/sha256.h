#ifndef SHA256_H
#define SHA256_H

#include <stdint.h>
#include <string.h>
#include <stddef.h>

#define SHA256_DIGEST_LENGTH 32 
#define SHA256_CBLOCK 64 

typedef struct {
	uint32_t h[8]; 
	uint64_t total_bits;
	uint8_t data[SHA256_CBLOCK]; 
	unsigned int num; 
} SHA256_CTX;

void SHA256_Init(SHA256_CTX* c); 
void SHA256_Update(SHA256_CTX* c, const void* data, size_t len); 
void SHA256_Final(unsigned char* md, SHA256_CTX* c); 

#endif // !SHA256_H