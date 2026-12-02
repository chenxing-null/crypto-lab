/*
 * File Name: zuc.h
 * Author: crypto-lab
 */

#ifndef ZUC_CORE_H
#define ZUC_CORE_H

#include <stdint.h>
#include <stddef.h>

typedef unsigned char uint8_t;
typedef unsigned int uint32_t;

typedef struct {
    uint32_t LFSR[16];
    uint32_t R1;
    uint32_t R2;
} ZUC_CTX;

void ZUC_Init(ZUC_CTX *ctx, const uint8_t *key, const uint8_t *iv);

void ZUC_ProcessData(ZUC_CTX *ctx, const uint8_t *in, uint8_t *out, size_t len);

#endif