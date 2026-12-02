#ifndef AES_BIT_SLICED_H
#define AES_BIT_SLICED_H

#include "common.h"

#include <cstdint>
#include <array>
#include <vector>
#include <iostream>
#include <iomanip>
#include <sstream>

using u8 = uint8_t;
using slice_reg = uint64_t;

constexpr int BLOCK_SIZE = 16;  // AES block:16-byte
constexpr int NUM_ROUNDS = 10;  // AES-128 10-round
constexpr int SLICE_WIDTH = 64; // 64-bit OS

inline std::string bytes_to_hex(const std::vector<u8>& v)
{
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (u8 b : v)
        oss << std::setw(2) << (int)b;
    oss << std::dec;
    return oss.str();
}

#endif