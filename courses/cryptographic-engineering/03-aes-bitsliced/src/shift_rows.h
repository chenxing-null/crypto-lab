#ifndef SHIFT_ROWS_H
#define SHIFT_ROWS_H
#include "common.h"
#include "aes_bit_sliced.h"

class ShiftRows
{
public:
    static bool apply(std::array<slice_reg, 128>& state)
    {
        std::array<slice_reg, 128> tmp = state;
        static constexpr int SHIFTPERM[16] = {
            0, 5, 10, 15,
            4, 9, 14, 3,
            8, 13, 2, 7,
            12, 1, 6, 11 };
        for (int new_byte = 0; new_byte < 16; ++new_byte)
        {
            int old_byte = SHIFTPERM[new_byte];
            for (int bit = 0; bit < 8; ++bit)
            {
                state[new_byte * 8 + bit] = tmp[old_byte * 8 + bit];
            }
        }
        return true;
    }
};

#endif // SHIFT_ROWS_H