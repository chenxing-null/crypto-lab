#ifndef KEY_EXPANSION_H
#define KEY_EXPANSION_H

#include "common.h"
#include "aes_bit_sliced.h"
#include "slicing.h"
#include "sbox.h"
#include <array>

class KeyExpansion
{
public:
    static bool expand_key(const std::array<u8, 16>& key, std::array<std::array<u8, 16>, NUM_ROUNDS + 1>& round_keys)
    {
        round_keys[0] = key;

        const u8 RCON[11] = { 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36 };

        for (int i = 1; i <= NUM_ROUNDS; ++i)
        {
            u8 temp[4] = {
                round_keys[i - 1][13],
                round_keys[i - 1][14],
                round_keys[i - 1][15],
                round_keys[i - 1][12] };

            for (int j = 0; j < 4; ++j)
                temp[j] = SBox::lookup(temp[j]);

            temp[0] ^= RCON[i];

            for (int col = 0; col < 4; ++col)
            {
                for (int row = 0; row < 4; ++row)
                {
                    int idx = col * 4 + row;
                    if (col == 0)
                    {
                        round_keys[i][idx] = round_keys[i - 1][idx] ^ temp[row];
                    }
                    else
                    {
                        round_keys[i][idx] = round_keys[i - 1][idx] ^ round_keys[i][idx - 4];
                    }
                }
            }
        }

        return true;
    }

    static bool slice_round_keys(const std::array<std::array<u8, 16>, NUM_ROUNDS + 1>& round_keys,
        int num_blocks,
        std::array<std::array<slice_reg, 128>, NUM_ROUNDS + 1>& out_sliced_keys)
    {
        for (int r = 0; r <= NUM_ROUNDS; ++r)
        {
            if (!BitSlicer::slice_round_key(round_keys[r], num_blocks, out_sliced_keys[r]))
            {
                return false;
            }
        }
        return true;
    }
};

#endif // KEY_EXPANSION_H