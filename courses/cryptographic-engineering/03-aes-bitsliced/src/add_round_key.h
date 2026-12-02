#ifndef ADD_ROUND_KEY_H
#define ADD_ROUND_KEY_H

#include "common.h"
#include "aes_bit_sliced.h"

class AddRoundKey
{
public:
	static bool apply(const std::array<slice_reg, 128>& round_key,
		std::array<slice_reg, 128>& state)
	{
		for (int i = 0; i < 128; ++i)
			state[i] ^= round_key[i];
		return true;
	}
};

#endif // ADD_ROUND_KEY_H