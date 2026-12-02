#ifndef MIX_COLUMNS_H
#define MIX_COLUMNS_H

#include "common.h"
#include "aes_bit_sliced.h"

class MixColumns
{
public:
	static bool apply(std::array<slice_reg, 128>& state)
	{
		std::array<slice_reg, 128> tmp = state;

		for (int col = 0; col < 4; ++col)
		{
			int base = col * 32;

			std::array<slice_reg, 8> a0, a1, a2, a3;
			std::array<slice_reg, 8> b0, b1, b2, b3;

			for (int bit = 0; bit < 8; ++bit)
			{
				a0[bit] = tmp[base + bit];
				a1[bit] = tmp[base + 8 + bit];
				a2[bit] = tmp[base + 16 + bit];
				a3[bit] = tmp[base + 24 + bit];
			}

			compute_mixcolumns(a0, a1, a2, a3, b0, b1, b2, b3);

			for (int bit = 0; bit < 8; ++bit)
			{
				state[base + bit] = b0[bit];
				state[base + 8 + bit] = b1[bit];
				state[base + 16 + bit] = b2[bit];
				state[base + 24 + bit] = b3[bit];
			}
		}

		return true;
	}

private:
	static void compute_mixcolumns(const std::array<slice_reg, 8>& a0,
		const std::array<slice_reg, 8>& a1,
		const std::array<slice_reg, 8>& a2,
		const std::array<slice_reg, 8>& a3,
		std::array<slice_reg, 8>& b0,
		std::array<slice_reg, 8>& b1,
		std::array<slice_reg, 8>& b2,
		std::array<slice_reg, 8>& b3)
	{
		std::array<slice_reg, 8> a02, a12, a22, a32;
		gf_mul2_boolean_correct(a0, a02);
		gf_mul2_boolean_correct(a1, a12);
		gf_mul2_boolean_correct(a2, a22);
		gf_mul2_boolean_correct(a3, a32);

		std::array<slice_reg, 8> a03, a13, a23, a33;
		for (int i = 0; i < 8; ++i)
		{
			a03[i] = a02[i] ^ a0[i];
			a13[i] = a12[i] ^ a1[i];
			a23[i] = a22[i] ^ a2[i];
			a33[i] = a32[i] ^ a3[i];
		}

		for (int i = 0; i < 8; ++i)
		{
			b0[i] = a02[i] ^ a13[i] ^ a2[i] ^ a3[i];
		}

		for (int i = 0; i < 8; ++i)
		{
			b1[i] = a0[i] ^ a12[i] ^ a23[i] ^ a3[i];
		}

		for (int i = 0; i < 8; ++i)
		{
			b2[i] = a0[i] ^ a1[i] ^ a22[i] ^ a33[i];
		}

		for (int i = 0; i < 8; ++i)
		{
			b3[i] = a03[i] ^ a1[i] ^ a2[i] ^ a32[i];
		}
	}

	static void gf_mul2_boolean_correct(const std::array<slice_reg, 8>& x, std::array<slice_reg, 8>& y)
	{
		y[0] = x[1];
		y[1] = x[2];
		y[2] = x[3];
		y[3] = x[4] ^ x[0];
		y[4] = x[5] ^ x[0];
		y[5] = x[6];
		y[6] = x[7] ^ x[0];
		y[7] = x[0];
	}
};

#endif