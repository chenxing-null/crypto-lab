#ifndef SLICING_H
#define SLICING_H

#include "common.h"
#include "aes_bit_sliced.h"

class BitSlicer
{
public:
	static bool slice_blocks(const std::vector<u8>& plaintext_blocks, int num_blocks, std::array<slice_reg, 128>& out_slices)
	{
		if (plaintext_blocks.size() != (size_t)num_blocks * BLOCK_SIZE)
		{
			return false;
		}
		if (num_blocks > SLICE_WIDTH)
		{
			return false;
		}

		for (int i = 0; i < 128; ++i)
			out_slices[i] = 0ULL;

		for (int block_idx = 0; block_idx < num_blocks; ++block_idx)
		{
			const u8* block = &plaintext_blocks[block_idx * BLOCK_SIZE];
			for (int bit_pos = 0; bit_pos < 128; ++bit_pos)
			{
				int byte_idx = bit_pos / 8;
				int bit_in_byte = 7 - (bit_pos % 8);
				u8 current = block[byte_idx];
				u8 bitv = (current >> bit_in_byte) & 0x1;
				if (bitv)
					out_slices[bit_pos] |= (slice_reg(1) << block_idx);
			}
		}
		return true;
	}

	static bool unslice_blocks(const std::array<slice_reg, 128>& in_slices,
		int num_blocks,
		std::vector<u8>& out_blocks)
	{
		if (num_blocks > SLICE_WIDTH)
		{
			return false;
		}
		out_blocks.assign(num_blocks * BLOCK_SIZE, 0);

		for (int block_idx = 0; block_idx < num_blocks; ++block_idx)
		{
			u8* block = &out_blocks[block_idx * BLOCK_SIZE];
			for (int bit_pos = 0; bit_pos < 128; ++bit_pos)
			{
				int byte_idx = bit_pos / 8;
				int bit_in_byte = 7 - (bit_pos % 8);
				slice_reg plane = in_slices[bit_pos];
				u8 bitv = ((plane >> block_idx) & 0x1);
				if (bitv)
					block[byte_idx] |= (1 << bit_in_byte);
			}
		}
		return true;
	}

	static bool slice_round_key(const std::array<u8, 16>& rk,
		int num_blocks,
		std::array<slice_reg, 128>& out_slices)
	{
		if (num_blocks > SLICE_WIDTH)
			return false;
		slice_reg lane_mask = (num_blocks >= 64) ? ~0ULL : ((slice_reg(1) << num_blocks) - 1);
		for (int bit_pos = 0; bit_pos < 128; ++bit_pos)
		{
			int byte_idx = bit_pos / 8;
			int bit_in_byte = 7 - (bit_pos % 8);
			u8 keyb = rk[byte_idx];
			u8 bitv = (keyb >> bit_in_byte) & 0x1;
			out_slices[bit_pos] = bitv ? lane_mask : 0ULL;
		}
		return true;
	}
};

#endif // SLICING_H