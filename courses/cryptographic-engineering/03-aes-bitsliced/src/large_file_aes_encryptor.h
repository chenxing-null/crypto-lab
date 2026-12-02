#ifndef LARGE_FILE_AES_ENCRYPTOR_H
#define LARGE_FILE_AES_ENCRYPTOR_H

#include "common.h"
#include "aes_bit_sliced.h"
#include "slicing.h"
#include "key_expansion.h"
#include "add_round_key.h"
#include "shift_rows.h"
#include "mix_columns.h"
#include "sbox.h"
#include <vector>
#include <array>

class LargeFileAESEncryptor
{
public:
	static bool encrypt_ecb_large(const std::vector<u8>& plaintext_blocks,
		const std::array<u8, 16>& key,
		std::vector<u8>& ciphertext_blocks)
	{
		if (plaintext_blocks.size() % BLOCK_SIZE != 0)
		{
			return false;
		}

		size_t total_blocks = plaintext_blocks.size() / BLOCK_SIZE;
		ciphertext_blocks.resize(plaintext_blocks.size());

		std::array<std::array<u8, 16>, NUM_ROUNDS + 1> round_keys;
		if (!KeyExpansion::expand_key(key, round_keys))
		{
			return false;
		}

		size_t processed_blocks = 0;

		while (processed_blocks < total_blocks)
		{
			size_t current_batch = std::min((size_t)SLICE_WIDTH, total_blocks - processed_blocks);

			std::vector<u8> current_input(current_batch * BLOCK_SIZE);
			std::copy(plaintext_blocks.begin() + processed_blocks * BLOCK_SIZE,
				plaintext_blocks.begin() + (processed_blocks + current_batch) * BLOCK_SIZE,
				current_input.begin());

			std::array<std::array<slice_reg, 128>, NUM_ROUNDS + 1> sliced_round_keys;
			if (!KeyExpansion::slice_round_keys(round_keys, current_batch, sliced_round_keys))
			{
				return false;
			}

			std::array<slice_reg, 128> state;
			if (!BitSlicer::slice_blocks(current_input, current_batch, state))
			{
				return false;
			}

			if (!AddRoundKey::apply(sliced_round_keys[0], state))
			{
				return false;
			}

			for (int round = 1; round < NUM_ROUNDS; ++round)
			{
				// 使用直接比特切片版本的S-box
				if (!SBox::apply_bit_sliced_direct(state, current_batch))
				{
					return false;
				}

				if (!ShiftRows::apply(state))
				{
					return false;
				}

				if (!MixColumns::apply(state))
				{
					return false;
				}

				if (!AddRoundKey::apply(sliced_round_keys[round], state))
				{
					return false;
				}
			}

			// 最后一轮
			if (!SBox::apply_bit_sliced_direct(state, current_batch))
			{
				return false;
			}

			if (!ShiftRows::apply(state))
			{
				return false;
			}

			if (!AddRoundKey::apply(sliced_round_keys[NUM_ROUNDS], state))
			{
				return false;
			}

			std::vector<u8> current_output;
			if (!BitSlicer::unslice_blocks(state, current_batch, current_output))
			{
				return false;
			}

			std::copy(current_output.begin(), current_output.end(),
				ciphertext_blocks.begin() + processed_blocks * BLOCK_SIZE);

			processed_blocks += current_batch;
		}

		return true;
	}
};

#endif