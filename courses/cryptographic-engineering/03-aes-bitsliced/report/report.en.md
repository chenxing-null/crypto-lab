# Experiment 3: Bit-sliced AES-128-ECB

> [简体中文](report.md) | **English**
>
> Source code, data and test scripts live in this experiment's directory; a short overview is in [README.en.md](../README.en.md).

## 1. Objective and scope

Implement AES-128-ECB with **bit-slicing**: express the S-box as a Boolean circuit and run the cipher on bit planes of 64 blocks in parallel, yielding a table-free constant-time implementation, then measure correctness and throughput.

Concretely:

1. implement 64-lane bit-sliced AES-128-ECB;
2. replace the S-box lookup with a 113-gate Boolean circuit;
3. measure encryption time for 1 KB / 1 MB / 10 MB / 100 MB / 1 GB inputs;
4. verify ciphertexts against OpenSSL's AES-128-ECB.

## 2. Background

### 2.1 AES-128-ECB

128-bit block, 128-bit key, 10 rounds; each round is SubBytes (S-box), ShiftRows, MixColumns and AddRoundKey, with MixColumns omitted in the last round. ECB encrypts every block independently.

### 2.2 Bit-slicing

Transpose 64 blocks by bit: 128 64-bit words, where word *i* collects bit *i* of every block.

![Slicing layout](../docs/images/bitslicing-transpose.png)

One 64-bit instruction now acts on 64 blocks, the S-box is computed by a Boolean circuit, and there is no data-dependent memory access, so the running time is independent of key and plaintext.

## 3. Environment

- OS: Windows 11
- Language: C++17; compiler: GCC (MSYS2 UCRT64, `-O3`)
- Reference: OpenSSL 3.4.1 (`openssl enc -aes-128-ecb`)
- Machine: 16 logical cores

## 4. Implementation and layout

| File | Purpose |
|---|---|
| [`src/slicing.h`](../src/slicing.h) | byte view ⇄ 128 bit planes; round-key broadcast |
| [`src/sbox.h`](../src/sbox.h) | 113-gate Boolean S-box; byte and 64-lane versions |
| [`src/shift_rows.h`](../src/shift_rows.h) | 16-entry byte-position permutation |
| [`src/mix_columns.h`](../src/mix_columns.h) | GF(2⁸) doubling in bit operations, column combination |
| [`src/add_round_key.h`](../src/add_round_key.h) | XOR of 128 bit planes |
| [`src/key_expansion.h`](../src/key_expansion.h) | AES-128 key schedule and sliced round keys |
| [`src/aes_encryptor.h`](../src/aes_encryptor.h) | one batch (≤64 blocks) encryption flow |
| [`src/large_file_aes_encryptor.h`](../src/large_file_aes_encryptor.h) | large files in 64-block batches |
| [`src/main.cpp`](../src/main.cpp) | file I/O, random key, PKCS#7 padding, timing |

Key expansion stays in the byte domain (using the same Boolean S-box); the 11 round keys are then sliced and broadcast to 64 lanes.

## 5. Test methodology

### 5.1 Original method

The program reads a file, applies PKCS#7 padding, times only the encryption with `high_resolution_clock`, and prints per-file milliseconds and the average. A random key is generated and written to `key/`.

### 5.2 Improved method: fixed-key comparison with OpenSSL

[`verify.ps1`](../verify.ps1) reads the key emitted by the program, generates the reference ciphertext with `openssl enc -aes-128-ecb -K <key> -nopad` over the padded plaintext, compares MD5, then decrypts our ciphertext with OpenSSL to confirm it returns the padded plaintext.

### 5.3 Verification method

1. ciphertext MD5 for four file sizes (1 KB / 100 KB / 1 MB / 3 MB+7 B) matches OpenSSL;
2. decryption check: OpenSSL returns exactly the padded plaintext;
3. Provider wrapper: `provider/` exposes `AES-128-ECB-BIT`; `selftest.exe` compares 38 cases byte-for-byte with OpenSSL.

## 6. Results and analysis

![Overview](../docs/images/overview.png)

| File | Time (ms) | Throughput (MB/s) | Time per MB (ms) |
|---|---:|---:|---:|
| 1 KB | 0.07 | 14.0 | 71.7 |
| 1 MB | 61.75 | 16.2 | 61.8 |
| 10 MB | 626.51 | 16.0 | 62.7 |
| 100 MB | 6221.71 | 16.1 | 62.2 |
| 1 GB | 65008.24 | 15.8 | 63.5 |

Analysis:

1. **Linear**: time is strictly proportional to size (a straight line on log axes), about 62 ms per MB; batching and unslicing add no growth with size;
2. **Stable throughput**: apart from the 1 KB startup overhead, every size sits around 16 MB/s;
3. **Constant time**: the Boolean circuit has no data-dependent branches or lookups, so the time does not vary with key or plaintext — the core advantage over the T-table approach of experiment 2;
4. **Trade-off**: 16 MB/s is far below AES-NI's GB/s, but bit-slicing targets side-channel resistance and hardware friendliness, not peak throughput.

## 7. Verification results

| Item | Result |
|---|---|
| Ciphertext MD5 vs OpenSSL for four sizes | **4/4 identical** |
| OpenSSL decrypts our ciphertext | **4/4 return the padded plaintext** |
| Provider (EVP) byte-for-byte comparison | **38 checks, all passed** |

## 8. Conclusions

1. A 113-gate Boolean S-box plus 64 bit planes gives a table-free AES-128-ECB;
2. Byte-for-byte agreement with OpenSSL confirms slicing, rounds and padding;
3. Throughput is about 16 MB/s, time grows linearly with size and is independent of key and plaintext;
4. Bit-slicing trades throughput for constant time — a software route to timing-side-channel resistance, and a good fit for hardware.

## 9. Source, data and scripts

| Content | Location |
|---|---|
| Eleven implementation files | [`../src/`](../src/) |
| Raw measurements | [`../data/data.xlsx`](../data/data.xlsx) |
| Original analysis script | [`../data/data_analysis.py`](../data/data_analysis.py) |
| Overview chart script | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Charts | [`../docs/images/`](../docs/images/) |
| Build and verify | [`../build.ps1`](../build.ps1), [`../verify.ps1`](../verify.ps1) |
