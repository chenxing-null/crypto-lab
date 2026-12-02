# Experiment 3: Bit-sliced AES-128-ECB

[简体中文](README.md) | **English**

![Overview](docs/images/overview.png)

## Goal

Implement AES-128-ECB with **bit-slicing**: instead of looking up the S-box table, express it as a Boolean circuit and process 64 blocks in parallel on bit planes, giving a **constant-time** implementation.

## What bit-slicing is

A normal AES implementation handles one 128-bit block at a time and performs the S-box by table lookup. Bit-slicing changes the data layout:

- take 64 blocks (64 × 128 bit) and transpose them by **bit position**;
- the result is **128 64-bit words**; word *i* collects bit *i* of all 64 blocks;
- every operation becomes bitwise AND/OR/XOR/NOT on those words — one `uint64_t` instruction handles 64 blocks at once.

![Slicing layout](docs/images/bitslicing-transpose.png)

## Why it matters

1. **Timing side-channel resistance**: no data-dependent table lookups, so cache behaviour does not depend on key or plaintext;
2. **Parallelism**: 64-way, which amortises the gate count of the Boolean circuit across blocks;
3. **Hardware-friendly**: a Boolean circuit maps directly to logic gates and needs less area than an S-box ROM.

The cost is that the S-box must be expanded into gates: more code and higher per-block latency.

## How the current implementation does it

The canonical project is the `AES-128-ECB-bit` code in [`src/`](src/) (64-bit word, `SLICE_WIDTH = 64`).

### 1. Layout: 128 bit planes

`BitSlicer::slice_blocks` in [`slicing.h`](src/slicing.h) transposes:

```
for block b in [0, n):
  for bit p in [0, 128):
    if bit p of plaintext[b] is 1:
      plane[p] |= (1 << b)
```

`plane[0..127]` is the state; `unslice_blocks` inverts it. `slice_round_key` broadcasts each key bit to all 64 lanes.

### 2. AddRoundKey: 128 XORs

[`add_round_key.h`](src/add_round_key.h): `state[i] ^= rk[i]`, one XOR per 64-bit word, no branches.

### 3. S-box: a 113-gate circuit over 8 planes

[`sbox.h`](src/sbox.h) uses the Boyar–Peralta circuit (113 gates):

- **linear layer**: XOR only, producing `y1..y21`;
- **multiplicative layer**: AND/XOR only, producing `t2..t45`;
- **output layer**: AND/XOR again, producing bits `S0..S7`.

The key routine is `boolean_sbox_bit_sliced`: it treats the 8 input `slice_reg`s as 8 bit variables, so every `^`, `&`, `~` is a 64-bit instruction and **one call evaluates the S-box for 64 blocks**. The byte-level `boolean_sbox` shares the same gates and is used only for key expansion.

`apply_bit_sliced_direct` repeats this for the 16 byte positions.

### 4. ShiftRows: a byte-position permutation

[`shift_rows.h`](src/shift_rows.h) uses a 16-entry map `SHIFTPERM`:

```
0,5,10,15, 4,9,14,3, 8,13,2,7, 12,1,6,11
```

Each byte owns 8 consecutive planes, so the shift is a pure move.

### 5. MixColumns: GF(2⁸) doubling as bit operations

[`mix_columns.h`](src/mix_columns.h) works on the 32 planes of each column:

- `gf_mul2_boolean_correct`: multiply by 2 is a left shift with the overflow bit folded back into `x0`, `x1`, `x3`, `x4`:

```
y0=x1, y1=x2, y2=x3, y3=x4^x0, y4=x5^x0, y5=x6, y6=x7^x0, y7=x0
```

- then `b0 = a02 ^ a13 ^ a2 ^ a3` and the analogous expressions produce the four output bytes.

### 6. Batching for large files

[`large_file_aes_encryptor.h`](src/large_file_aes_encryptor.h) takes 64 blocks per batch, slices → 10 rounds → unslices → writes back, and loops over the file; the final partial batch is masked with a lane mask.

### 7. Encryption flow

`AddRoundKey(k0)` → 9 × (S-box → ShiftRows → MixColumns → AddRoundKey) → final round (S-box → ShiftRows → AddRoundKey).

## Results

| File | Time (ms) | Throughput (MB/s) |
|---|---:|---:|
| 1 KB | 0.07 | 14.0 |
| 1 MB | 61.75 | 16.2 |
| 10 MB | 626.51 | 16.0 |
| 100 MB | 6221.71 | 16.1 |
| 1 GB | 65008.24 | 15.8 |

Time grows strictly linearly with size, about 62 ms per MB. Bit-slicing trades throughput for constant time; it is not meant to compete with AES-NI.

## Verification

```powershell
.\build.ps1
.\verify.ps1
```

- For 1 KB / 100 KB / 1 MB / 3 MB+7 B files, the ciphertext MD5 **matches `openssl enc -aes-128-ecb`** and decrypts back correctly.

## Provider wrapper

The implementation is also packaged as an OpenSSL 3 Provider (`AES-128-ECB-BIT`), callable from `openssl enc` and the EVP API — see [`provider/`](provider/README.en.md):

- `selftest.exe`: 38 byte-for-byte checks against OpenSSL `AES-128-ECB`;
- file level: four sizes match in MD5 and decrypt correctly;
- about 15 MB/s on random data, consistent with the file-level measurement.

## Report and data

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Raw measurements | [`data/data.xlsx`](data/data.xlsx) |
| Original analysis script | [`data/data_analysis.py`](data/data_analysis.py) |
| Overview chart script | [`data/plot_summary.py`](data/plot_summary.py) |
| Charts | [`docs/images/`](docs/images/) |
