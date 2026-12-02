# Experiment 5: SM4 implemented with AES-NI

> [简体中文](report.md) | **English**
>
> Source code, data and test scripts live in this experiment's directory; a short overview is in [README.en.md](../README.en.md).

## 1. Objective and scope

SM4 is China's block cipher standard; a conventional implementation performs the S-box by table lookup. This experiment exploits the fact that the **SM4 and AES S-boxes are affine-equivalent (isomorphic) over GF(2⁸)** and computes SM4's byte substitution with the AES-NI instruction `AESENCLAST`, accelerating SM4-ECB without lookup tables.

1. table-based SM4-ECB (baseline);
2. AES-NI SM4 with a 4-block pipeline;
3. an 8-block pipelined final version, measured from 1 KB to 1 GB;
4. byte-for-byte verification against OpenSSL's `SM4-ECB`;
5. Provider wrappers so all three versions are usable from EVP and `openssl enc`.

## 2. Background

### 2.1 SM4-ECB

128-bit block, 128-bit key, 32 rounds:

```
X[i+4] = X[i] ^ T(X[i+1] ^ X[i+2] ^ X[i+3] ^ rk[i])
```

with `T(·) = L(τ(·))`: `τ` applies the S-box to each byte, and `L` is the word-level linear map

```
L(B) = B ^ (B <<< 2) ^ (B <<< 10) ^ (B <<< 18) ^ (B <<< 24)
```

Key expansion reuses the same S-box with `L'(B) = B ^ (B <<< 13) ^ (B <<< 23)`.

### 2.2 The S-box is not an arbitrary table

The AES S-box can be written as

```
S_r(x) = A_r · Inv_r(x) + C_r
```

i.e. inversion in GF(2⁸) followed by an affine map; the SM4 S-box has the same shape:

```
S_m(x) = A_m · Inv_m(A_m·x + C_m) + C_m
```

Both are "inversion in some GF(2⁸)" plus affine transforms. The key point: **the two fields are isomorphic**.

### 2.3 What an isomorphism is

For algebraic structures `G` and `H`, a map `φ: G → H` is an isomorphism if

1. `φ` is a bijection;
2. `φ` preserves the operation: `φ(a·b) = φ(a)·φ(b)`.

We write `G ≅ H`. An isomorphism of GF(2⁸) is necessarily a **GF(2)-linear invertible map**, representable by an 8×8 0/1 matrix `T`. Its most useful property here is that it moves inversion across:

```
Inv_m = T⁻¹ ∘ Inv_r ∘ T
```

So to invert in the SM4 field, map to the AES field, invert there, and map back. `AESENCLAST` conveniently provides exactly "AES inversion + affine" as a single instruction, so it can be borrowed to compute the SM4 S-box.

### 2.4 Derivation: one AES instruction per SM4 S-box

Substituting `Inv_m = T⁻¹ ∘ Inv_r ∘ T` into the SM4 S-box:

```
S_m(x) = A_m · T⁻¹ · Inv_r( T · A_m·x + T·C_m ) + C_m
```

Writing `Inv_r(z) = A_r⁻¹ · (S_r(z) + C_r)` gives

```
S_m(x) = P · S_r(Q·x + R) + S
P = A_m · T⁻¹ · A_r⁻¹
Q = T · A_m
R = T · C_m
S = P · C_r + C_m
```

Three steps remain:

1. **pre-processing** `v1 = Q·x + R`: an 8×8 linear map plus a constant;
2. **AES instruction** `v2 = AESENCLAST(v1, K)` with the fixed round key `0x0F` (which cancels AES's affine constant `0x63`); with that key the instruction is exactly "invert in the AES field + affine";
3. **post-processing** `v2' = P·v2 + S`.

The 8×8 linear maps are implemented with **`PSHUFB` lookups**: split the 128-bit value into high/low nibbles, index a 16-byte table with the low nibble, and XOR the result with the high-nibble table. `M1L/M1H` and `M2L/M2H` in the code are the lookup forms of `Q` and `P`; `C0F = _mm_set1_epi8(0x0F)` is the `AESENCLAST` round key.

`AESENCLAST` also performs **ShiftRows**, which permutes bytes; a `PSHUFB` with constant `SHR` undoes it.

### 2.5 The SM4 linear transform L in SIMD

`L(B) = B ^ (B<<<2) ^ (B<<<10) ^ (B<<<18) ^ (B<<<24)`. Byte-wise:

- `<<<8`, `<<<16`, `<<<24` are byte rotations, each a single `PSHUFB` (`R08`, `R16`, `R24`);
- `<<<2` is a 32-bit rotate, built with `_mm_slli_epi32` / `_mm_srli_epi32`;
- the remaining shifts are XOR combinations.

A 128-bit register holds four 32-bit words, so **four blocks share one L transform** — the natural parallel granularity of AES-NI SM4.

### 2.6 The 8-block pipeline (final version)

With four blocks, the latency of `AESENCLAST` (about 4–7 cycles) is exposed between dependent instructions. The final version splits **eight blocks** into two groups of four, transposes them into two state sets `X0–X3` and `Y0–Y3`, and **interleaves the 32 rounds of the two sets**: while the X group waits for `AESENCLAST`, the Y group fills the pipeline slot. The result is transposed back to eight blocks; a 4-block function handles tails, and shorter tails are zero-padded.

## 3. Environment

- Windows 11; GCC 14.2 (MSYS2 UCRT64), `-O3 -maes -mssse3`
- CPU with AES-NI and SSSE3; OpenSSL 3.4.1 as the `SM4-ECB` reference
- reference command: `openssl enc -sm4-ecb`

## 4. Implementations and per-version optimisation

| Version | File | S-box | Parallelism | Padding |
|---|---|---|---|---|
| table | [`src/sm4.cpp`](../src/sm4.cpp) | 256-entry lookup | 4-block unroll | none (matches GMSSL) |
| AES-NI | [`src/aesni-sm4.cpp`](../src/aesni-sm4.cpp) | `AESENCLAST` | 4 blocks | PKCS#7 |
| final | [`src/finalfinal.cpp`](../src/finalfinal.cpp) | `AESENCLAST` | **8-block pipeline** | PKCS#7 |

Key constants (identical in `aesni-sm4.cpp` and `finalfinal.cpp`):

```cpp
const __m128i SHR = _mm_set_epi64x(0x0306090C0F020508, 0x0B0E0104070A0D00);
const __m128i M1L = _mm_set_epi64x(0xC7C1B4B222245157, 0x9197E2E474720701);
const __m128i M1H = _mm_set_epi64x(0xF052B91BF95BB012, 0xE240AB09EB49A200);
const __m128i M2L = _mm_set_epi64x(0xEDD14478172BBE82, 0x5B67F2CEA19D0834);
const __m128i M2H = _mm_set_epi64x(0x11CDBE62CC1063BF, 0xAE7201DD73AFDC00);
```

One round of S-box + L is:

```cpp
x = sm4_sbox_core(x);              // PSHUFB(Q) -> AESENCLAST -> PSHUFB(SHR) -> PSHUFB(P)
x = sm4_linear_enc(x);             // L: PSHUFB rotations + 32-bit rotate-left 2
```

## 5. Test methodology

### 5.1 Program-level verification

[`verify.ps1`](../verify.ps1):

- the table version writes 1024 bytes of unpadded ciphertext; the key is read from `key_iv_sm4_ref.bin` and compared with `openssl enc -sm4-ecb -nopad`;
- AES-NI / final use the fixed key `a51d2a77…6f299`, write PKCS#7 ciphertext and are compared with `openssl enc -sm4-ecb`;
- four sizes (1 KB / 100 KB / 1 MB / 3 MB), **12 cases**.

### 5.2 Provider verification

[`provider/`](../provider/README.en.md) exposes `SM4-ECB-REF` / `SM4-ECB-AESNI` / `SM4-ECB-FINAL`:

- `selftest.exe`: **114 checks** (lengths 0–65536, padding on/off, 1/3/7-byte chunking) against OpenSSL `SM4-ECB`;
- `test_files.ps1`: **12** file-level MD5 comparisons.

## 6. Results and analysis

![Overview](../docs/images/overview.png)

Minimum encryption time (ms, best of five):

| Size | Table | AES-NI (4-block) | Final (8-block) |
|---|---:|---:|---:|
| 1 KB | 0.011 | 0.0076 | 0.004 |
| 1 MB | 8.897 | 4.211 | 2.891 |
| 10 MB | 85.72 | 38.72 | 29.86 |
| 100 MB | 853.4 | 365.0 | 276.8 |
| 1 GB | 8728.3 | 3058.5 | 3058.5 |

Throughput (MB/s):

| Size | Table | AES-NI | Final |
|---|---:|---:|---:|
| 1 KB | 90.9 | 131.6 | 244.2 |
| 1 MB | 112.4 | 237.5 | 346.0 |
| 10 MB | 116.7 | 258.3 | 334.9 |
| 100 MB | 117.2 | 280.3 | 361.3 |
| 1 GB | 117.3 | 334.8 | 334.8 |

Analysis:

1. **AES-NI versus the table version**: 1 GB drops from 8728 ms to 3058 ms, about **2.85×**; small and medium files gain about 2.1–2.4×;
2. **8-block versus 4-block**: 1 MB is 1.46× faster, 10 MB 1.30×, 100 MB 1.32× — the pipeline hides `AESENCLAST` latency;
3. **at 1 GB both AES-NI versions converge**: memory bandwidth becomes the common ceiling and the compute difference disappears;
4. Provider benchmark (1 MB, random data): table 122 MB/s, AES-NI 339 MB/s, final 505 MB/s, OpenSSL `SM4-ECB` 166 MB/s — the final version is about 3× OpenSSL.

## 7. Verification results

| Item | Result |
|---|---|
| Program level (3 versions × 4 sizes) vs OpenSSL | **12/12 identical** |
| Provider byte-for-byte (3 algorithms × lengths/padding/chunking) | **114 checks, all passed** |
| Provider file level (3 algorithms × 4 sizes) | **12/12 identical** |

## 8. Conclusions

1. The SM4 and AES S-boxes are affine-equivalent over GF(2⁸); via the isomorphism, SM4's byte substitution can be delegated to `AESENCLAST`, **with no lookup tables**;
2. one `AESENCLAST` plus three `PSHUFB`s implements a round's S-box, and `PSHUFB`-based L gives 2.1–2.4× over the table version with four blocks;
3. the 8-block pipeline interleaves two state sets to hide AES instruction latency, gaining another 1.3–1.5× on small and medium files;
4. large files are bounded by memory bandwidth, so the compute gain flattens — the same phenomenon as on the GPU in experiment 4: **throughput is often limited by the memory hierarchy, not by arithmetic**.

## 9. Source, data and scripts

| Content | Location |
|---|---|
| Three implementations | [`../src/`](../src/) |
| Provider | [`../provider/`](../provider/README.en.md) |
| Raw measurements | [`../data/data.xlsx`](../data/data.xlsx), [`../data/final_data.xlsx`](../data/final_data.xlsx) |
| Overview chart script | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Charts | [`../docs/images/`](../docs/images/) |
| Build and verify | [`../build.ps1`](../build.ps1), [`../verify.ps1`](../verify.ps1) |
