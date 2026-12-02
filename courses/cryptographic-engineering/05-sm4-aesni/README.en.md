# Experiment 5: SM4 with AES-NI

[简体中文](README.md) | **English**

![Overview](docs/images/overview.png)

## Goal

Exploit the fact that the **SM4 and AES S-boxes are affine-equivalent (isomorphic) over GF(2⁸)** to compute SM4's byte substitution with the AES-NI instruction `AESENCLAST`, accelerating SM4-ECB without lookup tables, and compare against the table version and OpenSSL.

## Why AES-NI can compute SM4

Both S-boxes are "inversion in GF(2⁸) followed by an affine map":

```
S_r(x) = A_r · Inv_r(x) + C_r             (AES)
S_m(x) = A_m · Inv_m(A_m·x + C_m) + C_m   (SM4)
```

The two fields are isomorphic via `T` (bijective and operation-preserving), so `Inv_m = T⁻¹ ∘ Inv_r ∘ T` and the SM4 S-box becomes

```
S_m(x) = P · S_r(Q·x + R) + S
```

i.e. pre-process `Q·x + R` → one `AESENCLAST` → post-process `P·v + S`. `Q` and `P` are 8×8 linear maps implemented with `PSHUFB` lookups; the ShiftRows side effect of `AESENCLAST` is undone by one more `PSHUFB`.

**The full derivation, instruction sequence and 8-block pipeline** are in [section 2 of the report](report/report.en.md#2-background).

## Implementations

| Version | File | S-box | Parallelism |
|---|---|---|---|
| table | [`src/sm4.cpp`](src/sm4.cpp) | 256-entry lookup | 4 blocks |
| AES-NI | [`src/aesni-sm4.cpp`](src/aesni-sm4.cpp) | `AESENCLAST` | 4 blocks |
| final | [`src/finalfinal.cpp`](src/finalfinal.cpp) | `AESENCLAST` | **8-block pipeline** |

## Results (minimum time, best of five)

| Size | Table | AES-NI 4-block | Final 8-block |
|---|---:|---:|---:|
| 1 MB | 8.897 ms | 4.211 ms | 2.891 ms |
| 100 MB | 853.4 ms | 365.0 ms | 276.8 ms |
| 1 GB | 8728.3 ms | 3058.5 ms | 3058.5 ms |

At 1 GB, AES-NI is about **2.85×** the table version; the 8-block pipeline gains another 1.3–1.5× on small and medium files (at 1 GB both converge on the memory-bandwidth limit).

Provider benchmark (1 MB, random data): table 122 MB/s, AES-NI 339 MB/s, final 505 MB/s, OpenSSL `SM4-ECB` 166 MB/s.

## Verification

```powershell
.\build.ps1
.\verify.ps1
```

- 3 versions × 4 sizes: ciphertext MD5 **matches `openssl enc -sm4-ecb` in all 12 cases**;
- Provider: `selftest.exe` **114 checks, all passed**; file level **12/12**.

## Provider

[`provider/`](provider/README.en.md) exposes `SM4-ECB-REF` / `SM4-ECB-AESNI` / `SM4-ECB-FINAL`, callable from EVP or `openssl enc`.

## Report and data

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Raw measurements | [`data/data.xlsx`](data/data.xlsx), [`data/final_data.xlsx`](data/final_data.xlsx) |
| Overview chart script | [`data/plot_summary.py`](data/plot_summary.py) |
| Charts | [`docs/images/`](docs/images/) |
