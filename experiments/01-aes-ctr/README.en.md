# Experiment 1: AES-128-CTR with OpenMP and AES-NI

[简体中文](README.md) | **English**

![overview](docs/images/overview.png)

## Goal

Implement AES-128-CTR from scratch and quantify three optimisation techniques against the OpenSSL reference:

1. compiler optimisation (`-O2` / `-O3`)
2. multithreading (OpenMP)
3. hardware instructions (AES-NI)

## Implementations

| File | Technique | Notes |
|---|---|---|
| [`src/AES-128-CTR.cpp`](src/AES-128-CTR.cpp) | none | table-based S-box + generic GF(2⁸) multiply, baseline |
| [`src/OpenMP.cpp`](src/OpenMP.cpp) | OpenMP | block-parallel inside `ProcessCTR`, counter = `base + block_index` |
| [`src/AESNI.cpp`](src/AESNI.cpp) | AES-NI | 4-block interleaving with `_mm_aesenc_si128` |
| [`src/AESNI-OpenMp.cpp`](src/AESNI-OpenMp.cpp) | AES-NI + OpenMP | 4096-block chunks, parallel across chunks |
| [`src/Openssl.cpp`](src/Openssl.cpp) | OpenSSL | single-threaded `EVP_aes_128_ctr` |
| [`src/Openssl-OpenMp.cpp`](src/Openssl-OpenMp.cpp) | OpenSSL + OpenMP | file split into 16 segments, one EVP context per thread |
| [`provider/`](provider/README.en.md) | — | the four self-written variants packaged as an OpenSSL 3 Provider |

## Quick start

```bash
# build the combined variant
g++ -O3 -maes -mpclmul -msse4.1 -fopenmp src/AESNI-OpenMp.cpp -o aesni_openmp.exe
```

Provider-based benchmark (recommended: consistent and reproducible):

```powershell
cd provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe        # 720 correctness checks
.\run_speed.ps1       # openssl speed comparison
```

## Results (1 GB input)

| Configuration | Throughput | vs plain AES |
|---|---:|---:|
| AES (no optimisation) | 1.8 MB/s | 1× |
| `-O3` | 37.5 MB/s | 21× |
| `-O3` + OpenMP | 311 MB/s | 177× |
| AES-NI | 883 MB/s | 501× |
| AES-NI + `-O3` | 8.7 GB/s | 4919× |
| AES-NI + OpenMP + `-O3` | 18.3 GB/s | 10383× |
| OpenSSL (single thread) | 7.8 GB/s | 4431× |
| OpenSSL + OpenMP | 15.3 GB/s | 8660× |

For a 1 KB input the picture flips: parallel variants take 1.4–1.8 ms while plain AES-NI takes about 1 µs. See the [report](report/report.md) (Chinese).

> Rows without an explicit -O2/-O3 label were built with -O0.

## Two correctness bugs fixed

CTR encryption and decryption are the same operation, so "it decrypts back" does not prove compliance with AES. Comparing ciphertexts against OpenSSL uncovered:

1. `RotWord` rotated the wrong way (`AES-128-CTR.cpp`, `OpenMP.cpp`), corrupting the key schedule from `w4` onwards.
2. `CalculateCounter` dropped carries (`OpenMP.cpp`), so `IV + 1` wrapped incorrectly when a counter byte was `0xFF`.

After the fixes, all 720 checks and MD5 comparisons for four file sizes match OpenSSL exactly.

## Report and data

| Content | Location |
|---|---|
| Full report | [`report/report.md`](report/report.md) (Chinese) |
| Raw measurements | [`data/data.xlsx`](data/data.xlsx) |
| Summary chart script | [`data/plot_summary.py`](data/plot_summary.py) |
| Charts | [`docs/images/`](docs/images/) |
