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

For a 1 KB input the picture flips: parallel variants take 1.4–1.8 ms while plain AES-NI takes about 1 µs. See the [report](report/report.en.md).

> Rows without an explicit -O2/-O3 label were built with -O0.

## Correctness verification

The implementation was compared byte-for-byte with OpenSSL:

- **Streaming / chunked tests**: 720 cases (lengths 0–1 MiB, chunk sizes from 1 B to random, in-place operation), all identical to OpenSSL `AES-128-CTR`.
- **File-level check**: for 1 KB / 100 KB / 1 MB / 3 MB+7 B files, the ciphertext MD5 matches `openssl enc -aes-128-ctr` exactly and OpenSSL decrypts it back to the original.

Reproduce with `selftest.exe` and `test_files.ps1` in [`provider/`](provider/README.en.md).
## Report and data

| Content | Location |
|---|---|
| Full report (English) | [eport/report.en.md](report/report.en.md) |
| 完整报告（中文） | [eport/report.md](report/report.md) |
| Raw measurements | [`data/data.xlsx`](data/data.xlsx) |
| Summary chart script | [`data/plot_summary.py`](data/plot_summary.py) |
| Charts | [`docs/images/`](docs/images/) |
