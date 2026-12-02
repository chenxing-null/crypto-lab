# Experiment 2: DES-CBC with T-tables

[简体中文](README.md) | **English**

![Overview](docs/images/overview.png)

## Goal

Implement DES-CBC in C++, speed it up by fusing the S-boxes and P permutation into precomputed T-tables, compare against OpenSSL, and demonstrate the timing side channel of table-driven DES.

## Implementations

| File | Variant | Notes |
|---|---|---|
| [`src/DES-CBC.cpp`](src/DES-CBC.cpp) | baseline | S-box lookup + bit-wise permutations |
| [`src/DES-T.cpp`](src/DES-T.cpp) | T-table | 8×64 tables, 8 lookups per round |
| [`src/DES-T-Pro.cpp`](src/DES-T-Pro.cpp) | T-table pro | unrolled rounds, precomputed IP/FP/expansion |
| [`src/DES-CBC-Final.cpp`](src/DES-CBC-Final.cpp) | final | SP tables + rotated halves |
| [`src/DES-OpenSSL.cpp`](src/DES-OpenSSL.cpp) | reference | OpenSSL `EVP_des_cbc` |
| [`provider/`](provider/README.en.md) | — | four variants as a Provider, reference from the **legacy provider** |

## Quick start

```bash
g++ -O3 src/DES-T.cpp -o des_t.exe
```

Provider adapter layer (with legacy-provider reference):

```powershell
cd provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe        # 168 correctness checks
.\test_files.ps1      # file-level MD5 comparison
.\bench_des.exe 2     # homogeneous throughput benchmark
```

## Results

1 GB input:

| Variant | Throughput | vs lookup table |
|---|---:|---:|
| Table | 3.2 MB/s | 1× |
| T-table | 57.1 MB/s | 17.9× |
| T-table pro | 64.8 MB/s | 20.3× |
| Final | 60.1 MB/s | 18.8× |
| OpenSSL DES-CBC | 83.1 MB/s | 26.0× |

The T-table optimisation and the final version are close, and both are below OpenSSL's DES-CBC.

Timing side channel: the same plaintext under two keys differs by up to 12 μs (about 67 % of the faster run); with a fixed key, changing the fill byte moves the time between 27 and 49 μs.

## Verification

- Provider streaming/chunked/padding comparison: **168 checks, all passed**;
- File level: ciphertext MD5 for 1 KB / 100 KB / 1 MB / 3 MB+7 B matches `openssl enc -des-cbc` and decrypts correctly.

## Report and data

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Raw measurements | [`data/data.xlsx`](data/data.xlsx) |
| Overview chart script | [`data/plot_summary.py`](data/plot_summary.py) |
| Charts | [`docs/images/`](docs/images/) |
