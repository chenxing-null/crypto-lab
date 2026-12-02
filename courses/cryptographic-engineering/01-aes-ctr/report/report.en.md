# Experiment 1: AES-128-CTR optimised with OpenMP and AES-NI

> [简体中文](report.md) | **English**
>
> Source code, data and test scripts live in this experiment's directory; a short overview is in [README.en.md](../README.en.md).

## 1. Objective and scope

Implement AES-128-CTR from scratch in C++, then quantify — on the same code skeleton — the effect of three optimisation techniques on encryption throughput, and finally compare against OpenSSL to analyse the gains and overheads at different input sizes.

Concretely:

1. rewrite a non-optimised C++ baseline modelled on `Python.Crypto.Cipher.AES`;
2. layer `-O2`/`-O3`, OpenMP, AES-NI and their combinations on top of it;
3. measure encryption time for 1 KB / 1 MB / 10 MB / 100 MB / 1 GB files;
4. verify correctness by comparing ciphertext MD5 with OpenSSL under the same key/iv;
5. run static analysis (Cppcheck) and discuss timing side-channel exposure.

## 2. Background

- **CTR mode**: encrypt a 128-bit counter with AES to obtain a keystream, then XOR it with the plaintext. Encryption and decryption are the same operation, it parallelises freely and needs no padding.
- **AES-NI**: x86 instructions (`AESENC`/`AESENCLAST`/`AESKEYGENASSIST`) that execute one AES round each; in CTR mode several blocks can be interleaved to hide instruction latency.
- **OpenMP**: a `parallel for` over data blocks inside `ProcessCTR`, where each block derives its own counter as `base_counter + block_index`, avoiding data races.
- **Compiler optimisation**: `-O2/-O3` perform loop unrolling, inlining, auto-vectorisation and may select additional instruction sets.

In theory the independence of CTR blocks lets parallelism and hardware acceleration compound. In practice, parallel-region setup/teardown, thread scheduling and memory bandwidth add fixed or non-linear costs — which is exactly what this experiment quantifies.

## 3. Environment

- OS: Windows 11
- Language: C++; compilers: GCC (MSYS2 UCRT64, `-O0/-O2/-O3`), MSVC (VS2022, Debug/Release)
- Machine: 16 logical cores
- Reference implementation: OpenSSL 3.4.1

> The assignment asked for MSVC debug builds, but measurements show `GCC > MSVC (compile & run) > MSVC (debug)`. Under MSVC the OpenMP loop variable must also be signed, which requires small code changes; the main dataset therefore comes from GCC.

## 4. Implementation and layout

| File | Technique | Notes |
|---|---|---|
| [`src/AES-128-CTR.cpp`](../src/AES-128-CTR.cpp) | none | byte-wise S-box lookup + generic GF(2⁸) multiplication |
| [`src/OpenMP.cpp`](../src/OpenMP.cpp) | OpenMP | block-parallel inside `ProcessCTR`, counter `base + block_index` |
| [`src/AESNI.cpp`](../src/AESNI.cpp) | AES-NI | 4-block interleaving, round function via `_mm_aesenc_si128` |
| [`src/AESNI-OpenMp.cpp`](../src/AESNI-OpenMp.cpp) | AES-NI + OpenMP | 4096-block chunks, parallel across chunks, 4-way interleave inside |
| [`src/Openssl.cpp`](../src/Openssl.cpp) | OpenSSL | single-threaded `EVP_aes_128_ctr` |
| [`src/Openssl-OpenMp.cpp`](../src/Openssl-OpenMp.cpp) | OpenSSL + OpenMP | file split into 16 segments, one EVP context per thread |
| [`provider/`](../provider/README.en.md) | — | the four self-written variants packaged as an OpenSSL 3 Provider for `openssl speed` |

Build examples:

```bash
# baseline / OpenMP
g++ -O3 -fopenmp src/OpenMP.cpp -o openmp.exe
# AES-NI
g++ -O3 -maes -mpclmul -msse4.1 src/AESNI.cpp -o aesni.exe
# AES-NI + OpenMP
g++ -O3 -maes -mpclmul -msse4.1 -fopenmp src/AESNI-OpenMp.cpp -o aesni_openmp.exe
# OpenSSL reference
g++ -O3 -fopenmp src/Openssl-OpenMp.cpp -o openssl_openmp.exe -lcrypto
```

## 5. Test methodology

### 5.1 Original method

Each program loads the whole file, wraps `ProcessCTR` in `chrono::high_resolution_clock` and prints elapsed time and throughput. Key/iv generation and T-table precomputation are excluded.

### 5.2 Improved method: Provider + `openssl speed`

Manual timing mixes in file I/O and process startup, and every implementation ships its own `main`. This repository packages the four self-written variants as an OpenSSL 3 Provider and uses the standard command instead:

```powershell
cd courses/cryptographic-engineering/01-aes-ctr/provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
openssl speed -elapsed -provider default -provider aesctr_ni -evp AES-128-CTR-NI -bytes 1048576
```

Two points matter:

- **`-elapsed` is mandatory**: by default `openssl speed` measures CPU user time, so OpenMP threads are summed into the denominator and parallel variants are underestimated by roughly 10×.
- **`-bytes N`** is the size of each `EVP_EncryptUpdate` call, i.e. "encrypt an N-byte file in one go" — the same notion as the original method.

### 5.3 Verification method

1. Encrypt the same file with the same key/iv as OpenSSL and compare ciphertext MD5.
2. After the Provider rewrite, add 720 streaming / chunked / in-place tests (lengths 0–1 MiB, chunk sizes from 1 B to random, `out == in`), all compared byte-for-byte with OpenSSL `AES-128-CTR`.

## 6. Results and analysis

![Overview](../docs/images/overview.png)

Left: throughput versus input size (log-log). Right: throughput at 1 GB and speed-up relative to plain AES.

### 6.1 Small input (1 KB)

At 1 KB parallelism is a net loss, because thread creation/teardown and the parallel region cost more than the work itself:

| Configuration | Time (μs) |
|---|---:|
| AES (no optimisation) | 898.9 |
| `-O2` | 124.6 |
| `-O3` | 35.6 |
| OpenMP | 1668.3 |
| `-O2` + OpenMP | 1462.4 |
| `-O3` + OpenMP | 1381.7 |
| AES-NI | 1.2 |
| AES-NI + `-O2` / `-O3` | < 0.1 (below timer resolution) |
| AES-NI + OpenMP (`-O0/-O2/-O3`) | 1487.5 / 1789.7 / 1655.1 |

Conclusion: for small files **hardware acceleration ≫ compiler optimisation ≫ no optimisation ≫ combined optimisation > parallelisation**. A 1 KB file is only 16 AES blocks, too few to amortise the parallel overhead.

> Note: rows without an explicit `-O2` / `-O3` label were built with **`-O0`** (the AES-NI row included); optimised figures appear in the corresponding `+ -O2` / `+ -O3` rows. The Provider benchmark in §5.2 uses `-O3` builds, hence the higher absolute throughput there.

### 6.2 Large-input throughput (MB/s)

| Configuration | 1 MB | 10 MB | 100 MB | 1 GB |
|---|---:|---:|---:|---:|
| AES (no optimisation) | 1.2 | 1.2 | 1.2 | 1.8 |
| `-O3` | 31.6 | 34.2 | 32.9 | 37.5 |
| `-O3` + OpenMP | 158.5 | 218.8 | 267.6 | 311.1 |
| AES-NI | 716.8 | 805.2 | 811.1 | 883.1 |
| AES-NI + `-O3` | **9487.7** | 7817.4 | 7227.8 | 8669.3 |
| AES-NI + OpenMP + `-O3` | 680.1 | 3583.5 | 13564.8 | **18298.0** |
| OpenSSL (single thread) | — | — | — | 7809.1 |
| OpenSSL + OpenMP | — | — | — | 15261.1 |

Observations:

1. **AES-NI dominates**: 8.7 GB/s single-threaded, roughly 230× the software `-O3` build;
2. **Parallelism only pays off for large inputs**: AES-NI + OpenMP reaches only 680 MB/s at 1 MB (far below plain AES-NI at 9.5 GB/s), overtakes after 100 MB and hits 18.3 GB/s at 1 GB;
3. OpenMP on the software implementation gives about 8× (37.5 → 311 MB/s), consistent with 16 threads;
4. The self-written AES-NI + OpenMP (18.3 GB/s) slightly beats OpenSSL + OpenMP (15.3 GB/s).

> Note: rows without an explicit `-O2` / `-O3` label were built with **`-O0`** (the AES-NI row included). The Provider benchmark in §5.2 uses `-O3` builds.

### 6.3 Charts

**OpenMP comparison**

![OpenMP comparison](../docs/images/openmp-comparison.png)

**AES-NI comparison**

![AES-NI comparison](../docs/images/aesni-comparison.png)

**Key optimisations (largest gains)**

![Key optimisations](../docs/images/key-optimizations.png)

**Parallel overhead on a 1 KB file**

![1 KB comparison](../docs/images/1kb-encryption-time.png)

![OpenMP overhead analysis](../docs/images/openmp-overhead-1kb.png)

**1 GB comparison**

![1 GB comparison](../docs/images/1gb-encryption-time.png)

**Speed-up heatmap (relative to plain AES)**

![Speed-up heatmap](../docs/images/speedup-heatmap.png)

**Grouped by optimisation level**

![By optimisation level](../docs/images/by-optimization-level.png)

**Time versus input size** (11 of the 12 configurations fit a slope close to 1; only AES-NI + OpenMP + `-O3` is about 1/2)

![Time versus size](../docs/images/time-vs-size-linear.png)

### 6.4 Three parallel implementations compared

The experiment contains three parallel implementations with quite different designs:

| Implementation | Parallel granularity | Counter offset | Per-thread overhead | 1 GB throughput |
|---|---|---|---|---:|
| [`OpenMP.cpp`](../src/OpenMP.cpp) | one AES block | `base + block_index` (`CalculateCounter`) | none (shared read-only key schedule) | 311 MB/s (with `-O3`) |
| [`AESNI-OpenMp.cpp`](../src/AESNI-OpenMp.cpp) | 4096-block chunks | `iv_counter + chunkStart` | none (shared round keys) | 18.3 GB/s |
| [`Openssl-OpenMp.cpp`](../src/Openssl-OpenMp.cpp) | file split into 16 fixed segments | `iv + start_idx / 16` (big-endian 128-bit add) | one `EVP_CIPHER_CTX_new` + `EVP_EncryptInit_ex` per thread (i.e. a repeated key schedule) | 15.3 GB/s |
| OpenSSL, single thread | — | — | — | 7.8 GB/s |

`Openssl-OpenMp.cpp` splits the file evenly into 16 segments (rounded up to a multiple of 16 bytes), computes each segment's initial IV as `iv + start_block`, and each thread performs one `EVP_EncryptInit_ex` followed by a single `EVP_EncryptUpdate` over its segment.

Analysis:

1. Single-threaded OpenSSL already reaches 7.8 GB/s and 16 threads only reach 15.3 GB/s (≈1.95×), so the bottleneck has moved from the CPU to **memory bandwidth and thread scheduling**;
2. The self-written AES-NI version is faster (18.3 GB/s) because it avoids per-thread EVP context creation and repeated key expansion, while keeping 4-way AES pipelining inside each chunk;
3. All three measurements include the fixed cost of creating the parallel region, which is why smaller files lose — the reason AES-NI + OpenMP is slower than plain AES-NI at 1 MB.

## 7. Verification results

Correctness was verified at two levels:

1. **Streaming / chunked comparison**: after the Provider rewrite, the four implementations were compared byte-for-byte with OpenSSL `AES-128-CTR` over lengths 0/1/15/16/17/31/…/65536/1 MiB, chunking strategies (single call, 16 B, 1 B, random 1–47 B, mixed) and in-place operation (`out == in`) — **720 cases, all identical**.
2. **File-level comparison**: for 1 KB / 100 KB / 1 MB / 3 MB+7 B files the ciphertext MD5 matches `openssl enc -aes-128-ctr` exactly, and OpenSSL decrypts each ciphertext back to the original plaintext.

Conclusion: the implementation is fully compatible with standard AES-128-CTR.

## 8. Static analysis

Cppcheck 12.8 was run over every `.cpp`. The main warnings concerned uninitialised pointers and a duplicate class definition in `AES-128-CTR.cpp`. After applying the report's fixes and re-running, those issues were gone.

> The original security-analysis screenshots are not stored in this repository; they can be added under `docs/images/` if needed.

## 9. Conclusions

1. For AES-128-CTR the **single-technique ranking is** AES-NI > `-O3` > OpenMP > `-O2`;
2. **1 KB inputs are unsuitable for parallelisation**; hardware acceleration or compiler flags are more effective;
3. For **large inputs**, `AES-NI + OpenMP + -O3` improves on the software baseline by about 1.0×10⁴ (1.8 MB/s → 18.3 GB/s);
4. Encryption time scales linearly with input size, so there is no hidden cost that grows with the input;
5. The self-written AES-NI implementation reaches 85–95 % of OpenSSL and, with OpenMP, slightly exceeds OpenSSL's parallel variant.

## 10. Source, data and scripts

| Content | Location |
|---|---|
| Six implementations | [`../src/`](../src/) |
| Provider adapter layer and tests | [`../provider/`](../provider/README.en.md) |
| Raw measurements (5 worksheets) | [`../data/data.xlsx`](../data/data.xlsx) |
| Plotting scripts | [`../data/data_analysis.py`](../data/data_analysis.py), [`../data/data_analysis_pro.py`](../data/data_analysis_pro.py) |
| Overview chart script | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Charts | [`../docs/images/`](../docs/images/) |
