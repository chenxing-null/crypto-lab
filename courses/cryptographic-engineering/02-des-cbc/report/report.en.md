# Experiment 2: DES in CBC mode with T-table implementation

> [简体中文](report.md) | **English**
>
> Source code, data and test scripts live in this experiment's directory; a short overview is in [README.en.md](../README.en.md).

## 1. Objective and scope

Implement DES-CBC in C++ and speed it up by precomputing T-tables that fuse the S-boxes with the P permutation, then compare against a plain lookup-table implementation and analyse the **timing side-channel** exposure of table-driven DES.

Concretely:

1. build a baseline DES (S-box lookup + generic bit permutation);
2. build a T-table version: 8 tables of 64 entries, each mapping a 6-bit input directly to a 32-bit round output;
3. measure encryption time for 1 KB / 1 MB / 10 MB / 100 MB / 1 GB inputs;
4. verify correctness against OpenSSL's DES-CBC;
5. measure the timing difference between two keys on identical plaintext.

## 2. Background

- **DES**: 64-bit block, 56-bit effective key, 16-round Feistel network; each round performs expansion, S-box substitution, P permutation and key XOR.
- **CBC mode**: each plaintext block is XORed with the previous ciphertext block before encryption; the first block uses the IV. Padding is required (PKCS#7 here).
- **T-tables**: precompute the composition of S-box and P permutation into 8 tables of 64 32-bit entries; a round then needs 8 lookups and 7 XORs instead of a bit-wise P permutation.
- **Timing side channel**: cache behaviour of table lookups depends on the index, hence on key and data; different keys can produce measurable timing differences.

## 3. Environment

- OS: Windows 11
- Language: C++; compiler: GCC (MSYS2 UCRT64, `-O3`)
- Reference: OpenSSL 3.4.1 — DES lives in the **legacy provider**
- Machine: 16 logical cores

> OpenSSL 3's default provider no longer ships DES-CBC, so both the reference and the adapter layer explicitly load the legacy provider.

## 4. Implementation and layout

| File | Variant | Notes |
|---|---|---|
| [`src/DES-CBC.cpp`](../src/DES-CBC.cpp) | baseline | S-box lookup + bit-wise permutations, used as the reference |
| [`src/DES-T.cpp`](../src/DES-T.cpp) | T-table | 8×64 T-tables, round = 8 lookups |
| [`src/DES-T-Pro.cpp`](../src/DES-T-Pro.cpp) | T-table pro | unrolled 16 rounds, precomputed IP/FP/expansion tables |
| [`src/DES-CBC-Final.cpp`](../src/DES-CBC-Final.cpp) | final | OpenSSL style: SP tables + rotated half-blocks |
| [`src/DES-OpenSSL.cpp`](../src/DES-OpenSSL.cpp) | reference | calls OpenSSL `EVP_des_cbc` directly |
| [`provider/`](../provider/README.en.md) | — | the four self-written variants as an OpenSSL 3 Provider, with the legacy provider as reference |

Build examples:

```bash
g++ -O3 src/DES-T.cpp -o des_t.exe
g++ -O3 src/DES-CBC.cpp -o des_cbc.exe
```

## 5. Test methodology

### 5.1 Original method

Load the whole file, wrap CBC encryption in `chrono`, print elapsed time. Key/iv generation and T-table precomputation are excluded.

### 5.2 Provider + legacy-provider adapter layer

The four self-written variants are packaged as a Provider (`DES-CBC-SW`, `-T`, `-TPRO`, `-FINAL`); CBC chaining and PKCS#7 padding live in the wrapper. The reference comes from the **legacy provider**:

```powershell
cd courses/cryptographic-engineering/02-des-cbc/provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe        # 168 correctness comparisons
.\test_files.ps1      # file-level MD5 comparison
.\bench_des.exe 2     # homogeneous throughput benchmark
```

Note: `openssl speed` has a compatibility issue when reading `keylen` from a non-native provider (it builds the parameter as `size_t` but reads it with `get_int`), so the self-written variants are measured with the in-process `bench_des`, which uses exactly the same EVP call sequence as the legacy reference.

### 5.3 Verification method

1. Byte-for-byte comparison of all four variants against legacy DES-CBC: lengths 0/1/7/8/9/15/16/17/31/64/1000/65536, padding on/off, one-shot / 3-byte / 7-byte chunking — 168 checks;
2. File level: MD5 of ciphertexts for 1 KB / 100 KB / 1 MB / 3 MB+7 B matches `openssl enc -des-cbc`.

## 6. Results and analysis

![Overview](../docs/images/overview.png)

Left: throughput versus input size for table vs T-table; middle: throughput at 1 GB for all variants; right: encryption time for the same plaintext under two keys.

### 6.1 Lookup table vs T-table

| Input size | Table | T-Table | Speed-up |
|---|---:|---:|---:|
| 1 KB | 2.93 MB/s | 25.6 MB/s | 8.7× |
| 1 MB | 3.53 MB/s | 59.9 MB/s | 17.0× |
| 10 MB | 3.53 MB/s | 64.3 MB/s | 18.2× |
| 100 MB | 3.56 MB/s | 64.9 MB/s | 18.2× |
| 1 GB | 3.2 MB/s | 57.1 MB/s | 17.9× |

Merging 8 S-box lookups and the 32-bit P permutation into 8 32-bit lookups gives a stable **~18×** improvement; for large inputs both variants flatten out, so the per-block cost is now fixed.

### 6.2 Variants at 1 GB

| Variant | Time (s) | Throughput (MB/s) |
|---|---:|---:|
| Table | 320.0 | 3.2 |
| T-Table | 17.9 | 57.1 |
| T-Table-pro | 15.8 | 64.8 |
| Final | 17.0 | 60.1 |
| OpenSSL | 12.3 | 83.1 |

The T-table optimisation and the final version are close (about 65 / 60 MB/s), and both remain below OpenSSL's DES-CBC (about 83 MB/s). Values are averages of several runs; machine load causes about 10 % variation.

### 6.3 Charts

**Table vs T-table**

![T-table comparison](../docs/images/table-vs-ttable-comparison.png)

**Trend**

![T-table trend](../docs/images/table-vs-ttable-trend.png)

**1 GB comparison**

![1 GB comparison](../docs/images/1gb-comparison.png)

## 7. Timing side channel

### 7.1 Design

T-table DES is fast, but the table index in every round depends on key and data, so cache behaviour is key-dependent. Two controlled experiments:

1. **Same plaintext, different keys**: 10 fixed 1 KB plaintexts, encrypted with key `(0,0)` and key `(f,f)`;
2. **Same key, different byte patterns**: 1 KB buffers filled with each of 16 byte values.

Each sample is the mean of repeated measurements, in μs.

### 7.2 Measurements

| Plaintext | key (0,0) | key (f,f) | Difference |
|---|---:|---:|---:|
| message1 | 21 | 32 | 11 |
| message2 | 21 | 27 | 6 |
| message3 | 30 | 18 | 12 |
| message4 | 10 | 14 | 4 |
| message5 | 11 | 11 | 0 |
| message6 | 20 | 13 | 7 |
| message7 | 18 | 24 | 6 |
| message8 | 14 | 13 | 1 |
| message9 | 14 | 14 | 0 |
| message10 | 26 | 26 | 0 |

- The largest difference is 12 μs, i.e. **about 67 %** relative to the faster run (18 μs) and about 40 % relative to the slower one;
- 3 of 10 pairs show no difference, so leakage is not guaranteed — it depends on which table entries the key/data touch.

Byte-pattern test (`/x00` … `/xff`, 1 KB):

| Fill | Time (μs) | Fill | Time (μs) |
|---|---:|---|---:|
| 0x00 | 30 | 0x88 | 27 |
| 0x11 | 27 | 0x99 | 32 |
| 0x22 | 49 | 0xaa | 43 |
| 0x33 | 44 | 0xbb | 27 |
| 0x44 | 32 | 0xcc | 43 |
| 0x55 | 42 | 0xdd | 38 |
| 0x66 | 27 | 0xee | 30 |
| 0x77 | 33 | 0xff | 41 |

With the same key, merely changing the fill byte moves the time between 27 and 49 μs (about 1.8×), confirming that time depends on the data.

### 7.3 Analysis

1. The difference comes from **cache-line hit rates**: the T-tables hold 512 entries (8×64, 4 bytes each); accesses concentrated in few cache lines are faster;
2. Differences of tens of percent are enough to distinguish key guesses over many samples — a textbook cache-timing leak;
3. Countermeasures: constant-time implementations (bit-slicing / gate circuits, see experiment 3), table randomisation or masking;
4. Scripts and data are in `provider/` and `data/`, so the measurements can be repeated with other keys.

## 8. Verification results

| Item | Result |
|---|---|
| Provider streaming/chunked comparison (4 variants × lengths × chunking × padding) | **168 checks, all passed** |
| File-level MD5 (1 KB / 100 KB / 1 MB / 3 MB+7 B) | **16/16 match OpenSSL** and decrypt correctly |

## 9. Conclusions

1. T-tables raise DES-CBC throughput from about 3.2 MB/s to about 57 MB/s (**≈18×**), a classic software optimisation for block ciphers;
2. Further work (precomputed IP/FP, unrolled rounds, SP tables with rotated halves) raises throughput to about 60–65 MB/s, still below OpenSSL's DES-CBC (about 83 MB/s);
3. The speed comes at the cost of a **timing side channel**: the same plaintext under different keys differs by up to about 67 %;
4. Getting both speed and side-channel resistance requires constant-time code — exactly what the bit-sliced implementation in experiment 3 provides.

## 10. Source, data and scripts

| Content | Location |
|---|---|
| Five implementations | [`../src/`](../src/) |
| Provider adapter layer (with legacy-provider reference) | [`../provider/`](../provider/README.en.md) |
| Raw measurements (T-table / side channel) | [`../data/data.xlsx`](../data/data.xlsx) |
| Plotting scripts | [`../data/data_analysis_1.py`](../data/data_analysis_1.py), [`../data/data_analysis_2.py`](../data/data_analysis_2.py) |
| Overview chart script | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Charts | [`../docs/images/`](../docs/images/) |
