# Experiment 7: SHA-256 accelerated with SHA-NI

> [简体中文](report.md) | **English**
>
> Source code, data and test scripts live in this experiment's directory; a short overview is in [README.en.md](../README.en.md).

## 1. Objective and scope

Implement software SHA-256 and Intel-SHA-extension (SHA-NI) SHA-256, compare them from 1 KB to 1 GB, and package both as OpenSSL Providers for unified EVP verification and benchmarking.

## 2. Background

### 2.1 SHA-256

Merkle–Damgård: after padding, the message is split into 512-bit blocks, each compressed in 64 rounds. The message schedule is

```
W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]   (16 ≤ t < 64)
```

and each round computes

```
T1 = H + Σ1(E) + Ch(E,F,G) + K[t] + W[t]
T2 = Σ0(A) + Maj(A,B,C)
H=G, G=F, F=E, E=D+T1, D=C, C=B, B=A, A=T1+T2
```

### 2.2 SHA-NI

Intel's SHA extensions provide three instructions:

- `SHA256RNDS2`: performs **two rounds** of compression in hardware (Σ, Ch, Maj, constants);
- `SHA256MSG1` / `SHA256MSG2`: accelerate the σ0/σ1 message expansion;
- `PSHUFB`: byte-swaps input, since SHA-256 is big-endian and x86 is little-endian.

A 512-bit block therefore needs 32 `RNDS2` instructions (64 rounds ÷ 2), with the expansion handled by `MSG1/MSG2` and a few XORs.

## 3. Environment

- Windows 11; GCC 14.2 (MSYS2 UCRT64)
- software: `-O3`; SHA-NI: `-O3 -msha -mssse3`
- CPU: i5-12500H (supports SHA-NI)
- reference: OpenSSL 3.4.1 `openssl dgst -sha256` and built-in `SHA2-256`

## 4. Implementation

| File | Notes |
|---|---|
| [`src/sha256/sha256.c`](../src/sha256/sha256.c) | software: unrolled compression function |
| [`src/shani/sha256.c`](../src/shani/sha256.c) | SHA-NI: `RNDS2` + `MSG1/MSG2` + `PSHUFB` |
| [`src/*/main.c`](../src/) | file reading, timing, digest output |

Both versions expose the same `SHA256_Init / SHA256_Update / SHA256_Final` API, so one provider wrapper serves both.

## 5. Test methodology

### 5.1 Program level

[`verify.ps1`](../verify.ps1): two programs × four sizes (1 KB / 100 KB / 1 MB / 3 MB+7 B) against `openssl dgst -sha256`.

### 5.2 Provider level

[`provider/`](../provider/README.en.md):

- `selftest.exe`: lengths 0/1/55/56/63/64/65/128/1000/65536 × chunking 0/1/3/64/1000 — **100 checks**;
- file level: 4 sizes × 2 implementations.

## 6. Results and analysis

![Overview](../docs/images/overview.png)

Program level (best of five, including file reads and process overhead):

| Size | software | SHA-NI | speed-up |
|---|---:|---:|---:|
| 1 KB | 60.0 μs | 48.4 μs | 1.24× |
| 1 MB | 5.787 ms | 1.328 ms | 4.36× |
| 10 MB | 58.27 ms | 12.68 ms | 4.59× |
| 100 MB | 583.1 ms | 129.2 ms | 4.51× |
| 1 GB | 6008.9 ms | 1339.9 ms | 4.48× |

Provider benchmark (8 MB buffer):

| Implementation | MB/s |
|---|---:|
| SHA256-SW | 249 |
| SHA256-NI | 1934 |
| OpenSSL SHA2-256 | 1921 |

Analysis:

1. for large inputs SHA-NI is about **4.5×** the software version; at 1 KB startup overhead limits the gain to 1.24×;
2. SHA-NI matches OpenSSL's built-in `SHA2-256` (1633–1954 MB/s), showing both exploit the hardware instructions;
3. the program-level 764 MB/s is below the provider's 1934 MB/s because the program timing includes file reads (32 KB buffer) and process overhead, while the provider benchmark only measures in-memory EVP calls;
4. the software version reaches about 250–330 MB/s in the provider benchmark versus 170 MB/s at program level, for the same reason.

## 7. Verification results

| Item | Result |
|---|---|
| Program level (2 × 4) vs OpenSSL | **8/8 identical** |
| Provider byte-for-byte (lengths × chunking) | **100 checks, all passed** |
| Provider file level (2 × 4) | **8/8 identical** |

## 8. Conclusions

1. SHA-NI lifts SHA-256 from about 170 MB/s to about 760 MB/s at program level, and to about 1.9 GB/s in memory — roughly 4.5×;
2. SHA-NI matches OpenSSL's built-in implementation, so the hardware instructions are fully exploited;
3. for small inputs fixed overhead limits the speed-up;
4. both implementations are exposed as `SHA256-SW` / `SHA256-NI` through the provider for unified EVP calls and comparison.

## 9. Source, data and scripts

| Content | Location |
|---|---|
| Software implementation | [`../src/sha256/`](../src/sha256/) |
| SHA-NI implementation | [`../src/shani/`](../src/shani/) |
| Provider | [`../provider/`](../provider/README.en.md) |
| Program-level data | [`../data/program_results.csv`](../data/program_results.csv) |
| Plotting script | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Provider data | [`../data/provider_results.csv`](../data/provider_results.csv) |
| Charts | [`../docs/images/`](../docs/images/) |
| Build and verify | [`../build.ps1`](../build.ps1), [`../verify.ps1`](../verify.ps1) |
