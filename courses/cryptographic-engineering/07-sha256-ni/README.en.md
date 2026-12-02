# Experiment 7: SHA-256 accelerated with SHA-NI

[简体中文](README.md) | **English**

![Overview](docs/images/overview.png)

## Goal

Implement software SHA-256 and Intel-SHA-extension (SHA-NI) SHA-256, compare their performance from 1 KB to 1 GB, and package both as OpenSSL Providers for unified verification and benchmarking.

## SHA-256 and SHA-NI

SHA-256 is Merkle–Damgård: the padded message is split into 512-bit blocks, each compressed in 64 rounds; every round needs a message-expansion word `W[t]` (σ0/σ1 recurrence) and the round function (Σ0/Σ1, Ch, Maj).

**SHA-NI** provides three instructions for the core:

- `SHA256RNDS2`: performs **two rounds** of compression in hardware (Σ, Ch, Maj, round constants);
- `SHA256MSG1` / `SHA256MSG2`: accelerate the σ0/σ1 message expansion;
- `PSHUFB`: byte-swaps input because SHA-256 is big-endian while x86 is little-endian.

A 512-bit block therefore needs 32 `RNDS2` instructions (64 rounds ÷ 2), with the expansion handled by `MSG1/MSG2` and a few XORs.

## Source

| Version | Location | Notes |
|---|---|---|
| software | [`src/sha256/`](src/sha256/) | `SHA256_Init/Update/Final`, unrolled rounds |
| SHA-NI | [`src/shani/`](src/shani/) | same API, `_mm_sha256rnds2_epu32` etc. |

## Results

Program level (best of five, including file reads):

| Size | software | SHA-NI | speed-up |
|---|---:|---:|---:|
| 1 KB | 60.0 μs | 48.4 μs | 1.24× |
| 1 MB | 5.787 ms | 1.328 ms | 4.36× |
| 10 MB | 58.27 ms | 12.68 ms | 4.59× |
| 100 MB | 583.1 ms | 129.2 ms | 4.51× |
| 1 GB | 6008.9 ms | 1339.9 ms | 4.48× |

At 1 GB the software version reaches about **170 MB/s** and SHA-NI about **764 MB/s**.

Provider benchmark (8 MB buffer, EVP):

| Implementation | MB/s |
|---|---:|
| SHA256-SW | 249 |
| **SHA256-NI** | **1934** |
| OpenSSL built-in SHA2-256 | 1921 |

SHA-NI matches OpenSSL's built-in implementation (both use the hardware instructions).

## Provider

[`provider/`](provider/README.en.md) wraps both implementations as digest providers:

- `SHA256-SW`, `SHA256-NI`; parameters: block size 64, digest size 32;
- `selftest.exe`: **100 checks** byte-for-byte against OpenSSL `SHA2-256`;
- file level: 4 sizes × 2 implementations, **8/8 identical**.

## Verification

```powershell
.\build.ps1
.\verify.ps1
```

- program level: two programs × four sizes match `openssl dgst -sha256`;
- provider: `selftest.exe` 100 checks plus 8 file-level checks, all passed.

## Report and data

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Program-level data | [`data/program_results.csv`](data/program_results.csv) |
| Plotting script | [`data/plot_summary.py`](data/plot_summary.py) |
| Provider data | [`data/provider_results.csv`](data/provider_results.csv) |
| Raw measurements | [`data/data.xlsx`](data/data.xlsx) |
| Charts | [`docs/images/`](docs/images/) |
