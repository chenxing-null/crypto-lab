# Cryptographic Engineering: experiments 01–07

[简体中文](README.md) | **English**

> Course: Cryptographic Engineering
>
> Back to: [crypto-lab](../../README.en.md)

This course's labs are the ones I put the most effort into, and I learned a great deal about software implementations of cryptography along the way. Early on I did not know about OpenSSL's provider mechanism, so performance comparisons were judged mainly by CPU running time; later, while working on the innovation experiment, I learned about the mechanism and integrated it with AI assistance, which further improved the measurement results.

Every experiment includes compilable source, a lab report, raw data and charts; most also ship an OpenSSL 3 Provider adapter layer for unified verification and benchmarking.

## Progress

| # | Experiment | Key techniques | Status |
|:---|:---|:---|:---|
| 01 | [AES-128-CTR optimisation](01-aes-ctr/README.en.md) | OpenMP, AES-NI, Provider-based benchmarking | ✅ done |
| 02 | [DES-CBC with T-tables](02-des-cbc/README.en.md) | T-table precomputation, timing side channel | ✅ done |
| 03 | [AES-128-ECB bit-slicing](03-aes-bitsliced/README.en.md) | Boolean-gate S-box, constant time | ✅ done |
| 04 | [AES-128-ECB on GPU](04-aes-gpu/README.en.md) | CUDA, constant/shared memory, Provider | ✅ done |
| 05 | [SM4 with AES-NI](05-sm4-aesni/README.en.md) | Isomorphic S-box, AES-NI, 8-block pipeline | ✅ done |
| 06 | [RSA with Montgomery arithmetic](06-rsa-montgomery/README.en.md) | CRT, windowing, two threads, Provider | ✅ done |
| 07 | [SHA-256 with SHA-NI](07-sha256-ni/README.en.md) | SHA extensions, digest Provider | ✅ done |

## Experiment layout

Every experiment uses the same layout:

```
01-aes-ctr/
├─ src/            implementations
├─ provider/       OpenSSL 3 Provider (build, self-test, benchmark)
├─ data/           raw measurements and plotting scripts
├─ report/         lab report (Chinese / English)
├─ docs/images/    charts
├─ build.ps1       build
└─ verify.ps1      verification
```

## Quick start

Experiment 1:

```powershell
cd 01-aes-ctr\provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\run_speed.ps1
```

Plotting:

```powershell
python 01-aes-ctr/data/plot_summary.py
```
