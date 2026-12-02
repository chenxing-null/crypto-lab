# crypto-lab

[简体中文](README.md) | **English**

Coursework and study notes for *Cryptographic Engineering*. Every experiment includes compilable source, a lab report, raw data and charts; some experiments also ship an OpenSSL 3 Provider harness for standardised benchmarking.

## Progress

| # | Experiment | Key techniques | Status |
|---|------------|----------------|--------|
| 01 | [AES-128-CTR optimisation](experiments/01-aes-ctr/README.en.md) | OpenMP, AES-NI, Provider-based benchmarking | ✅ done |
| 02 | [DES-CBC with T-tables](experiments/02-des-cbc/README.en.md) | T-table precomputation, timing side channel | ✅ done |
| 03 | [AES-128-ECB bit-slicing](experiments/03-aes-bitsliced/README.en.md) | Boolean-gate S-box, constant time | ✅ done |
| 04 | [AES-128-ECB on GPU](experiments/04-aes-gpu/README.en.md) | CUDA, constant/shared memory, Provider | ✅ done |
| 05 | [SM4 with AES-NI](experiments/05-sm4-aesni/README.en.md) | Isomorphic S-box, AES-NI, 8-block pipeline | ✅ done |
| 06 | [RSA with Montgomery arithmetic](experiments/06-rsa-montgomery/README.en.md) | CRT, windowing, two threads, Provider | ✅ done |
| 07 | [SHA-256 with SHA-NI](experiments/07-sha256-ni/README.en.md) | SHA extensions, digest Provider | ✅ done |

## Layout

```
crypto-lab/
├─ experiments/
│  ├─ 01-aes-ctr/
│  │  ├─ src/            6 implementations (baseline / OpenMP / AES-NI / combined / OpenSSL)
│  │  ├─ provider/       OpenSSL 3 Provider harness (build, self-test, benchmark)
│  │  ├─ data/           raw measurements and plotting scripts
│  │  ├─ report/         lab report
│  │  └─ docs/images/    charts
│  └─ ...
├─ notes/                course notes (to be added)
└─ tools/                shared scripts (to be added)
```

## Environment

- Windows 11
- MSYS2 UCRT64: gcc 14, OpenSSL 3.4.1
- Visual Studio 2022 / CUDA 12.6 (some experiments)
- Python 3.12 for plotting (see [`requirements.txt`](requirements.txt))

### Installing the Python dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Then run a plotting script, for example:

```powershell
python experiments/01-aes-ctr/data/plot_summary.py
```

## Quick start

Experiment 1:

```powershell
# build the baseline
g++ -O3 src/AES-128-CTR.cpp -o aes.exe

# provider-based benchmark
cd experiments/01-aes-ctr/provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\run_speed.ps1
```

## Notes

Personal study repository. The code is my own coursework implementation; course slides, textbooks and reference materials are not included.
