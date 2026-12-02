# crypto-lab

[简体中文](README.md) | **English**

> One-line introduction: <!-- to be written -->

## Courses

| Course | Content | Experiments |
|--------|---------|-------------|
| [Cryptographic Engineering](courses/cryptographic-engineering/README.en.md) | primitive implementation and optimisation, side channels, Provider benchmarks | 01–07 ✅ |
| [Cryptographic Protocol Analysis and Design](courses/protocol-analysis-design/README.en.md) | protocol analysis, design and implementation | in progress |

<!-- course overview, learning goals, mapping between experiments and topics -->

## Layout

```
crypto-lab/
├─ courses/
│  ├─ cryptographic-engineering/     experiments 01–07
│  │  ├─ 01-aes-ctr/
│  │  ├─ 02-des-cbc/
│  │  ├─ 03-aes-bitsliced/
│  │  ├─ 04-aes-gpu/
│  │  ├─ 05-sm4-aesni/
│  │  ├─ 06-rsa-montgomery/
│  │  └─ 07-sha256-ni/
│  └─ protocol-analysis-design/      in progress
├─ requirements.txt
└─ .gitignore
```

## Environment

- Windows 11
- MSYS2 UCRT64: gcc 14, OpenSSL 3.4.1
- Visual Studio 2022 / CUDA 12.6 (some experiments)
- Python 3.12 for plotting (see [`requirements.txt`](requirements.txt))

### Python dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Quick start

Experiment 1 of Cryptographic Engineering:

```powershell
cd courses\cryptographic-engineering\01-aes-ctr\provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
```

## Conventions

- every experiment contains `src/`, `provider/`, `data/`, `report/`, `docs/images/`, `build.ps1`, `verify.ps1`;
- READMEs and reports are bilingual, with a language switcher at the top;
- verification scripts print `[ OK ]` / `[FAIL]` and finish with an "all passed" summary.

<!-- conventions, contribution notes, acknowledgements -->
## Notes

Personal study repository. The code is my own coursework implementation; course slides, textbooks and reference materials are not included.
