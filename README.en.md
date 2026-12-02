# crypto-lab

[简体中文](README.md) | **English**

This repository records the cryptography-related experiments I completed during my undergraduate studies at Zhengzhou University. The vast majority of the content was completed independently. When I first worked on these labs I had no habit of structured summarising, and AI tools at the time were far less capable, so the material was quite scattered. I am now organising and open-sourcing the project with AI assistance, mainly for my own continued study and for further optimising software implementations of cryptographic algorithms.

My ability is limited and the code and project structure are not as polished as they could be. If you find errors or have better optimisation suggestions, please contact this GitHub account directly.

## Courses

| Course |
|:---|
| [Cryptographic Engineering](courses/cryptographic-engineering/README.en.md) |
| [Cryptographic Protocol Analysis and Design](courses/protocol-analysis-design/README.en.md) |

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
│  └─ protocol-analysis-design/      under construction
├─ requirements.txt
└─ .gitignore
```

## Environment

- Windows 11
- MSYS2 UCRT64: gcc 14, OpenSSL 3.4.1
- Visual Studio 2022 / CUDA 12.6 (some experiments)
- Python 3.12 for plotting (dependencies in [`requirements.txt`](requirements.txt))

### Python dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Quick start

Take experiment 1 of Cryptographic Engineering as an example:

```powershell
cd courses\cryptographic-engineering\01-aes-ctr\provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
```

## Conventions

- every experiment contains `src/`, `provider/`, `data/`, `report/`, `docs/images/`, `build.ps1` and `verify.ps1`;
- READMEs and reports are bilingual, with a language switcher at the top;
- verification scripts print `[ OK ]` / `[FAIL]` and finish with an "all passed" summary.

If you cite or otherwise use this project, please credit the author and the source.

## Notes

Personal study repository. The code is my own coursework implementation; course slides, textbooks and reference materials are not included.
