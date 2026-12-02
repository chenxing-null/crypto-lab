# Experiment 4: RSA-FDH Signatures with OpenSSL

[简体中文](README.md) | **English**

![RSA signature flow](docs/images/rsa-flow.png)

## Goal

1. sign and verify with OpenSSL command-line tools;
2. implement signing, verification and tamper detection in C++;
3. understand the relation between hashing, padding (PKCS#1 v1.5) and signature semantics;
4. simulate the signer/verifier interaction over sockets;
5. implement a blind-signature voting demo.

## Sub-experiments

| # | Sub-experiment | Code | How to run |
|---|---|---|---|
| 1 | CLI sign / verify | — (see report) | `openssl dgst` + `pkeyutl` |
| 2 | C++ sign / verify | [`src/rsa_sign.cpp`](src/rsa_sign.cpp) | `build.ps1` → `build\rsa_sign.exe` |
| 3 | Python textbook RSA | [`src/rsa_sign.py`](src/rsa_sign.py) | `python src\rsa_sign.py` |
| 4 | Socket sign / verify | [`src/socket/`](src/socket) | WSL: `scripts/run_socket.sh` |
| 5 | Blind-signature vote | [`src/blind_signature.py`](src/blind_signature.py) | `python src\blind_signature.py` |

## Quick start

Windows side:

```powershell
.\build.ps1
.\verify.ps1
```

The socket demo uses POSIX sockets and needs WSL/Linux:

```bash
bash scripts/run_socket.sh
```

## Results

| Sub-experiment | Check | Result |
|---|---|---|
| C++ | signature verifies; tampering is detected | ✅ |
| Python | `Verify:Successfully!` | ✅ |
| Socket | verifier receives message + signature; verifies and detects tampering | ✅ |
| Blind signature | unblinded signature verifies; tampering is detected | ✅ |

## Dependencies

- Windows: MSYS2 UCRT64 `g++` + OpenSSL 3.x (or Visual Studio 2022);
- Python 3 + `pycryptodome`;
- WSL: `g++`, `libssl-dev`.

## Layout

```
src/rsa_sign.cpp        C++ sign / verify / tamper detection
src/rsa_sign.py         textbook RSA signature
src/blind_signature.py  blind-signature voting demo
src/socket/             Signer / Verifier (POSIX)
scripts/                build/run script for WSL
build.ps1 / verify.ps1
docs/images/            diagram, run screenshots, original/ process screenshots
```

## Report and screenshots

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Diagram | [`docs/images/`](docs/images/) |
| Run screenshots | [`docs/images/runs/`](docs/images/runs/) |
| Process screenshots (appendix, figures 1–10) | [`docs/images/original/`](docs/images/original/) |
