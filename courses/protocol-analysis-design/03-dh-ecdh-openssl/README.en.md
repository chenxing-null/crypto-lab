# Experiment 3: DH / ECDH Key Agreement with OpenSSL

[简体中文](README.md) | **English**

![DH / ECDH flow](docs/images/dh-flow.png)

## Goal

1. walk through DH / ECDH key agreement with OpenSSL command-line tools;
2. implement DH and ECDH in C++ and verify that both sides derive the same shared secret;
3. implement the same flow in Rust with `p256`;
4. put ECDH into real network interaction with sockets;
5. complete a certificate-authenticated encrypted session with OpenSSL TLS 1.3.

## Sub-experiments

| # | Sub-experiment | Code | How to run |
|---|---|---|---|
| 1 | DH command line | — (see report) | `openssl dhparam/genpkey/pkeyutl` |
| 2 | DH (C++) | [`src/cpp/DH.cpp`](src/cpp/DH.cpp) | `build.ps1` → `build\DH.exe` |
| 3 | ECDH command line | — (see report) | `openssl ecparam/pkeyutl` |
| 4 | ECDH (C++) | [`src/cpp/ECDH.cpp`](src/cpp/ECDH.cpp) | `build.ps1` → `build\ECDH.exe` |
| 5 | Rust p256 | [`src/rust/`](src/rust) | `cargo build --release` |
| 6 | Socket ECDH | [`src/socket/`](src/socket) | WSL: `scripts/run_socket.sh` |
| 7 | TLS 1.3 chat | [`src/tls/`](src/tls) | WSL: `scripts/run_tls.sh` |

## Quick start

Windows side (C++ / Rust):

```powershell
.\build.ps1
.\verify.ps1
```

The socket and TLS demos use POSIX sockets and need WSL/Linux:

```bash
bash scripts/run_socket.sh
bash scripts/run_tls.sh
```

`verify.ps1` invokes WSL automatically for those two checks.

## Results

| Sub-experiment | Check | Result |
|---|---|---|
| DH (C++) | both 256-byte secrets match | ✅ |
| ECDH (C++) | `prime256v1` secrets match | ✅ |
| Rust p256 | Alice/Bob secrets match | ✅ |
| Socket ECDH | both print the same 32-byte secret | ✅ |
| TLS 1.3 | handshake succeeds; TLSv1.3 / ECDHE / ECDSA; encrypted chat works | ✅ |

## Dependencies

- Windows: MSYS2 UCRT64 `g++` + OpenSSL 3.x (or Visual Studio 2022);
- Rust: `cargo` (the first build downloads `p256` and friends);
- WSL: `g++`, `libssl-dev`, `openssl`.

## Layout

```
src/cpp/       DH.cpp, ECDH.cpp (pure OpenSSL, cross-platform)
src/rust/      Cargo project (p256)
src/socket/    Alice server, Bob client (POSIX)
src/tls/       TLS 1.3 chat, certificate generation script (POSIX)
scripts/       build/run scripts for WSL
build.ps1      Windows-side build
verify.ps1     compile and run every sub-experiment
docs/images/   diagrams, run screenshots, original/ process screenshots
```

## Report and screenshots

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Diagrams | [`docs/images/`](docs/images/) |
| Run screenshots | [`docs/images/runs/`](docs/images/runs/) |
| Process screenshots (appendix, figures 1–24) | [`docs/images/original/`](docs/images/original/) |
