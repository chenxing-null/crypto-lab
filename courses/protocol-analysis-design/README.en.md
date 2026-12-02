# Cryptographic Protocol Analysis and Design

[简体中文](README.md) | **English**

> Course: Cryptographic Protocol Analysis and Design
> Back to: [crypto-lab](../../README.en.md)

This directory hosts the experiments of the course. They fall into two groups: **formal verification**
(01–02) and **implementation of protocols and primitives** (03 onwards). The two groups use different layouts,
described below.

## Experiments

| # | Experiment | Type | Topic | Status |
|---|------------|------|-------|--------|
| 01 | [Needham-Schroeder public-key protocol](01-needham-schroeder-proverif/README.en.md) | formal verification | ProVerif analysis, MITM, authentication and secrecy | ✅ done |
| 02 | [TLS handshake](02-tls-handshake-proverif/README.en.md) | formal verification | MITM, mutual authentication, forward secrecy, RoR | ✅ done |
| 03 | [DH / ECDH key agreement](03-dh-ecdh-openssl/README.en.md) | implementation | OpenSSL C++, Rust, sockets, TLS 1.3 | ✅ done |
| 04 | [RSA-FDH signatures](04-rsa-fdh-signature/README.en.md) | implementation | OpenSSL C++, Python, sockets, blind signatures | ✅ done |
| 05 | [PBC linkable ring signature](05-pbc-linkable-ring-signature/README.en.md) | implementation | PBC C, pypbc, BBS04 group signature | ✅ done |
| 06 | [Traffic analysis](06-traffic-analysis/README.en.md) | analysis | scapy probe, pandas four views, Nmap TLS scan | ✅ done |

## Prerequisites

- **Formal verification (01–02)**: [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/); the Windows
  binary package works out of the box;
- **Implementation (03 onwards)**: a C++ toolchain and OpenSSL 3.x (MSYS2 UCRT64 or Visual Studio 2022); the Rust
  toolchain is installed when an experiment needs it;
- PowerShell 5.1 or later;
- inside any experiment directory, run `.\verify.ps1` to re-run the experiment and check the expectations.

## Planned layout

**Formal-verification experiments** (01–02):

```
01-xxx/
├─ src/            protocol models; re-checked / fixed models in src/fixed/
├─ report/         lab report (Chinese / English)
├─ docs/images/    protocol diagrams; original screenshots in docs/images/original/
└─ verify.ps1      one-shot re-run and result check
```

**Implementation experiments** (03 onwards):

```
03-xxx/
├─ src/            source code, grouped by sub-experiment or language (cpp/, rust/, socket/, tls/, ...)
├─ report/         lab report (Chinese / English)
├─ docs/images/    diagrams and run screenshots; original screenshots in docs/images/original/
├─ data/           experimental data (optional)
├─ build.ps1       build script (when needed)
└─ verify.ps1      compile and check the run results
```

## Conventions

- every experiment ships a bilingual README and report;
- **formal verification**: describe the protocol, the events and the queries; authentication queries must include
  reachability checks, so that "the query is true" is not confused with "something was actually verified";
- **implementation**: document dependencies, build and run steps; `verify.ps1` must compile from source and
  reproduce the key outputs;
- reports are condensed from the original `.doc` / `.docx`, with the original screenshots kept as a process record;
- all conclusions are based on actual run results.
