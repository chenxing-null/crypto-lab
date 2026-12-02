# Cryptographic Protocol Analysis and Design

[简体中文](README.md) | **English**

> Course: Cryptographic Protocol Analysis and Design
> Back to: [crypto-lab](../../README.en.md)

This directory hosts the experiments of the course. The layout follows [Cryptographic Engineering](../cryptographic-engineering/README.en.md).

## Experiments

| # | Experiment | Topic | Status |
|---|------------|-------|--------|
| 01 | [Needham-Schroeder public-key protocol](01-needham-schroeder-proverif/README.en.md) | ProVerif analysis, MITM, re-check of authentication and secrecy | ✅ done |

## Planned layout

Each experiment is expected to use the same layout as Cryptographic Engineering:

```
01-xxx/
├─ src/            protocol implementation / attack / analysis code
├─ provider/       OpenSSL 3 Provider (when primitive performance matters)
├─ data/           raw measurements and plotting scripts
├─ report/         lab report (Chinese / English)
├─ docs/images/    charts
├─ build.ps1       build
└─ verify.ps1      verification
```

## Conventions

- every experiment ships a bilingual README and report;
- data, charts, build and verification scripts are included;
- when primitive performance matters, an OpenSSL Provider benchmark is provided with the same methodology as the Cryptographic Engineering part.
