# Cryptographic Protocol Analysis and Design

[简体中文](README.md) | **English**

> Course: Cryptographic Protocol Analysis and Design
> Back to: [crypto-lab](../../README.en.md)

This directory hosts the experiments of the course. The course is centred on formal verification, so the layout is organised around that rather than around the performance-oriented layout of [Cryptographic Engineering](../cryptographic-engineering/README.en.md).

## Experiments

| # | Experiment | Topic | Status |
|---|------------|-------|--------|
| 01 | [Needham-Schroeder public-key protocol](01-needham-schroeder-proverif/README.en.md) | ProVerif analysis, MITM, re-check of authentication and secrecy | ✅ done |
| 02 | [TLS handshake](02-tls-handshake-proverif/README.en.md) | MITM, mutual authentication, forward secrecy, RoR | ✅ done |

## Prerequisites

- [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/): the Windows binary package works out of the box;
- PowerShell 5.1 or later;
- inside any experiment directory, run `.\verify.ps1` to re-run all of its models and check the expectations.

## Planned layout

Each experiment follows the needs of this course (formal verification, no performance benchmarks):

```
01-xxx/
├─ src/            protocol models (ProVerif, etc.); corrected fixes in src/fixed/
├─ report/         lab report (Chinese / English)
├─ docs/images/    protocol diagrams; original screenshots in docs/images/original/
└─ verify.ps1      one-shot re-run and result check
```

## Conventions

- every experiment ships a bilingual README and report;
- reports are condensed from the original `.doc` / `.docx`, with the original screenshots kept as records;
- vulnerable and fixed models are kept apart (`src/` and `src/fixed/`), and every fix includes reachability checks;
- `verify.ps1` re-runs every model: vulnerable ones must still be broken, fixed ones must hold with reachable events;
- when diagrams help, include protocol-flow / attack-flow figures.
