# Experiment 1: Formal Analysis of the Needham-Schroeder Public-Key Protocol with ProVerif

[简体中文](README.md) | **English**

![Protocol flow](docs/images/protocol-flow.png)

## Goal

1. Install ProVerif 2.05 and get familiar with its workflow;
2. audit the course-provided `NS.pv` and reproduce the man-in-the-middle attack on the Needham-Schroeder public-key protocol;
3. analyse how five variants (key server, dynamic registration, certificates) bind (or fail to bind) identity to public key;
4. provide formally verified fixes and show how to rule out "queries pass but nothing was verified".

## Models

`src/` holds the course protocol models (vulnerable); `src/fixed/` holds the fixes.

| File | Group | Notes |
|---|---|---|
| [`src/NS.pv`](src/NS.pv) | attack | Needham-Schroeder public-key protocol (Lowe attack) |
| [`src/NeedhamSchroederPK-var1.pv`](src/NeedhamSchroederPK-var1.pv) | attack | Compact model, same as `NS.pv` |
| [`src/NeedhamSchroederPK-var2.pv`](src/NeedhamSchroederPK-var2.pv) | attack | Key server + dynamic registration |
| [`src/NeedhamSchroederPK-var3.pv`](src/NeedhamSchroederPK-var3.pv) | attack | Richer interaction and full events |
| [`src/NeedhamSchroederPK-var4.pv`](src/NeedhamSchroederPK-var4.pv) | attack | Registration restricted to non-A/B hosts |
| [`src/NeedhamSchroederPK-var5.pv`](src/NeedhamSchroederPK-var5.pv) | attack | No server, raw public-key exchange |
| [`src/fixed/NSfix.pv`](src/fixed/NSfix.pv) | fix | CA certificates bind identity to key |
| [`src/fixed/NeedhamSchroederPK-var2fix.pv`](src/fixed/NeedhamSchroederPK-var2fix.pv) | fix | Session id + identity binding, cross-party queries |
| [`src/fixed/NeedhamSchroederPK-var3fix.pv`](src/fixed/NeedhamSchroederPK-var3fix.pv) | fix | Registration disabled, initiator's session id reused |
| [`src/fixed/NeedhamSchroederPK-var4fix.pv`](src/fixed/NeedhamSchroederPK-var4fix.pv) | fix | Registration table + certificates |
| [`src/fixed/NeedhamSchroederPK-var5fix.pv`](src/fixed/NeedhamSchroederPK-var5fix.pv) | fix | Lowe-style fix, `Nb` as session key |

## Quick start

ProVerif 2.05 is required (the Windows binary package works out of the box).

```powershell
.\verify.ps1                                  # re-run all 11 models and check expectations
.\verify.ps1 -Proverif 'D:\tools\proverif\proverif2.05\proverif.exe'
```

A single model:

```powershell
proverif src\NS.pv
proverif src\fixed\NSfix.pv
```

## Results

| Model | Responder auth | Initiator auth | A secrecy | B secrecy |
|---|:---:|:---:|:---:|:---:|
| `NS.pv` / `var1` | ✗ | ✓\* | ✓ | ✗ |
| `var2` | ✗ | ✓\* | ✓ | ✗ |
| `var3` / `var4` | ✗ | ✓ | ✓ | ✗ |
| `var5` | ✗ | ✓\* | ✓ | ✗ |
| all five fixed models | ✓ | ✓ | ✓ | ✓ |

\* In these models `endAparam` records the initiator's own key (`var2` hard-codes the constant `A`),
so it only says the initiator session can finish, not that "the initiator authenticates the responder";
only `var3` / `var4` use proper `(initiator, responder)` parameters.

## Modelling checklist

The verdict of a formal analysis depends entirely on how the queries are written, so three checks are built into this experiment:

- **Reachability**: every fixed model carries `query event(endX(...))`; only `is false` proves the event can happen. Otherwise the correspondence would hold vacuously;
- **Cross-party queries**: authentication compares events of the two parties (`endB(i,r,s) ==> beginA(r,i,s)`), not `begin`/`end` inside one process;
- **Shared key**: the key protecting the secrets must be known to both sides (`Nb` here), never a random value nobody receives.

## Report and screenshots

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Protocol diagrams | [`docs/images/`](docs/images/) |
| Run screenshots | [`docs/images/runs/`](docs/images/runs/) |
| Process screenshots (appendix, figures 1–13) | [`docs/images/original/`](docs/images/original/) |
