# Experiment 1: Formal Analysis of the Needham-Schroeder Public-Key Protocol with ProVerif

[简体中文](README.md) | **English**

![Protocol flow](docs/images/protocol-flow.png)

## Goal

1. Install ProVerif 2.05 and get familiar with its workflow;
2. Audit the course-provided `NS.pv` and reproduce the man-in-the-middle attack on the Needham-Schroeder public-key protocol;
3. Analyse the five course variants (key server, dynamic registration, certificates);
4. Re-run the five fixed models and correct the modelling defects that made their verdicts misleading.

## Models

`src/` holds the course models (vulnerable); `src/fixed/` holds the corrected fixes.

| File | Group | Notes | Re-run verdict |
|---|---|---|---|
| [`src/NS.pv`](src/NS.pv) | attack | Needham-Schroeder public-key protocol (Lowe attack) | Reproduced: responder authentication fails, B's nonces leak |
| [`src/NeedhamSchroederPK-var1.pv`](src/NeedhamSchroederPK-var1.pv) | attack | Compact model, same as `NS.pv` | Identical results |
| [`src/NeedhamSchroederPK-var2.pv`](src/NeedhamSchroederPK-var2.pv) | attack | Adds a key server and dynamic registration | Malicious registration still enables a MITM |
| [`src/NeedhamSchroederPK-var3.pv`](src/NeedhamSchroederPK-var3.pv) | attack | Richer interaction and full events | `endBfull` correspondence fails |
| [`src/NeedhamSchroederPK-var4.pv`](src/NeedhamSchroederPK-var4.pv) | attack | Registration restricted to non-A/B hosts | A reflection trace still appears |
| [`src/NeedhamSchroederPK-var5.pv`](src/NeedhamSchroederPK-var5.pv) | attack | No server, raw public-key exchange | MITM is back |
| [`src/fixed/NSfix.pv`](src/fixed/NSfix.pv) | fix | CA certificates bind identity to key (**rewritten**) | Both directions hold, all four events reachable |
| [`src/fixed/NeedhamSchroederPK-var2fix.pv`](src/fixed/NeedhamSchroederPK-var2fix.pv) | fix | Session id + identity binding (cross-party queries) | Holds |
| [`src/fixed/NeedhamSchroederPK-var3fix.pv`](src/fixed/NeedhamSchroederPK-var3fix.pv) | fix | Registration disabled (**session id repaired**) | Holds |
| [`src/fixed/NeedhamSchroederPK-var4fix.pv`](src/fixed/NeedhamSchroederPK-var4fix.pv) | fix | Registration table + certificates | Holds |
| [`src/fixed/NeedhamSchroederPK-var5fix.pv`](src/fixed/NeedhamSchroederPK-var5fix.pv) | fix | Lowe-style fix (**session key repaired**) | Holds |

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

\* In these models `endAparam` records the initiator's **own** key (`var2` hard-codes the constant `A`),
so it does not mean "the initiator authenticates the responder"; only `var3` / `var4` use proper
`(initiator, responder)` parameters.

## Re-check

The original claim that "all five fixes meet the security requirements" does not hold: the certificate
check in `NSfix` never worked (vacuous queries), the two sides of `var3fix` used different session ids,
and `var5fix` encrypted its secrets under a session key that was never transmitted. `var2fix` compared
events of the same process, which is a tautology. Three models were corrected and every query now uses
cross-party semantics; see section 8 of the [report](report/report.en.md).

## Report and screenshots

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Protocol diagrams | [`docs/images/`](docs/images/) |
| Re-run screenshots | [`docs/images/runs/`](docs/images/runs/) |
| Original lab records (appendix, figures 1–13) | [`docs/images/original/`](docs/images/original/) |
