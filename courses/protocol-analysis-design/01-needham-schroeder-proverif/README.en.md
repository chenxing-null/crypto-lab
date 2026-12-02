# Experiment 1: Formal Analysis of the Needham-Schroeder Public-Key Protocol with ProVerif

[简体中文](README.md) | **English**

![overview](docs/images/overview.png)

## Goal

1. Install ProVerif 2.05 and get familiar with its workflow;
2. Audit the course-provided `NS.pv` and reproduce the man-in-the-middle attack on the Needham-Schroeder public-key protocol;
3. Analyse the five course variants (key server, dynamic registration, certificates);
4. Re-check the five "fixed" models, point out the modelling defects that make their verdicts misleading, and provide corrected models.

## Models

`src/` holds the course models (vulnerable); `src/fixed/` holds the corrected fixes.

| File | Group | Notes | Re-check verdict |
|---|---|---|---|
| [`src/NS.pv`](src/NS.pv) | attack | Needham-Schroeder public-key protocol (Lowe attack) | Reproduced: responder authentication fails, B's nonces leak |
| [`src/NeedhamSchroederPK-var1.pv`](src/NeedhamSchroederPK-var1.pv) | attack | Compact model, same as `NS.pv` | Identical results |
| [`src/NeedhamSchroederPK-var2.pv`](src/NeedhamSchroederPK-var2.pv) | attack | Adds a key server and dynamic registration | Attacker registers an arbitrary host name bound to its own key, then relays |
| [`src/NeedhamSchroederPK-var3.pv`](src/NeedhamSchroederPK-var3.pv) | attack | Richer interaction and full events | `endBfull` correspondence still fails |
| [`src/NeedhamSchroederPK-var4.pv`](src/NeedhamSchroederPK-var4.pv) | attack | Registration restricted to non-A/B hosts | Attacker still registers `a_3`; a reflection trace appears |
| [`src/NeedhamSchroederPK-var5.pv`](src/NeedhamSchroederPK-var5.pv) | attack | No server, raw public-key exchange | MITM is back, B's nonces leak |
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

\* In these models `endAparam` records the initiator's **own** key (`var2` even hard-codes the constant `A`),
so the query does not express "A authenticates B"; it only says the initiator session can finish.
Only `var3` / `var4` use the proper `endAparam(initiator, responder)` parameters.

## What the re-check found

The original report concluded that all five fixes were sound. Re-running them shows otherwise:

1. **`NSfix.pv`: certificate checking never worked, so every query was vacuously true.**
   `free ca: spkey` and `free sskCA: sskey [private]` are unrelated names, so `checksign(sign(...), ca)` never reduces;
   certificates were built with a `cert(id, pk)` constructor but matched as a pair `(id, pk)`.
   All four events were unreachable. The model was rewritten with `pkCA = spk(skCA)` and pair-encoded certificates.

2. **`var3fix.pv`: the two sides used different session ids.**
   The responder generated its own `sessionId`, so cross-party queries could never hold;
   the original same-process queries hid this. It now reuses the initiator's session id.

3. **`var5fix.pv`: the session key was never transmitted.**
   Secrets were encrypted under a fresh `sessionKey` that nobody ever received, so secrecy held vacuously.
   It now uses `Nb` as the shared key.

In addition, `var2fix` compared `beginB` and `endB` inside the same process (a tautology); the queries are now cross-party and still hold.
`var4fix` already used cross-party queries and passes as is.

## Report and data

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Re-run results | [`data/verify_results.csv`](data/verify_results.csv) |
| Plot script | [`data/plot_summary.py`](data/plot_summary.py) |
| Figures | [`docs/images/`](docs/images/) |
