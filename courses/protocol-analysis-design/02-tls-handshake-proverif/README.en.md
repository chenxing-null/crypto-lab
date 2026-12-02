# Experiment 2: Formal Analysis and Design of a TLS Handshake

[简体中文](README.md) | **English**

![Handshake flow](docs/images/handshake-flow.png)

## Goal

1. analyse a simplified TLS handshake with ProVerif and reproduce the MITM against one-way authentication;
2. compare three mutual-authentication fixes (CA certificate, server-side check, binding inside the signature);
3. analyse forward secrecy by leaking `skA` and `skB` separately;
4. prove RoR with `choice` and show why replay breaks it.

## Models

`src/` holds the course models; `src/fixed/` holds the cleaned-up analysis and fix models.

| File | Group | Notes | Result |
|---|---|---|---|
| [`src/ex_handshake.pv`](src/ex_handshake.pv) | course | one-way authentication | `s` leaks (MITM) |
| [`src/ex_handshake_fix.pv`](src/ex_handshake_fix.pv) | course | CA certificate + nonce | `s` secret |
| [`src/ex_handshake_annotated.pv`](src/ex_handshake_annotated.pv) | course | events added, server checks `pkX = pkA` | `s` secret, authentication holds |
| [`src/ex_handshake_annotated_fixed.pv`](src/ex_handshake_annotated_fixed.pv) | course | `pkA` bound inside the signature | `s` secret, authentication queries hold |
| [`src/ex_handshake_forward_secrecy_skA.pv`](src/ex_handshake_forward_secrecy_skA.pv) | course | `skA` reveal commented out | `s` secret |
| [`src/ex_handshake_forward_secrecy_skB.pv`](src/ex_handshake_forward_secrecy_skB.pv) | course | `skB` public from the start | `s` leaks |
| [`src/ex_handshake_RoR.pv`](src/ex_handshake_RoR.pv) | course | no `choice`, not a RoR proof | `s` secret |
| [`src/fixed/handshake_mutual_auth.pv`](src/fixed/handshake_mutual_auth.pv) | fix | mutual authentication + reachability | all hold |
| [`src/fixed/fs_skA_leak.pv`](src/fixed/fs_skA_leak.pv) | analysis | `phase 1` reveal of `skA` | forward secrecy fails |
| [`src/fixed/fs_skB_safe.pv`](src/fixed/fs_skB_safe.pv) | analysis | `phase 1` reveal of `skB` | forward secrecy holds |
| [`src/fixed/ror_replay.pv`](src/fixed/ror_replay.pv) | analysis | RoR without freshness | distinguishable (RoR fails) |
| [`src/fixed/ror_nonce.pv`](src/fixed/ror_nonce.pv) | fix | nonce + RoR | equivalence holds |

## Quick start

ProVerif 2.05 is required.

```powershell
.\verify.ps1                                  # re-run 12 models and check expectations
.\verify.ps1 -Proverif 'D:\tools\proverif\proverif2.05\proverif.exe'
```

A single model:

```powershell
proverif src\ex_handshake.pv
proverif src\fixed\ror_nonce.pv
```

## Results

| Model | `s` secrecy | mutual auth | forward secrecy | RoR |
|---|:---:|:---:|:---:|:---:|
| `ex_handshake` | ✗ | ✗ | — | — |
| `ex_handshake_fix` | ✓ | ✓ | — | — |
| `ex_handshake_annotated` | ✓ | ✓ | — | — |
| `ex_handshake_annotated_fixed` | ✓ | ✓\* | — | — |
| `fs_skA_leak` / `fs_skB_safe` | ✓ | ✓ | ✗ / ✓ | — |
| `ror_replay` / `ror_nonce` | — | — | — | ✗ / ✓ |

\* Its `termServer` event is commented out, so that authentication query is vacuously true;
`handshake_mutual_auth` restores the event and adds reachability checks.

## Modelling checklist

- **Authentication events come in pairs** and are compared across parties:
  `termClient(k,pkA) ==> acceptsServer(k,pkX)`;
- **forward secrecy uses `phase 1`**: the protocol finishes in phase 0 and the long-term key leaks in phase 1;
  the query is renamed `attacker_p1`;
- **RoR uses `choice[k, rand]`**: a model with `choice` cannot contain other queries, so it needs its own file;
- **the boundary of `phase`**: it assumes no new sessions after the leak. If sessions can still start after the
  leak, a leaked `skB` lets the attacker forge a server response and make the client use a key it knows.

## Report and screenshots

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Protocol diagrams | [`docs/images/`](docs/images/) |
| Run screenshots | [`docs/images/runs/`](docs/images/runs/) |
| Process screenshots (appendix, figures 1–19) | [`docs/images/original/`](docs/images/original/) |
