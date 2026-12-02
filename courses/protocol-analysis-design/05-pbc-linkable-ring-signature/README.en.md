# Experiment 5: Linkable Ring Signatures with PBC

[简体中文](README.md) | **English**

![Linkable ring signature](docs/images/linkable-ring.png)

## Goal

1. build PBC from source and get familiar with pairings and group operations;
2. implement a linkable ring signature (LSAG form) in C and verify anonymity and linkability;
3. run a BBS04 group-signature demo with pypbc;
4. record the compatibility issues and fixes for PBC / pypbc on a current system.

## Sub-experiments

| # | Sub-experiment | Code | How to run |
|---|---|---|---|
| 1 | Pairing / bilinearity | [`src/pairing/study.c`](src/pairing/study.c) | WSL: `scripts/run_pbc.sh` |
| 2 | Linkable ring signature | [`src/ring/lsag.c`](src/ring/lsag.c) | WSL: `scripts/run_pbc.sh` |
| 3 | BBS04 group signature | [`src/python/group_signature.py`](src/python/group_signature.py), [`src/pypbc/`](src/pypbc) | WSL: `scripts/run_pbc.sh` |

## Quick start

WSL/Linux only; install PBC first:

```bash
sudo apt-get install -y libgmp-dev flex bison
wget https://crypto.stanford.edu/pbc/files/pbc-0.5.14.tar.gz
tar xzf pbc-0.5.14.tar.gz && cd pbc-0.5.14
./configure --prefix=/usr/local && make -j4 && sudo make install && sudo ldconfig
```

Then run:

```bash
bash scripts/run_pbc.sh
```

The script compiles the C demos, installs the patched pypbc (`src/pypbc/`) if needed, and runs the
group-signature demo. On Windows, `.\verify.ps1` performs all checks through WSL.

## Results

| Sub-experiment | Check | Result |
|---|---|---|
| Pairing | `e(aP,bQ) = e(P,Q)^(ab)` — three identical lines | ✅ |
| Ring signature | valid signature passes; wrong message fails | ✅ |
| Linkability | same signer/message → same `I`; different signer/message → different `I` | ✅ |
| BBS04 | verification passes; manager opens the signature | ✅ |

## Dependencies

- WSL: `gcc`, `libgmp-dev`, `flex`, `bison`, `libssl-dev`, PBC 0.5.14
- Python: `/usr/bin/python3.12` (pypbc patched for 3.12)

## Layout

```
src/pairing/study.c             PBC bilinearity check
src/ring/lsag.c                 linkable ring signature (LSAG)
src/python/group_signature.py   BBS04 group-signature demo
src/pypbc/                      pypbc binding source (patched for Python 3.12)
scripts/run_pbc.sh              one-shot build/run script for WSL
verify.ps1                      Windows-side verification entry (drives WSL)
docs/images/                    diagram, run screenshots, original/ process screenshots
```

## Report and screenshots

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Diagram | [`docs/images/linkable-ring.png`](docs/images/linkable-ring.png) |
| Run screenshots | [`docs/images/runs/`](docs/images/runs/) |
| Process screenshots (appendix, figures 1–10) | [`docs/images/original/`](docs/images/original/) |
