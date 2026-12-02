# Experiment 5: Linkable Ring Signatures with PBC

> [简体中文](report.md) | **English**
>
> This experiment builds PBC from source in WSL, implements and verifies a linkable ring signature
> (LSAG form), and runs a BBS04 group-signature demo with pypbc.
> All run screenshots come from actual output; the process screenshots are in the appendix.

## 1. Goals

1. install PBC and get familiar with pairings and group operations;
2. implement a **linkable** ring signature in C, showing how anonymity and linkability coexist;
3. implement BBS04 short group signatures in Python with pypbc;
4. record the build/compatibility issues of PBC and pypbc on a current system.

## 2. Environment

- Windows 11 + WSL Ubuntu 24.04
- `gcc` 13.x in WSL
- PBC 0.5.14 (built from source into `/usr/local`), GMP 6.3, OpenSSL (SHA-256)
- Python `/usr/bin/python3.12` + pypbc 0.2 (built from source, patched; see 6.1)
- Scripts: Bash (`scripts/run_pbc.sh`), PowerShell (`verify.ps1`)

## 3. Background

### 3.1 Pairings and Type-A

PBC's Type-A parameters give a symmetric pairing `e: G1 × G1 → GT` with

```text
e(aP, bQ) = e(P, Q)^(ab)
```

A minimal demo checks that `e(g^a, h^b)`, `e(h^b, g^a)` and `e(g, h)^(ab)` are identical.

### 3.2 Ring signatures

A ring signature lets a signer sign anonymously within a public-key set `{P_0, ..., P_{n-1}}`:
the verifier learns that *someone* in the ring signed, but not who. The AOS construction organises
the signature as a challenge chain:

```text
c_{i+1} = H(m, L_i, R_i)
L_i = r_i·G + c_i·P_i
```

The signer only has to close the chain at its own position: pick random `α`, set
`c_{s+1} = H(m, αG)`, advance the chain with random `r_i` for the other members, and finally set
`r_s = α − c_s·s_s`, so `r_s·G + c_s·P_s = αG` and the ring closes.

### 3.3 Linkability

Add a key image:

```text
I = s_s · H_p(P_s || m)
```

- the same signer on the same message always yields the same `I` → duplicate signatures can be detected;
- a different signer, or a different message, yields a different `I` → identity is not revealed.

Verification also folds `I` into the chain:

```text
R_i = r_i·H_p(P_i || m) + c_i·I
c_{i+1} = H(m, L_i, R_i)
```

After one full loop the chain must satisfy `c_n == c_0`.

### 3.4 BBS04 group signatures

BBS04 is a classic short group signature: the manager holds an opening key, users hold certificates
`A_i = g1^{1/(γ+x_i)}`; a signature consists of a few group elements, the verifier only learns
“a group member signed”, and the manager can open it to identify the signer.
The demo reproduces issue, sign, verify and open.

## 4. PBC environment and pairing check

PBC is built from source (`./configure --prefix=/usr/local && make && make install`).
The pairing demo prints:

![PBC pairing check](../docs/images/runs/run-01-pairing.png)

The three results are identical, confirming `e(aP, bQ) = e(P, Q)^(ab)`.

## 5. Linkable ring signature

![Linkable ring](../docs/images/linkable-ring.png)

Implementation notes (`src/ring/lsag.c`):

1. each ring member generates `s_i` and `P_i = s_i·G`;
2. the signer computes `I = s_s·H_p(P_s || m)`, picks random `α`, obtains `αG` and `α·H_p(P_s||m)`;
3. starting from `c_{s+1}`, random `r_i` values advance the challenge chain;
4. the ring closes with `r_s = α − c_s·s_s`;
5. the verifier recomputes the whole chain from `c_0` and checks that it returns to `c_0`.

Run output:

![Ring signature run](../docs/images/runs/run-02-lsag.png)

All five checks behave as expected:

| Check | Result |
|---|---|
| valid signature | verifies |
| wrong message | fails as expected |
| same signer + same message | same `I` (linkable) |
| different signer | different `I` |
| same signer + different message | different `I` |

One implementation detail: `H_p` first hashes `P_i || m` with SHA-256 and then maps the digest into `G1`.
Passing the long byte string directly to `element_from_hash` only uses a fixed-length prefix, so the message
would not actually be bound — the symptom was “the same `I` after changing the message”, which was easy to
spot during debugging.

## 6. pypbc and BBS04

### 6.1 A Python 3.12 compatibility patch for pypbc

On Python 3.12, pypbc 0.2 raises `TypeError: could not parse arguments` for `Parameters(...)`.
Its C extension uses the `s#` format without defining `PY_SSIZE_T_CLEAN`, so the length argument type
does not match. The fix is two lines:

```c
#define PY_SSIZE_T_CLEAN      /* before #include <Python.h> */
...
Py_ssize_t s_len = 0;         /* was size_t */
```

After re-running `pip install .`, everything works (the patched source is in `src/pypbc/`).

### 6.2 BBS04 demo

![BBS04 run](../docs/images/runs/run-03-bbs04.png)

Flow: initialise the group → the manager adds six users → one user signs → verification passes →
the manager opens the signature and obtains `Dave`. This shows both anonymity towards the public
and accountability towards the manager.

## 7. Conclusions

- pairings make “computations in the exponent” verifiable and underlie ring and group signatures;
- a ring signature proves “I am a member of this set” anonymously, and the key image `I` adds
  “and I can only be counted once”;
- linkability is not an extra assumption: it is a deterministic tag obtained by applying the signer's
  private key to the hash of the public key and the message;
- on the engineering side, old PBC code needs a small patch to run on a current Python; reading the
  source was faster than switching libraries.

## Appendix: process screenshots

Terminal screenshots from the experiment (figures 1–10).

![Process screenshot 1](../docs/images/original/fig01.png)

![Process screenshot 2](../docs/images/original/fig02.png)

![Process screenshot 3](../docs/images/original/fig03.jpg)

![Process screenshot 4](../docs/images/original/fig04.jpg)

![Process screenshot 5](../docs/images/original/fig05.png)

![Process screenshot 6](../docs/images/original/fig06.png)

![Process screenshot 7](../docs/images/original/fig07.png)

![Process screenshot 8](../docs/images/original/fig08.jpg)

![Process screenshot 9](../docs/images/original/fig09.jpg)

![Process screenshot 10](../docs/images/original/fig10.png)
