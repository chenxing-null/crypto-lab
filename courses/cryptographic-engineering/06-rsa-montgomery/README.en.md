# Experiment 6: RSA with Montgomery arithmetic, optimised

[简体中文](README.md) | **English**

![Overview](docs/images/overview.png)

## Goal

Implement RSA-2048 on top of Montgomery multiplication and optimise the private-key operation. The original version used the full 2048-bit private exponent `d`, bit-by-bit square-and-multiply, single-threaded. This work adds **CRT splitting, a 4-bit fixed window and two-thread p/q parallelism**, and discusses whether big-number modular exponentiation can be parallelised.

## Bottlenecks of the original version

- the private exponent `d` is 2048 bits: about 2048 squarings and 1024 multiplications, each a 32×32-limb Montgomery multiplication;
- no CRT: `d` is twice as long as `dp`/`dq`, and the limb count doubles, so the work is about **4×**;
- no window method: every set bit costs an extra multiplication;
- single-threaded, while the p and q branches are independent.

## Optimisations

1. **CRT**: `mp = c^dp mod p`, `mq = c^dq mod q`, then `m = mq + q·(qinv·(mp−mq) mod p)`; the exponentiation drops from 2048 to 1024 bits (16 limbs), about 1/4 of the work;
2. **Windowing**: a 4-bit fixed window first (about 20% fewer multiplications), then a 5-bit sliding window (another 4–6% on the parallel path);
3. **Two threads**: the p and q branches are independent, so each gets a thread and the results are combined after join;
4. **Dedicated squaring (tried and not enabled)**: a symmetric squaring halves the multiplications, but per-term carry propagation costs more; it measured slower than squaring via multiplication.

## Can modular exponentiation be parallelised?

- **Inside one exponentiation**: every square-and-multiply step depends on the previous one, so the squaring chain is strictly serial; the window precomputation is independent but tiny;
- **CRT**: the p and q branches are fully independent — the natural parallel point (used here);
- **Batch scenarios**: many messages/operations can run in parallel; that is throughput parallelism, not latency;
- **Within a multiplication**: the CIOS carry chain makes limb-level parallelism hard; thread-level splitting usually costs more in synchronisation than it gains.

So: **exponentiation itself is serial; what can be parallelised is multiple exponentiations** — CRT splits one private-key operation into two.

## Results (2048-bit private-key operation, average of 10)

| Path | Time (ms/op) | vs baseline |
|---|---:|---:|
| baseline (2048-bit d, bit-by-bit) | 3.50 | 1× |
| CRT + 4-bit window, serial | 0.92 | 3.80× |
| CRT + 4-bit window + two threads | 0.71 | 4.93× |
| CRT + 5-bit sliding window, serial | 0.88 | 3.98× |
| CRT + 5-bit sliding window + two threads | 0.68 | **5.15×** |
| OpenSSL `BN_mod_exp` (no CRT) | 1.46 | 2.40× |

## Comparison with OpenSSL RSA-2048

| Implementation | ms/op | vs OpenSSL |
|---|---:|---:|
| OpenSSL RSA-2048 (EVP_PKEY, no padding) | 0.445 | 1× |
| our baseline | 3.50 | 7.9× slower |
| our CRT + sliding window + two threads | 0.68 | 1.53× slower |
| our provider CRT | 0.84 | 1.89× slower |

> `openssl speed rsa2048` cross-check: 6512 private signs / 3.02 s ≈ 0.464 ms/op, consistent with the table. OpenSSL uses CRT plus assembly (ADX/BMI2); after optimisation the gap shrinks from 7.9× to about 1.5×.

## Provider

RSA is an asymmetric primitive; exposing it through an OpenSSL provider needs keymgmt + asym_cipher. Here the modular exponentiation primitive is exposed through the **KDF interface** as `MONT-MODEXP` for EVP-level calling and benchmarking (see [`provider/`](provider/README.en.md)):

- plain modexp: byte-for-byte identical to `BN_mod_exp`;
- CRT mode: recovers the plaintext;
- throughput: provider plain 3.55 ms/op, provider CRT 0.84 ms/op.

## Verification

```powershell
.\build.ps1
.\verify.ps1
```

- `rsa_mont.exe`: baseline / CRT / CRT+threads agree;
- `modexp_check.exe`: provider matches OpenSSL BN byte-for-byte, CRT decrypts correctly.

## Report and data

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Original implementation (MSVC) | [`src/rsa2048.c`](src/rsa2048.c) |
| Optimised implementation | [`src/rsa_mont.cpp`](src/rsa_mont.cpp) |
| Data | [`data/results.csv`](data/results.csv) |
| Plotting script | [`data/plot_summary.py`](data/plot_summary.py) |
| Charts | [`docs/images/`](docs/images/) |
