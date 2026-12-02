# Experiment 6: RSA with Montgomery arithmetic, optimised

> [简体中文](report.md) | **English**
>
> Source code, data and test scripts live in this experiment's directory; a short overview is in [README.en.md](../README.en.md).

## 1. Objective and scope

Implement RSA-2048 on top of Montgomery multiplication and analyse where the original implementation was not optimised: it used the full 2048-bit private exponent, bit-by-bit square-and-multiply, single-threaded. This work adds CRT splitting, a 4-bit window and two-thread parallelism, and answers whether big-number modular exponentiation can be parallelised.

## 2. Background

### 2.1 RSA and the private operation

`c = m^e mod n`, `m = c^d mod n`. The public exponent e is small (65537), while d is as long as n (2048 bits), so **the private operation is the bottleneck**.

### 2.2 Montgomery multiplication

In the Montgomery domain, `MontMul(a,b) = a·b·R⁻¹ mod n` with `R = 2^(64N)`. CIOS/SOS implementations:

```
for i in 0..N-1:
    T += a[i] * b
    m = T[0] * n0'          // n0' = -n^-1 mod 2^64
    T = (T + m * n) / 2^64
```

Every step is 64-bit limb multiply-add, accumulated with `unsigned __int128`.

### 2.3 Square-and-multiply and the window method

Bit-by-bit: `acc = acc²`, then `acc *= base` if the exponent bit is 1. For a 2048-bit d: about 2048 squarings and 1024 multiplications.

**4-bit window**: precompute `base^0..base^15` (15 multiplications), then each 4-bit group needs four squarings and one multiplication; for a 1024-bit exponent the multiplications drop from about 512 to about 256.

### 2.4 CRT

With `n = p·q`, `dp = d mod (p−1)`, `dq = d mod (q−1)`, `qinv = q⁻¹ mod p`:

```
mp = c^dp mod p
mq = c^dq mod q
h  = qinv · (mp - mq) mod p
m  = mq + q · h          (mod n)
```

The exponentiation drops from 2048 to 1024 bits: half the limbs, about **1/4** of the work.

## 3. Environment

- Windows 11; GCC 14.2 (MSYS2 UCRT64), `-O3 -pthread`
- OpenSSL 3.4.1 (`BN_mod_exp` as ground truth and reference)
- a generated 2048-bit key with p, q, dp, dq, qinv

## 4. Original implementation and bottlenecks

`src/rsa2048.c` (MSVC):

- 32-limb CIOS Montgomery multiplication;
- the private operation uses the full 2048-bit d, bit by bit (decryption also implements a Montgomery ladder, still 2048 bits);
- single-threaded, no CRT, no window;
- `R² mod n` is precomputed once with 4096 shift-subtract steps, which is acceptable.

The bottleneck is clear: **d is twice as long as p and q**, so every multiplication has twice the limbs and the total work is about 4×; every set bit costs an extra multiplication.

## 5. Optimised implementation

`src/rsa_mont.cpp` uses templates for `bn<16>` and `bn<32>`:

1. **CRT**: `c mod p` and `c mod q` by binary long division (2048 shift-subtract steps, negligible against the exponentiation), then two 1024-bit windowed exponentiations;
2. **4-bit window**: `table[0..15]`, starting from the highest non-zero nibble, four squarings + one multiplication per group;
3. **parallelism**: `std::thread` computes `mp` and `mq` simultaneously, joined before combination;
4. the combination performs `qinv·(mp−mq) mod p` with one Montgomery multiplication;
5. **5-bit sliding window**: precompute the odd powers `m^1,m^3,…,m^31` and process the longest 5-bit window, cutting multiplications by about another 10% versus the 4-bit fixed window;
6. **dedicated squaring (tried and not enabled)**: symmetric squaring was implemented, but per-term carry propagation makes it slower than squaring via multiplication; the code is kept and tested but not used in the benchmark.

Key code:

```cpp
std::thread t1([&]{ crt_half(cp, k.dp, k.p, k.n0p, k.RRp, mp); });
crt_half(cq, k.dq, k.q, k.n0q, k.RRq, mq);
t1.join();
return crt_combine(k, mp, mq);
```

## 6. Results

![Overview](../docs/images/overview.png)

| Path | Time (ms/op) | vs baseline |
|---|---:|---:|
| baseline (2048-bit d, bit-by-bit) | 3.50 | 1× |
| CRT + 4-bit window, serial | 0.92 | 3.80× |
| CRT + 4-bit window + two threads | 0.71 | 4.93× |
| CRT + 5-bit sliding window, serial | 0.88 | 3.98× |
| CRT + 5-bit sliding window + two threads | 0.68 | **5.15×** |
| OpenSSL `BN_mod_exp` (no CRT) | 1.46 | 2.40× |
| provider plain modexp | 3.55 | — |
| provider CRT | 0.84 | — |

Analysis:

1. CRT is the main gain (about 3.7–3.8×), consistent with halving the limbs and quartering the work;
2. the 4-bit window saves another ~20% of multiplications on top of CRT;
3. two threads overlap the p and q branches: 0.92 → 0.71 ms (about 1.30×); combination, memory and thread startup costs prevent a 2× return;
4. the 5-bit sliding window saves another ~4–6% (serial 0.92→0.88, parallel 0.71→0.68);
5. plain modexp (no CRT) is slower than OpenSSL `BN_mod_exp` (3.50 vs 1.46 ms) because OpenSSL uses assembly and finer windows, but the CRT version (0.80 ms) wins for the real private-key operation;
6. dedicated squaring halves the multiplications but per-term carry propagation costs more (0.96 ms, slower than 0.90 ms when squaring via multiplication), so it is not enabled — a real squaring optimisation needs Comba/assembly;
7. this machine (i5-12500H) has ADX/BMI2 but **no AVX-512 IFMA**, so the IFMA route does not apply; an ADX assembly rewrite is left as future work.

### 6.1 Comparison with OpenSSL RSA-2048

| Implementation | ms/op | vs OpenSSL |
|---|---:|---:|
| OpenSSL RSA-2048 (EVP_PKEY, no padding) | 0.445 | 1× |
| our baseline | 3.50 | 7.9× slower |
| our CRT + sliding window + two threads | 0.68 | 1.53× slower |
| our provider CRT | 0.84 | 1.89× slower |

`openssl speed rsa2048` cross-check: 6512 private signs / 3.02 s ≈ 0.464 ms/op, consistent with the table. OpenSSL's RSA uses CRT plus hand-written assembly (ADX/BMI2); after CRT, windowing and parallelism the gap shrinks from 7.9× to about 1.5×. The remainder comes from assembly-level big-number multiplication and finer windows/precomputation.

## 7. On parallelisation

- **one exponentiation cannot be parallelised internally**: each square-and-multiply step depends on the previous one, so the squaring chain is strictly serial;
- **CRT is the natural parallel point**: p and q are independent; two threads give about 1.3× here;
- **batch scenarios**: many messages/operations run in parallel, which is throughput parallelism, not latency;
- **within a multiplication**: the CIOS carry chain limits limb-level parallelism; thread-level splitting usually costs more in synchronisation than it gains;
- correct statement: **exponentiation is serial; what is parallelised is multiple exponentiations** — CRT splits one private-key operation into two.

## 8. Verification results

| Item | Result |
|---|---|
| baseline / CRT / CRT+threads | identical results |
| Provider plain modexp vs OpenSSL `BN_mod_exp` | byte-for-byte identical |
| Provider CRT decryption | recovers the plaintext |

## 9. Conclusions

1. The original bottleneck is "2048-bit d directly + no CRT + no window";
2. CRT + window + two threads reduce the private operation from 3.50 ms to 0.68 ms, about **5.15×**, shrinking the gap to OpenSSL RSA-2048 (0.445 ms) from 7.9× to about 1.5×;
3. exponentiation itself is serial; the parallelisable part is the two CRT exponentiations or multiple messages;
4. the provider exposes the modexp primitive through KDF; plain mode matches OpenSSL BN and CRT mode runs at 0.84 ms/op.

## 10. Source, data and scripts

| Content | Location |
|---|---|
| Original implementation (MSVC) | [`../src/rsa2048.c`](../src/rsa2048.c) |
| Optimised implementation | [`../src/rsa_mont.cpp`](../src/rsa_mont.cpp) |
| Provider | [`../provider/`](../provider/README.en.md) |
| Data | [`../data/results.csv`](../data/results.csv) |
| Plotting script | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Charts | [`../docs/images/`](../docs/images/) |
| Build and verify | [`../build.ps1`](../build.ps1), [`../verify.ps1`](../verify.ps1) |
