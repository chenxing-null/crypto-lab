# Experiment 8: mounting custom primitives in TLS 1.3

> [简体中文](report.md) | **English**
>
> Source, tests and data are in this directory; see [README.en.md](../README.en.md) for the overview.

## 1. Background

Lecture 08 starts from the inherent security gaps of TCP/IP and moves to TLS 1.3: the record layer fragments and applies AEAD, while the handshake negotiates the suite, authenticates certificates and derives keys. TLS 1.3 moves key exchange and authentication into extensions, leaving AEAD + HKDF hash in the suite.

The engineering question is: **given a better primitive, how do we use it in TLS without patching OpenSSL and without changing the standard suite name?** The answer is a Provider: register the custom implementation under the standard algorithm name and use property queries to make it win.

The business scenario is power-IoT meter data collection: an edge client (Bob) reports voltage/current, a gateway (Alice) receives and stores it. Threats include eavesdropping, tampered readings, forged terminals and replay, hence mTLS, an AEAD channel and an application whitelist.

## 2. This work

The original project already replaced AES-GCM with a provider and transferred files over TLS, but only on the server and with functional gaps. This work focuses on:

1. rewriting the AES-128-GCM provider: tag verification, counter management, PCLMUL GHASH;
2. making both TLS peers use the custom provider, and verifying handshake and transfer;
3. adding SHA-256, ACK and atomic storage to the upload protocol;
4. testing whether SHA-256 and RSA can enter TLS 1.3.

## 3. Provider injection

```c
OSSL_PROVIDER_add_builtin(NULL, "custom_gcm", custom_gcm_provider_init);
OSSL_PROVIDER_load(NULL, "custom_gcm");
OSSL_PROVIDER_load(NULL, "default");
EVP_set_default_properties(NULL, "?provider=custom_gcm");
```

At start-up the application prints the resolved provider:

```
[provider] AES-128-GCM <- custom_gcm
[custom-gcm] provider is in use
```

The suite is `TLS_AES_128_GCM_SHA256`; handshake, certificate verification and transfer all succeed.

## 4. AES-128-GCM implementation and optimisation

- **CTR**: eight blocks per iteration, AES-NI; explicit 64-bit counter and leftover keystream avoid counter reuse across partial updates;
- **GHASH**: replaced the 8-bit table with **PCLMUL**:
  - byte-swap each block;
  - three `pclmulqdq` for the 128×128 product, with Intel's two-phase reduction (`0xc2`);
  - precompute H²…H⁸ and process eight blocks per group, widening the dependency chain;
- **tag**: `final` compares with `CRYPTO_memcmp` and returns 0 on mismatch;
- **parameters**: DUPCTX, gettable/settable params, with OpenSSL 3.6's keylen/ivlen/taglen types handled.

## 5. Business path

- mTLS: a private CA issues server/client certificates, verified both ways;
- the upload header carries a 32-byte SHA-256;
- Alice hashes while receiving, writes a `.part` file, renames it on success and replies `'1'`, otherwise `'0'`;
- Bob archives only after the ACK;
- the IEC 104 simulator, database parser and front end follow the original project (`src/original/`).

## 6. Correctness

- NIST GCM test cases 1 and 2 pass;
- 12 random cases match OpenSSL byte for byte (ciphertext and tag), including 1/8/15-byte chunking and in-place decryption;
- tampered tags are rejected;
- TLS end to end passes with `SHA-256 verified`.

## 7. Performance and gap

| Item | Custom | OpenSSL | Ratio |
|---|---:|---:|---:|
| AES-128-GCM 16 KB | 1695 MB/s | 7219 MB/s | 0.23× |
| AES-128-GCM 1 MB | 1759 MB/s | 7344 MB/s | 0.24× |
| AES-128-GCM 8 MB | 1609 MB/s | 5942 MB/s | 0.27× |
| TLS 1.3 transfer, 32 MB | 428 MB/s | 546 MB/s | 0.78× |
| TLS handshake | 3.00 ms | 3.96 ms | close |

PCLMUL lifts GCM from about 0.9 GB/s to about 1.7 GB/s (≈1.9×) and TLS to about 0.78× of OpenSSL, but it still does not beat OpenSSL.

**Why the gap remains**:

1. this is a 128-bit PCLMUL C-intrinsics implementation; OpenSSL uses 256-bit **VAES + VPCLMULQDQ** assembly (supported by this CPU);
2. OpenSSL's GHASH aggregation and AES-CTR scheduling are tuned at assembly level, hard to match from C;
3. H-power tables and multi-block interleaving are not pushed to the limit here.

## 8. SHA-256 and RSA

**SHA-256**: the SHA-NI implementation passes the `abc` vector and matches OpenSSL; injecting it into TLS is constrained by OpenSSL 3.6's digest parameter/property handling, so the TLS transcript uses OpenSSL's built-in SHA-256 (already SHA-NI). The experiment-7 provider remains available.

**RSA**: TLS 1.3 CertificateVerify uses RSA-PSS and chain verification also uses RSA; replacing the exponentiation needs both `OSSL_OP_KEYMGMT` and `OSSL_OP_SIGNATURE`, otherwise chain verification fails. It is not replaced here.

## 9. Optimisation references

- Intel white paper *Carry-Less Multiplication and Its Usage for Computing the GCM Mode*: PCLMUL product and GHASH reduction;
- Linux kernel `arch/x86/crypto/ghash-clmulni-intel_asm.S`: direct source of the reduction used here;
- OpenSSL `ghash-x86_64.pl` / `aesni-gcm-x86_64.pl`: 8-block aggregation and VAES/VPCLMULQDQ scheduling;
- this CPU supports `vaes` and `vpclmulqdq`, but the 256-bit intrinsics are not used here.

## 10. Conclusions and future work

- the full TLS 1.3 + custom AEAD + integrity path works and is reproducible;
- PCLMUL gives about 1.9×, but performance is still below OpenSSL — the “better than OpenSSL” goal is **not** met;
- next: 256-bit VAES/VPCLMULQDQ, full SHA injection, RSA keymgmt/signature, asynchronous parsing and authorisation on the business side.

## 11. Reproduction

```bash
./build.sh
./verify.sh
```

Environment: WSL2 Ubuntu 24.04, GCC 13, OpenSSL 3.6.5. The original implementation and certificate script are under `src/original/`.
