# Experiment 8: injecting custom primitives into TLS 1.3

> [简体中文](report.md) | **English**
>
> Source, tests and data live in this directory; see [README.en.md](../README.en.md) for the overview.

## 1. Goal and scenario

Experiments 1–7 optimised AES, DES, SM4, RSA and SHA-256 in software. This experiment injects those primitives into TLS 1.3 through an OpenSSL 3 Provider and applies them to IEC 104 telemetry upload: Bob uploads periodically, Alice receives, verifies and stores the files, and a database parses them.

## 2. Original project and this work

The original project already injected a provider and transferred files over TLS, but only covered AES-GCM and had functional gaps. This work focuses on four items:

1. rewrite the AES-128-GCM provider: tag verification, counter management and provider parameters;
2. make both TLS 1.3 peers actually use the custom provider, and verify handshake plus transfer;
3. add SHA-256 integrity and an ACK to the upload protocol, writing to a temporary file and renaming atomically;
4. test whether SHA-256 and RSA can enter TLS 1.3, and state the conclusion and its limits.

## 3. AES-128-GCM provider

- **CTR**: eight blocks per iteration using AES-NI pipelining; an explicit 64-bit block counter and a leftover keystream keep partial-block updates from reusing a counter;
- **GHASH**: 16×256 128-bit table entries (64 KB), 16 lookups and XORs per block; on decryption the ciphertext is hashed before in-place decryption;
- **tag**: `final` compares with `CRYPTO_memcmp` and returns 0 on mismatch;
- **parameters**: DUPCTX, gettable/settable params, with keylen/ivlen/taglen returned using the types OpenSSL actually reads.

## 4. TLS 1.3 integration

Both peers register the builtin provider:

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

The TLS 1.3 suite is fixed to `TLS_AES_128_GCM_SHA256`; handshake, certificate verification and file transfer all succeed.

## 5. Correctness and performance

Correctness:

- NIST GCM test cases 1 and 2 pass;
- 12 random cases match OpenSSL byte for byte (ciphertext and tag), including 1/8/15-byte chunking and in-place decryption;
- tampered tags are rejected;
- TLS end to end: the file SHA-256 verifies and the stored file matches.

Performance (i5-12500H, OpenSSL 3.6.5):

| Item | Custom | OpenSSL |
|---|---:|---:|
| AES-128-GCM 16 KB | 404 MB/s | 6814 MB/s |
| AES-128-GCM 1 MB | 864 MB/s | 7754 MB/s |
| AES-128-GCM 8 MB | 884 MB/s | 6567 MB/s |
| TLS 1.3 transfer, 32 MB | 310 MB/s | 509 MB/s |
| TLS handshake | 3.65 ms | 3.00 ms |

**Analysis**: AES-CTR is not the bottleneck; GHASH performs 16 random lookups per 16-byte block across a 64 KB table, dominated by L2 latency. Reaching OpenSSL needs PCLMUL or a small 4-bit table with shifts, which was not completed. TLS throughput is about 0.61× OpenSSL, matching the GCM ratio.

## 6. Feasibility of SHA-256 and RSA

**SHA-256 (SHA-NI)**: the experiment-7 implementation passes the `abc` vector and matches OpenSSL. Integrating it into TLS requires DUPCTX and correct parameter types; after the attempt, OpenSSL 3.6's record layer still constrained parameter handling, so the TLS transcript uses OpenSSL's built-in SHA-256 (itself SHA-NI accelerated), while the experiment-7 provider remains available for application digests.

**RSA**: TLS 1.3 CertificateVerify uses RSA-PSS, and certificate-chain verification also uses RSA. Replacing the modular exponentiation requires a provider that implements both `OSSL_OP_KEYMGMT` (import n/e/d, export, key check) and `OSSL_OP_SIGNATURE` (RSA-PSS, RSA-PKCS1); a partial provider breaks chain verification. That is orthogonal to record-layer AEAD replacement and is left as a boundary conclusion.

## 7. Business-path improvements

- the upload header carries a 32-byte SHA-256;
- Alice hashes while receiving, writes to a `.part` file, renames it on success and replies `'1'`, otherwise replies `'0'` and removes the temporary file;
- Bob archives a file only after the ACK, avoiding silent loss when the server fails;
- the IEC 104 simulator, database parser and front end follow the original project (`src/original/`) and are unchanged here.

## 8. Remaining work

1. PCLMUL GHASH (expected GB/s scale);
2. full SHA-256 provider integration into TLS;
3. RSA keymgmt + signature provider;
4. business side: asynchronous parse queue, idempotent database, authorisation and front end.

## 9. Reproduction

```bash
./build.sh
./verify.sh
```

Environment: WSL2 Ubuntu 24.04, GCC 13, OpenSSL 3.6.5. The original implementation and certificate script are under `src/original/`.
