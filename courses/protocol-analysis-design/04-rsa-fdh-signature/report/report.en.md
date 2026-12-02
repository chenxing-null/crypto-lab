# Experiment 4: RSA-FDH Signatures with OpenSSL

> [简体中文](report.md) | **English**
>
> This experiment implements and verifies RSA signatures from the command line, in C++, in Python,
> over sockets, and adds a blind-signature voting demo.
> All run screenshots come from actual runs; the process screenshots are in the appendix.

## 1. Goals

1. get familiar with the OpenSSL RSA signing APIs and command-line tools;
2. implement signing, verification and tamper detection in C++;
3. understand why we hash before signing, and what padding (PKCS#1 v1.5 / PSS) does;
4. simulate the signer/verifier interaction over sockets;
5. implement a blind-signature voting demo and see how signatures support privacy.

## 2. Environment

- OS: Windows 11; WSL Ubuntu
- Compilers: MSYS2 UCRT64 `g++`; WSL `g++`
- Crypto library: OpenSSL 3.4.1 (Windows), OpenSSL 3.x (WSL)
- Python: 3.12 + `pycryptodome`
- Scripting: PowerShell 5.1 (`build.ps1` / `verify.ps1`), Bash (socket)

## 3. Background

### 3.1 The RSA trapdoor permutation

RSA is a trapdoor permutation: the public key `(n, e)` is available to everyone, and only the signer knows `d`.

```text
sign:   sigma = m^d mod n
verify: sigma^e mod n == m
```

Anyone can verify, but only the holder of `d` can produce a valid signature.

### 3.2 Hashing and FDH

Signing raw `m` directly has two problems: `m` must be smaller than `n`, and RSA is multiplicative —
`(m1·m2)^d = m1^d · m2^d`, so an attacker can combine two valid signatures into a third.

So hash first: `h = H(m)`, then sign `h`. **FDH (Full Domain Hash)** aims to let the hash output cover all of
`Z_n`, so that the signature looks like a random permutation; real standards (PKCS#1 v1.5, PSS) approximate this
with fixed encodings/padding.

### 3.3 Why short data cannot simply be signed

OpenSSL's `pkeyutl -sign` must know whether the input is a message or a digest:

- with `-pkeyopt digest:sha256`, the input is treated as a digest and OpenSSL adds the DigestInfo and PKCS#1 padding;
- without it, the input is treated as raw data, and you must keep it within the padding budget (`k - 11` bytes).

Dropping arbitrary short data in gives either the wrong semantics or a signature over raw bytes instead of over the
message — neither is standard RSA-FDH. **Length checks and padding are part of the signature semantics, not a nuisance.**

### 3.4 PKCS#1 v1.5 vs PSS

| Encoding | Property |
|---|---|
| PKCS#1 v1.5 | `00 01 FF...FF 00 DigestInfo(H(m))`, deterministic, widely compatible |
| PSS | randomised salt, provably secure in the random-oracle model |

`dgst -sign` and `pkeyutl -sign` default to v1.5; PSS requires `-pkeyopt rsa_padding_mode:pss`.
This experiment uses v1.5.

## 4. Command-line flow

![CLI sign and verify](../docs/images/runs/run-01-cli.png)

```bash
openssl genrsa -out rsa_private.pem 2048
openssl rsa -in rsa_private.pem -pubout -out rsa_public.pem
openssl dgst -sha256 -binary -out flag_hash.bin flag.txt
openssl pkeyutl -sign   -in flag_hash.bin -out signature.bin -inkey rsa_private.pem -pkeyopt digest:sha256
openssl pkeyutl -verify -in flag_hash.bin -sigfile signature.bin -inkey rsa_public.pem -pubin -pkeyopt digest:sha256
```

The last command prints `Signature Verified Successfully`; the signature is 256 bytes for a 2048-bit modulus.

## 5. C++ implementation

![C++ run](../docs/images/runs/run-02-cpp.png)

Flow: generate a 2048-bit key → compute SHA-256 → `EVP_DigestSign` → `EVP_DigestVerify` → tamper detection.

One correction worth stating: the original code computed `message_hash` and then passed it to `EVP_DigestSign`,
which hashes it again — effectively signing `SHA256(SHA256(m))`. It is self-consistent but does not match the
standard "SHA-256 signature over the message". The version in this repository passes the message directly to
`EVP_DigestSign`, so OpenSSL applies SHA-256 once and the semantics match the command line.

Key APIs:

```cpp
EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey);
EVP_DigestSign(ctx, sig, &siglen, message, msglen);
EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pkey);
EVP_DigestVerify(ctx, sig, siglen, message, msglen);
```

## 6. Python implementation

![Python run](../docs/images/runs/run-03-python.png)

The Python version uses `pycryptodome` to generate primes and does textbook RSA directly:

```python
m = int(hashlib.sha256(message).hexdigest(), 16)
s = pow(m, d, n)
assert pow(s, e, n) == m
```

It shows the mathematics; without padding it **must not be used in production**.

## 7. Socket signing and verification

![Socket verification](../docs/images/runs/run-04-socket.png)

- the signer (server) generates a key pair and sends the public key to the verifier;
- it signs a fixed message and sends `(message, signature)`;
- the verifier checks the signature with the public key, and demonstrates that tampering is detected.

This code does not use TLS; it transfers data over plain TCP so that the full chain
“public-key distribution → signing → verification” is visible.

## 8. Blind signatures and anonymous voting

A blind signature lets the signer sign a message **without seeing it**; the user unblinds and obtains a valid
signature. For RSA:

```text
user:     pick r, compute m' = m * r^e mod n, send m' to the signer
signer:   s' = (m')^d mod n, return s'
user:     s = s' * r^{-1} mod n
verify:   s^e mod n == m
```

![Blind signature run](../docs/images/runs/run-05-blind.png)

In anonymous voting, the administrator checks eligibility and signs the blinded ballot without seeing its content;
the voter unblinds and casts `(ballot, signature)`. Anyone can verify the signature, but it cannot be linked back
to the voter.

Note: this is **textbook RSA** (no padding, no standard hash-to-group mapping) for teaching only; real systems
should use a standardised blind-signature scheme.

## 9. Conclusions

- signature security comes from hashing, the trapdoor permutation and padding together;
- OpenSSL hides padding inside `EVP_DigestSign`, but the meaning of the `digest:` option still matters —
  otherwise it is easy to end up signing the hash of a hash;
- the socket experiment shows that a signature is just bytes; public-key distribution, message binding and
  verification policy decide whether the system is trustworthy;
- blind signatures show that authentication and privacy can coexist.

## Appendix: process screenshots

Terminal screenshots from the experiment (figures 1–10).

![Process screenshot 1](../docs/images/original/fig01.png)

![Process screenshot 2](../docs/images/original/fig02.png)

![Process screenshot 3](../docs/images/original/fig03.png)

![Process screenshot 4](../docs/images/original/fig04.png)

![Process screenshot 5](../docs/images/original/fig05.png)

![Process screenshot 6](../docs/images/original/fig06.jpg)

![Process screenshot 7](../docs/images/original/fig07.png)

![Process screenshot 8](../docs/images/original/fig08.png)

![Process screenshot 9](../docs/images/original/fig09.png)

![Process screenshot 10](../docs/images/original/fig10.png)
