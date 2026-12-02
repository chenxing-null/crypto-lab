# Experiment 3: DH / ECDH Key Agreement with OpenSSL

> [简体中文](report.md) | **English**
>
> This experiment implements and verifies DH / ECDH from the command line, in C++, in another language, over
> sockets, and finally inside a TLS 1.3 session. All run screenshots come from actual runs; the process
> screenshots are in the appendix.

## 1. Goals

1. get familiar with the OpenSSL DH / ECDH interfaces and every step of key agreement;
2. implement DH and ECDH in C++ and verify that both sides obtain the same shared secret;
3. implement the same flow in Rust with `p256` and compare the ecosystems;
4. put key agreement into real network interaction: sockets and a TLS 1.3 session;
5. record the porting issues of a recent OpenSSL under Windows / Visual Studio 2022.

## 2. Environment

- OS: Windows 11; WSL Ubuntu (Linux side)
- Compilers: MSYS2 UCRT64 `g++` (Windows); WSL `g++`
- Crypto library: OpenSSL 3.4.1 (Windows), OpenSSL 3.x (WSL)
- Rust: `cargo` + the `p256` crate
- Scripting: PowerShell 5.1 (`build.ps1` / `verify.ps1`), Bash (sockets/TLS)

## 3. Background

### 3.1 Diffie-Hellman

Both sides agree on a public prime `p` and generator `g`:

```text
Alice picks a, sends A = g^a mod p
Bob   picks b, sends B = g^b mod p
Alice computes K = B^a mod p
Bob   computes K = A^b mod p
```

Since `(g^b)^a = (g^a)^b = g^(ab)`, both obtain the same `K`.
The attacker sees only `p, g, A, B`; recovering `K` requires solving the **computational Diffie-Hellman problem**.

### 3.2 ECDH

Replace the multiplicative group by an elliptic-curve group (curve `prime256v1`, i.e. secp256r1) with base point `G`:

```text
Alice: private a, public A = a·G
Bob:   private b, public B = b·G
shared point: a·B = b·A = (ab)·G
```

The x-coordinate (or its hash) becomes the session key. For the same security level, ECC keys and operations are
far smaller than RSA/DH — the direct reason ECDH dominates in TLS.

### 3.3 Security assumptions

- DH relies on the discrete logarithm / CDH problem over finite fields;
- ECDH relies on the discrete logarithm / CDH problem over elliptic curves;
- neither provides **authentication**: an attacker can substitute public keys and mount a MITM (experiment 2);
  TLS adds certificates to fix that.

## 4. Command-line demo

### 4.1 DH

```bash
openssl dhparam -out dhparams.pem 2048
openssl genpkey -paramfile dhparams.pem -out alice_priv.pem
openssl pkey -in alice_priv.pem -pubout -out alice_pub.pem
openssl pkeyutl -derive -inkey alice_priv.pem -peerkey bob_pub.pem -out alice_secret.bin
sha256sum alice_secret.bin bob_secret.bin
```

The two derived files have the same SHA-256, so the agreement succeeded.

### 4.2 ECDH

```bash
openssl ecparam -name prime256v1 -genkey -out alice_ec_priv.pem
openssl ec -in alice_ec_priv.pem -pubout -out alice_ec_pub.pem
openssl pkeyutl -derive -inkey alice_ec_priv.pem -peerkey bob_ec_pub.pem -out alice_ec_secret.bin
```

The same SHA-256 comparison applies.

## 5. C++ implementation

### 5.1 DH.cpp

```cpp
// 1. load public parameters (DH_get_2048_256 or a PEM file)
// 2. both sides generate DH key pairs
// 3. DH_compute_key derives the shared secret
// 4. compare the two secrets
```

![DH run](../docs/images/runs/run-01-dh.png)

Both secrets are 256 bytes and `Shared secrets match` is printed.

### 5.2 ECDH.cpp

```cpp
// 1. EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)
// 2. generate a key pair, export the public point
// 3. ECDH_compute_key computes the shared secret
// 4. compare both sides
```

![ECDH run](../docs/images/runs/run-02-ecdh.png)

### 5.3 OpenSSL 1.x vs 3.x APIs

OpenSSL 3.0 marks `DH_*` and `EC_KEY_*` as deprecated and recommends `EVP_PKEY_*`:

| Old API | New API |
|---|---|
| `DH_generate_key` | `EVP_PKEY_keygen` |
| `DH_compute_key` | `EVP_PKEY_derive` |
| `EC_KEY_new_by_curve_name` | `EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)` |
| `ECDH_compute_key` | `EVP_PKEY_derive` |

The old APIs still work on 3.x; they only produce deprecation warnings, which `-Wno-deprecated-declarations`
silences.

## 6. Other languages

Rust's `p256` provides complete curve arithmetic:

```rust
let alice_secret = EphemeralSecret::random(&mut OsRng);
let bob_secret   = EphemeralSecret::random(&mut OsRng);
let alice_public = PublicKey::from(&alice_secret);
let bob_public   = PublicKey::from(&bob_secret);
let alice_shared = alice_secret.diffie_hellman(&bob_public);
let bob_shared   = bob_secret.diffie_hellman(&alice_public);
```

![Rust p256 run](../docs/images/runs/run-03-rust.png)

The course experiment also tried Java and Go (screenshots in the appendix); the repository keeps the reproducible
Rust version.

## 7. Porting to Windows / Visual Studio 2022

Two problems showed up:

1. **Library path**: OpenSSL 3.x places `libssl.lib` and `libcrypto.lib` under
   `OpenSSL-Win64\lib\VC\x64\MTd` (split by build mode); pointing only at `OpenSSL-Win64\lib` does not link;
2. **Deprecated APIs**: VS2022 treats deprecation warnings as errors by default, so `DH_*`/`EC_KEY_*` must be
   replaced by `EVP_PKEY_*` or the warning disabled.

With MSYS2 `g++`, the same code compiles and runs by adding `-Wno-deprecated-declarations`; the Windows-side
verification in this repository uses exactly that path.

## 8. ECDH over sockets

![Socket ECDH flow](../docs/images/dh-flow.png)

Alice listens on port 8080 as the server; Bob connects as the client. Both generate ECDH key pairs, exchange
public points, derive and print the shared secret. Bob's output:

![Socket ECDH run](../docs/images/runs/run-04-socket.png)

Alice and Bob print the same shared secret (e.g. `d1e036a4...` on this machine), so the network transport does
not break the agreement.

Implementation notes:

- public points are serialised with `EC_POINT_point2oct`;
- server: `socket → bind → listen → accept`; client: `socket → connect`;
- messages use a fixed-size header plus payload to avoid TCP stream reassembly issues.

## 9. TLS 1.3 session

![TLS 1.3 flow](../docs/images/tls-flow.png)

Steps:

1. `generate_certs.sh` creates self-signed certificates for Alice and Bob with `openssl ecparam` + `openssl req -x509`;
2. the server creates an `SSL_CTX` with `TLS_server_method()` and loads its certificate and key;
3. the client connects and completes the handshake; both sides then exchange messages with `SSL_read`/`SSL_write`;
4. the record layer encrypts everything (AEAD); the terminal only shows plaintext.

Negotiated parameters:

![TLS 1.3 run](../docs/images/runs/run-05-tls.png)

```text
Protocol: TLSv1.3
Cipher suite: TLS_AES_256_GCM_SHA384
Key exchange: ECDHE
Authentication: ECDSA
```

One detail worth stating: `SSL_CTX_set_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256")` only affects TLS 1.2 and
below; TLS 1.3 suites are configured with `SSL_CTX_set_ciphersuites`, so the session actually negotiated
`TLS_AES_256_GCM_SHA384`. The “AES-128-GCM” printed by the program is an application-level label, not the
negotiated suite — the two must not be conflated.

## 10. Conclusions

- the mathematical core of DH/ECDH is one step: each side performs one exponentiation / point multiplication and
  both end up with the same shared value;
- the old OpenSSL APIs still work, but new code should use `EVP_PKEY_*`; otherwise Windows/VS2022 builds are
  blocked by deprecation warnings;
- key agreement alone provides no authentication: it must be combined with certificates (TLS) or pre-shared keys,
  otherwise it is the MITM scenario of experiment 2;
- the socket and TLS work shows that beyond protocol logic, serialisation, connection management and certificate
  distribution decide whether a system actually runs.

## Appendix: process screenshots

Terminal screenshots from the experiment (figures 1–24).

![Process screenshot 1](../docs/images/original/fig01.png)

![Process screenshot 2](../docs/images/original/fig02.png)

![Process screenshot 3](../docs/images/original/fig03.png)

![Process screenshot 4](../docs/images/original/fig04.png)

![Process screenshot 5](../docs/images/original/fig05.png)

![Process screenshot 6](../docs/images/original/fig06.png)

![Process screenshot 7](../docs/images/original/fig07.png)

![Process screenshot 8](../docs/images/original/fig08.png)

![Process screenshot 9](../docs/images/original/fig09.png)

![Process screenshot 10](../docs/images/original/fig10.png)

![Process screenshot 11](../docs/images/original/fig11.png)

![Process screenshot 12](../docs/images/original/fig12.png)

![Process screenshot 13](../docs/images/original/fig13.png)

![Process screenshot 14](../docs/images/original/fig14.png)

![Process screenshot 15](../docs/images/original/fig15.png)

![Process screenshot 16](../docs/images/original/fig16.png)

![Process screenshot 17](../docs/images/original/fig17.png)

![Process screenshot 18](../docs/images/original/fig18.png)

![Process screenshot 19](../docs/images/original/fig19.png)

![Process screenshot 20](../docs/images/original/fig20.png)

![Process screenshot 21](../docs/images/original/fig21.png)

![Process screenshot 22](../docs/images/original/fig22.png)

![Process screenshot 23](../docs/images/original/fig23.png)

![Process screenshot 24](../docs/images/original/fig24.png)
