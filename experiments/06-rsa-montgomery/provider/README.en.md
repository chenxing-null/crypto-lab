# Experiment 6 modular exponentiation: Provider wrapper

[简体中文](README.md) | **English**

RSA is an asymmetric primitive; exposing it through an OpenSSL provider requires keymgmt + asym_cipher (key objects, encoders, etc.). To call and benchmark it through EVP like the earlier experiments, the underlying **Montgomery modular exponentiation** is exposed through the **KDF interface**, algorithm name **`MONT-MODEXP`**.

| Parameter | Type | Meaning |
|---|---|---|
| `mod` | octet string | modulus N (big-endian, ≤ 2048 bit) |
| `base` | octet string | base (big-endian) |
| `exp` | octet string | exponent (big-endian, required in plain mode) |
| `p`, `q`, `dp`, `dq`, `qinv` | octet string | optional; when all five are present, CRT mode is used |

`EVP_KDF_derive` outputs `base^exp mod N` (big-endian, length = output buffer length); in CRT mode `base` is the ciphertext and the output is the plaintext.

## Files

| File | Purpose |
|---|---|
| `modexp_prov.cpp` | provider implementation (reuses the template math in `../src/rsa_mont.cpp`) |
| `modexp_check.c` | comparison with OpenSSL `BN_mod_exp` + benchmark |
| `build.ps1` | builds the DLL and the checker |

## Build and verify

```powershell
cd provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\modexp_check.exe
```

Results:

- plain modexp: **byte-for-byte identical** to `BN_mod_exp`;
- CRT mode: decrypts back to the plaintext;
- benchmark (average of 20):

| Path | ms/op |
|---|---:|
| OpenSSL `BN_mod_exp` (no CRT) | 1.45 |
| provider plain modexp | 3.63 |
| provider CRT | **0.83** |

Plain modexp is slower than OpenSSL BN (which uses assembly and finer windows); CRT mode is faster for the real private-key operation.

## Notes

- encryption direction only (modular exponentiation);
- requires 64-bit multiply-add (`unsigned __int128`);
- KDF is only a carrier interface; it does not mean modexp is a KDF cryptographically.
