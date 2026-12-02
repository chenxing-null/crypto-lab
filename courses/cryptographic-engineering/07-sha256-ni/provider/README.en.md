# Experiment 7 SHA-256: Provider wrapper

[简体中文](README.md) | **English**

The software and SHA-NI SHA-256 implementations of experiment 7 are packaged as OpenSSL 3 digest providers, callable from EVP and `openssl dgst`.

| Algorithm | DLL | Source |
|---|---|---|
| `SHA256-SW` | `sha_sw_prov.dll` | `../src/sha256/sha256.c` |
| `SHA256-NI` | `sha_ni_prov.dll` | `../src/shani/sha256.c` |

Parameters: block size 64, digest size 32; both share the same `SHA256_Init/Update/Final` API.

## Files

| File | Purpose |
|---|---|
| `prov_sha256.hpp` | shared wrapper (digest method table, parameters) |
| `prov_sw.cpp` / `prov_ni.cpp` | the two wrapper units |
| `build.ps1` | builds the DLLs and tools |
| `selftest.c` | 100 byte-for-byte checks against OpenSSL `SHA2-256` |
| `digest_tool.c` | file digest with a named algorithm |
| `bench_sha.c` | homogeneous throughput benchmark |

## Build and verify

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\bench_sha.exe 2
```

- `selftest.exe`: **100 checks, all passed**;
- file level: 2 implementations × 4 sizes, **8/8 identical to OpenSSL**.

## Throughput (random data)

| Algorithm | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| SHA256-SW | 328.7 | 292.5 | 249.3 |
| SHA256-NI | 1638.3 | 1892.5 | 1934.2 |
| OpenSSL SHA2-256 | 1633.0 | 1953.7 | 1920.6 |

MB/s. SHA-NI matches OpenSSL's built-in implementation.
