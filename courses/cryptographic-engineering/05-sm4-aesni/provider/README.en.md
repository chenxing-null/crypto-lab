# Experiment 5 SM4: Provider wrapper

[简体中文](README.md) | **English**

The three SM4-ECB implementations of experiment 5 are packaged as OpenSSL 3 Providers, callable from EVP and `openssl enc`.

| Algorithm | DLL | Source | Notes |
|---|---|---|---|
| `SM4-ECB-REF` | `sm4_ref_prov.dll` | `../src/sm4.cpp` | table version (no padding) |
| `SM4-ECB-AESNI` | `sm4_aesni_prov.dll` | `../src/aesni-sm4.cpp` | AES-NI, 4 blocks |
| `SM4-ECB-FINAL` | `sm4_final_prov.dll` | `../src/finalfinal.cpp` | AES-NI, 8-block pipeline |
| `SM4-ECB` | built-in default | OpenSSL reference | byte-for-byte comparison |

The wrapper (`prov_sm4.hpp`) handles 16-byte block buffering, PKCS#7 padding and parameter reporting; each implementation supplies whole-block encryption through an `Impl` class with `blocks(out, in, n)`.

## Build and verify

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

- `selftest.exe`: **114 checks, all passed**;
- `test_files.ps1`: 3 algorithms × 4 sizes, **12/12 identical**.

## Throughput (random data, 1 s per case)

| Algorithm | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| SM4-ECB-REF | 119.6 | 122.4 | 121.4 |
| SM4-ECB-AESNI | 325.7 | 339.4 | 337.5 |
| SM4-ECB-FINAL | 461.4 | 505.5 | 501.9 |
| OpenSSL SM4-ECB | 166.0 | 165.9 | 165.5 |

MB/s. The final version is about 3× OpenSSL's generic implementation.

## Limitations

- encryption only;
- the CPU must support AES-NI and SSSE3.
