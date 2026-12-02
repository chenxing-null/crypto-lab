# Experiment 2 DES-CBC: Provider adapter layer with a legacy-provider reference

[简体中文](README.md) | **English**

The four self-written implementations of experiment 2 are packaged as an OpenSSL 3 Provider, with `DES-CBC` from the **legacy provider** as the reference (OpenSSL 3's default provider no longer ships DES).

| Algorithm name | Provider (DLL) | Source | Notes |
|---|---|---|---|
| `DES-CBC-SW` | `des_sw.dll` | `../src/DES-CBC.cpp` | baseline lookup table |
| `DES-CBC-T` | `des_t.dll` | `../src/DES-T.cpp` | T-table |
| `DES-CBC-TPRO` | `des_tpro.dll` | `../src/DES-T-Pro.cpp` | T-table pro |
| `DES-CBC-FINAL` | `des_final.dll` | `../src/DES-CBC-Final.cpp` | SP-table final version |
| `DES-CBC` | built-in **legacy** | OpenSSL reference | `-provider legacy` |

The wrapper only reuses each class's `encryptBlock`; CBC chaining and PKCS#7 padding are implemented in [`prov_des_common.hpp`](prov_des_common.hpp). The original implementations initialise their lookup tables in `main()`, so the provider performs that initialisation once through an `IMPL_INIT()` hook.

## Files

| File | Purpose |
|---|---|
| `prov_des_common.hpp` | Provider layer: CBC chaining, padding, parameter reporting |
| `prov_sw.cpp` / `prov_t.cpp` / `prov_tpro.cpp` / `prov_final.cpp` | one wrapper unit per variant |
| `build.ps1` | builds the four DLLs and three test programs |
| `selftest.c` | 168 byte-for-byte comparisons against legacy DES-CBC |
| `des_tool.c` | encrypts a file with a named algorithm |
| `test_files.ps1` | file-level MD5 verification |
| `bench_des.c` | homogeneous throughput benchmark (4 variants + legacy) |
| `run_bench.ps1` | runs the benchmark and saves the result |

## Build and verify

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

> `build.ps1` copies the system `legacy.dll` into this directory: `OPENSSL_MODULES` accepts a single search path and both the self-written DLLs and `legacy.dll` must be visible.

Current results:

- `selftest.exe`: **168 checks, all passed**;
- `test_files.ps1`: 4 variants × 4 file sizes, **all identical to OpenSSL**.

## Throughput benchmark

`openssl speed` has a compatibility issue when reading `keylen` from a non-native Provider (it builds the parameter as `size_t` but reads it with `get_int`), so the self-written variants are measured with `bench_des`, which uses exactly the same EVP call sequence as the legacy reference.

Local machine (2 s per case, encryption only, padding off, MB/s):

| Algorithm | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| DES-CBC-SW | 3.67 | 3.33 | 3.14 |
| DES-CBC-T | 61.5 | 60.0 | 58.7 |
| DES-CBC-TPRO | 62.6 | 64.3 | 61.9 |
| DES-CBC-FINAL | 58.8 | 59.0 | 62.2 |
| legacy DES-CBC | 78.9 | 82.2 | 77.3 |

## Limitations

- Encryption only (the original classes expose `encryptBlock` only);
- file-level decryption checks use `openssl enc` (legacy) as the reference;
- for 1 KB buffers the T-table advantage remains, but absolute numbers are lower than for large buffers due to call and initialisation overhead.
