# Experiment 4 CPU variants: Provider wrapper

[简体中文](README.md) | **English**

The two CPU AES-128-ECB implementations are packaged as OpenSSL 3 Providers, callable from EVP and `openssl enc`.

| Algorithm | DLL | Source |
|---|---|---|
| `AES-128-ECB-CPU` | `aes_cpu_prov.dll` | `../src/cpu/aes_cpu.cpp` |
| `AES-128-ECB-TCPU` | `aes_tcpu_prov.dll` | `../src/cpu/aes_t_cpu.cpp` |

The wrapper (`prov_ecb_cpu.hpp`) handles block buffering, PKCS#7 padding and parameter reporting; the `IMPL_ENCRYPT` macro calls each implementation's in-place encryption. The baseline's `aes128_encrypt_block` expects an **expanded 176-byte round-key schedule**, so the wrapper runs `aes_key_expansion` first; the T-table version calls `initT_tables()` once.

## Build and verify

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

- `selftest.exe`: **76 checks, all passed**;
- `test_files.ps1`: 1 KB / 100 KB / 1 MB / 3 MB+7 B, **8/8 identical**.

## Throughput (random data)

| Algorithm | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| AES-128-ECB-CPU | 113.0 | 113.1 | 113.0 |
| AES-128-ECB-TCPU | 65.8 | 435.4 | 426.1 |
| OpenSSL AES-128-ECB (AES-NI) | 10088 | 13370 | 11860 |

MB/s. The T-table version is slower for small inputs (table setup on first use) and about 3.8× the baseline for large files.

> The original T-CPU implementation prints progress from inside the function (original program behaviour); it also prints when called through the provider. This is expected.

## Limitations

- encryption only;
- the GPU variants cannot be exposed through a provider (they need a CUDA context).
