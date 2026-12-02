# Experiment 3 AES-128-ECB: Provider wrapper

[简体中文](README.md) | **English**

The bit-sliced AES-128-ECB of experiment 3 is packaged as an OpenSSL 3 Provider under the algorithm name **`AES-128-ECB-BIT`**, usable from `openssl enc` and the EVP API.

| File | Purpose |
|---|---|
| `prov_ecb_common.hpp` | ECB layer: block buffering, PKCS#7 padding, parameter reporting |
| `prov_aes_bit.cpp` | wrapper unit reusing `LargeFileAESEncryptor` from `../src/` |
| `build.ps1` | builds the DLL and test programs |
| `selftest.c` | 38 byte-for-byte comparisons against OpenSSL `AES-128-ECB` |
| `aes_tool.c` | encrypts a file with a named algorithm |
| `test_files.ps1` | file-level MD5 verification |
| `bench_aes.c` / `run_bench.ps1` | homogeneous throughput benchmark (random data) |

## Build and verify

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

Results:

- `selftest.exe`: **38 checks, all passed** (lengths 0–65536, padding on/off, one-shot / 3-byte / 7-byte chunking);
- `test_files.ps1`: 1 KB / 100 KB / 1 MB / 3 MB+7 B, **identical to OpenSSL** and decrypts correctly.

## Throughput

`openssl speed` has a compatibility issue when reading `keylen` from a non-native Provider (it builds the parameter as `size_t` but reads it with `get_int`, producing `keylen=-1`), so the self-written variant is measured by `bench_aes` in-process, using exactly the same EVP sequence as OpenSSL's default implementation; the buffer is filled with random bytes (the branch pattern of the slicing loop is highly predictable for regular data and would inflate the number).

| Algorithm | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| AES-128-ECB-BIT | 15.1 | 15.4 | 15.2 |
| OpenSSL AES-128-ECB (AES-NI) | 9804 | 13045 | 12082 |

MB/s. Bit-slicing gives about 15 MB/s, consistent with the 16 MB/s file-level measurement; OpenSSL uses AES-NI, a dedicated instruction path, so the magnitude differs.

## Limitations

- Encryption only (the bit-sliced implementation provides encryption only);
- ECB has no IV (`ivlen = 0`);
- the wrapper buffers 16-byte blocks, so `EVP_EncryptUpdate` may be called with arbitrary chunk sizes.
