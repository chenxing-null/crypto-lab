# AES-128-CTR as an OpenSSL 3 Provider

[简体中文](README.md) | **English**

The four self-written implementations of experiment 1 are wrapped, **without touching the algorithm code**, into an OpenSSL 3 Provider so that the standard `openssl speed` command can benchmark them with a uniform methodology.

| Algorithm name | Provider (DLL) | Wrapped source | Reuse mode |
|---|---|---|---|
| `AES-128-CTR-SW` | `aesctr_sw.dll` | `../src/AES-128-CTR.cpp` | stateful (counter advanced inside) |
| `AES-128-CTR-NI` | `aesctr_ni.dll` | `../src/AESNI.cpp` | stateful |
| `AES-128-CTR-OMP` | `aesctr_omp.dll` | `../src/OpenMP.cpp` | stateless: the wrapper tracks the counter and rebuilds the object |
| `AES-128-CTR-NIOMP` | `aesctr_niomp.dll` | `../src/AESNI-OpenMp.cpp` | stateful |
| `AES-128-CTR` | built-in `default` | OpenSSL reference | — |

## Files

| File | Purpose |
|---|---|
| `prov_common.hpp` | provider layer: streaming `update`, parameter reporting, algorithm table |
| `prov_sw.cpp` / `prov_ni.cpp` / `prov_omp.cpp` / `prov_niomp.cpp` | one wrapper unit per variant, each `#include`s the original source |
| `build.ps1` | builds the four DLLs and the two test programs |
| `selftest.c` | 720 streaming / chunked / in-place correctness checks against OpenSSL |
| `ctr_tool.c` | encrypts a file with a named algorithm (for `openssl enc` comparison) |
| `test_files.ps1` | file-level correctness: MD5 vs `openssl enc -aes-128-ctr` |
| `bench_prov.c` | in-process throughput measurement |
| `run_speed.ps1` | runs `openssl speed` and tabulates results |
| `speed_results.csv` | latest benchmark results |

## Build

```powershell
.\build.ps1
```

> The directory name contains non-ASCII characters, so the script changes into its own directory and calls g++ with **relative paths**; otherwise `ld` mangles the path.

## Correctness

```powershell
$env:OPENSSL_MODULES = $PWD
.\selftest.exe      # 720 checks -> expected "全部通过" (all passed)
.\test_files.ps1    # MD5 comparison for 1 KB / 100 KB / 1 MB / 3 MB+7 B
```

## Benchmarking: two pitfalls

1. **Always add `-elapsed`.** `openssl speed` measures CPU user time by default, so OpenMP threads are summed into the denominator and parallel variants are underestimated by roughly 10×:

   ```
   without -elapsed: 346 ops in 19.80s  -> 19757 k
   with    -elapsed: 346 ops in  2.02s  -> 180053 k
   ```

2. **`-bytes N`** is the size of each `EVP_EncryptUpdate` call, i.e. "encrypt an N-byte file in one go". The smaller N is, the more the fixed OpenMP fork/join cost dominates.

## Results (wall clock, MB/s)

| Algorithm | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| AES-128-CTR-SW | 34.97 | 34.88 | 35.08 |
| AES-128-CTR-NI | 8244 | 9923 | 8934 |
| AES-128-CTR-OMP | 13.44 | 250.8 | 244.9 |
| AES-128-CTR-NIOMP | 14.70 | 8827 | 24096 |
| OpenSSL built-in | 10330 | 11583 | 10428 |

## Limitations

- `AES-128-CTR-OMP` rebuilds the implementation object once per `update` because the original code does not advance its counter. The cost is far below the OpenMP parallel-region cost.
- Small `-bytes` values are dominated by fork/join overhead and do not represent the algorithm's throughput.
- At 8 MB the sample count is low (20–30 runs), so the NIOMP figure varies by 10–30 %; take the median of several runs.
