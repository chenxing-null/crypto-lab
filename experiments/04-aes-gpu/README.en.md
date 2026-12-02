# Experiment 4: AES-128-ECB on the GPU

[简体中文](README.md) | **English**

![Overview](docs/images/overview.png)

## Goal

Implement AES-128-ECB with CUDA and compare it against the CPU lookup-table and CPU T-table versions: **one thread per 16-byte block**, with the S-box or T-tables placed in constant or shared memory, measured from 1 KB to 1 GB.

## Implementations

| Variant | Location | Notes |
|---|---|---|
| CPU | [`src/cpu/aes_cpu.cpp`](src/cpu/aes_cpu.cpp) | baseline: S-box lookup + bit-wise permutations |
| T-CPU | [`src/cpu/aes_t_cpu.cpp`](src/cpu/aes_t_cpu.cpp) | CPU T-tables (same idea as experiment 2) |
| GPU-1 | [`src/gpu/aes_gpu_1.cu`](src/gpu/aes_gpu_1.cu) | S-box in `__constant__`, 1D grid |
| GPU-2 | [`src/gpu/aes_gpu_2.cu`](src/gpu/aes_gpu_2.cu) | constant S-box + 2D grid |
| T-GPU-1 | [`src/gpu/aes_t_gpu_1.cu`](src/gpu/aes_t_gpu_1.cu) | T0–T3 in constant memory, host-side precomputation |
| T-GPU-2 | [`src/gpu/aes_t_gpu_2.cu`](src/gpu/aes_t_gpu_2.cu) | T-tables cached in shared memory, row-wise processing |
| T-GPU-3 | [`src/gpu/aes_t_gpu_3.cu`](src/gpu/aes_t_gpu_3.cu) | cleaned-up T-GPU-2 |

## GPU design

1. each thread owns one 16-byte block; `blockIdx * blockDim + threadIdx` selects the block, with a grid-stride loop over the buffer;
2. the 176-byte expanded key is computed on the host and copied to the device, read-only for all threads;
3. the S-box lives in `__constant__` memory (a warp reading the same address gets a broadcast);
4. the T-table variants fuse S-box and P permutation into four 256-entry 32-bit tables; GPU-2/3 also copy them to shared memory to avoid constant-cache conflicts;
5. the host handles file I/O, PKCS#7 padding, `cudaMalloc`/`cudaMemcpy`, timing and writing the ciphertext.

The motivation, pitfalls and gains of each version (including the T-tables-in-constant-memory regression) are detailed in [section 4 of the report](report/report.en.md#4-implementation-and-per-version-optimisation).

## Build

```powershell
.\build.ps1        # requires CUDA 12.6 + MSVC (the script locates cl.exe)
```

Artifacts go to `bin/`: two CPU programs and five GPU programs.

## Results (1 GB input)

| Variant | Time (ms) | Throughput (MB/s) | vs CPU |
|---|---:|---:|---:|
| CPU | 9253.5 | 110.7 | 1× |
| T-CPU | 2472.0 | 414.3 | 3.7× |
| GPU-1 | 871.3 | 1175 | 10.6× |
| GPU-2 | 863.1 | 1186 | 10.7× |
| T-GPU-1 | 1627.4 | 629 | 5.7× |
| T-GPU-2 | 99.0 | 10346 | 93.5× |

T-tables are not automatically faster on the GPU: T-GPU-1's constant-memory lookups suffer bank conflicts and are slower than the S-box version; moving the tables to shared memory (T-GPU-2) reaches about **10.3 GB/s**.

![Throughput](docs/images/throughput.png)

## Verification

```powershell
.\verify.ps1
```

Seven implementations × four sizes (1 KB / 100 KB / 1 MB / 3 MB+7 B): ciphertext MD5 **matches `openssl enc -aes-128-ecb` in all 28 cases**.

## Provider wrapper (CPU variants)

The two CPU implementations are also packaged as OpenSSL 3 Providers — see [`provider/`](provider/README.en.md):

- `AES-128-ECB-CPU`, `AES-128-ECB-TCPU`;
- `selftest.exe`: 76 byte-for-byte checks against OpenSSL;
- file level: 8/8 identical;
- benchmark (random data): CPU about 113 MB/s, T-CPU about 435 MB/s.

The GPU versions cannot be exposed through an EVP provider (they need a CUDA context), so they are measured with the standalone programs in `bin\`.

## Report and data

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Raw measurements | [`data/data.xlsx`](data/data.xlsx) |
| Overview chart script | [`data/plot_summary.py`](data/plot_summary.py) |
| Charts | [`docs/images/`](docs/images/) |
