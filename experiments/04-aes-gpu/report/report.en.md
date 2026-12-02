# Experiment 4: AES-128-ECB on the GPU

> [简体中文](report.md) | **English**
>
> Source code, data and test scripts live in this experiment's directory; a short overview is in [README.en.md](../README.en.md).

## 1. Objective and scope

Implement AES-128-ECB with CUDA and compare it against the CPU lookup-table and CPU T-table versions.

1. seven variants: CPU, T-CPU, GPU-1, GPU-2, T-GPU-1, T-GPU-2, T-GPU-3;
2. five input sizes (1 KB / 1 MB / 10 MB / 100 MB / 1 GB), five runs each, averaged;
3. verify byte-for-byte against OpenSSL `AES-128-ECB`;
4. cross-check the two CPU variants through the OpenSSL Provider mechanism.

## 2. Background

- **AES-128-ECB**: 128-bit block, 10 rounds; ECB encrypts blocks independently, which suits data parallelism;
- **GPU parallelism**: one thread per 16-byte block, grid-stride loop over the buffer;
- **constant memory**: the 256-byte S-box in `__constant__`, broadcast when a warp reads the same address;
- **T-tables**: S-box and P permutation fused into four 256-entry 32-bit tables; shared memory avoids constant-cache conflicts.

## 3. Environment

- Windows 11; Visual Studio 2022; CUDA 12.6; `-arch=sm_86`
- GPU: NVIDIA GeForce RTX 3050 Laptop (4 GB)
- Reference: OpenSSL 3.4.1 (AES-NI)

## 4. Implementations and files

| Variant | File | Key point |
|---|---|---|
| CPU | [`src/cpu/aes_cpu.cpp`](../src/cpu/aes_cpu.cpp) | S-box + bit-wise permutations |
| T-CPU | [`src/cpu/aes_t_cpu.cpp`](../src/cpu/aes_t_cpu.cpp) | T-tables |
| GPU-1 | [`src/gpu/aes_gpu_1.cu`](../src/gpu/aes_gpu_1.cu) | constant S-box, 1D grid |
| GPU-2 | [`src/gpu/aes_gpu_2.cu`](../src/gpu/aes_gpu_2.cu) | constant S-box, 2D grid |
| T-GPU-1 | [`src/gpu/aes_t_gpu_1.cu`](../src/gpu/aes_t_gpu_1.cu) | T-tables in constant memory |
| T-GPU-2 | [`src/gpu/aes_t_gpu_2.cu`](../src/gpu/aes_t_gpu_2.cu) | T-tables in shared memory |
| T-GPU-3 | [`src/gpu/aes_t_gpu_3.cu`](../src/gpu/aes_t_gpu_3.cu) | cleaned-up T-GPU-2 |

Build: `.\build.ps1` (locates MSVC `cl.exe` and runs `nvcc -Xcompiler "/utf-8"`).

## 5. Test methodology

### 5.1 Timing

Host-side `cudaEvent`/`chrono` covers kernel execution and the necessary transfers; each variant/size is measured five times and averaged, in ms.

### 5.2 Verification

[`verify.ps1`](../verify.ps1): the same plaintext and key (`000102…0e0f`) are given to all seven programs; ciphertext MD5 is compared with `openssl enc -aes-128-ecb`; four sizes, 28 cases.

### 5.3 Provider cross-check

[`provider/`](../provider/README.en.md) exposes the two CPU variants as `AES-128-ECB-CPU` / `AES-128-ECB-TCPU`; `selftest.exe` performs 76 byte-for-byte checks against OpenSSL.

## 6. Results and analysis

![Overview](../docs/images/overview.png)

Average time (ms, five runs):

| Size | CPU | T-CPU | GPU-1 | GPU-2 | T-GPU-1 | T-GPU-2 |
|---|---:|---:|---:|---:|---:|---:|
| 1 KB | 0.010 | 0.544 | 0.605 | 0.688 | 0.592 | 0.058 |
| 1 MB | 9.45 | 3.22 | 1.45 | 1.50 | 2.33 | 0.176 |
| 10 MB | 90.4 | 25.0 | 10.2 | 10.3 | 18.0 | 1.07 |
| 100 MB | 920 | 234.5 | 94.8 | 94.3 | 174.4 | 10.0 |
| 1 GB | 9253.5 | 2472.0 | 871.3 | 863.1 | 1627.4 | 99.0 |

1 GB throughput (MB/s): CPU 110.7, T-CPU 414.3, GPU-1 1175, GPU-2 1186, T-GPU-1 629, T-GPU-2 10346.

Analysis:

1. **The GPU pays off for large inputs**: GPU-2 reaches about 1.19 GB/s, 10.7× the CPU;
2. **T-tables are not automatically faster on the GPU**: T-GPU-1 keeps them in constant memory, where bank conflicts limit it to 629 MB/s, slower than the S-box version;
3. **shared memory is decisive**: T-GPU-2 copies the tables into shared memory and reaches 10.3 GB/s, 93.5× the CPU;
4. **small files are dominated by launch overhead**: at 1 KB every GPU variant is slower than the CPU because kernel launch and H2D/D2H transfers dominate;
5. the GPU is still below OpenSSL's AES-NI (about 12 GB/s), but the gap shrinks from roughly 100× on the CPU to about 1×.

## 7. Verification results

| Item | Result |
|---|---|
| Seven implementations × four sizes vs OpenSSL | **28/28 identical** |
| CPU provider byte-for-byte comparison | **76 checks, all passed** |
| CPU provider file level | **8/8 identical** |

## 8. Conclusions

1. one-thread-per-block mapping plus constant/shared memory lifts AES-128-ECB to about 10 GB/s;
2. whether T-tables help depends on the memory hierarchy: constant memory suffers bank conflicts, shared memory wins;
3. keep small files on the CPU; batch-encrypt large files on the GPU;
4. both CPU variants are exposed through the Provider so they can be compared with the standard implementation.

## 9. Source, data and scripts

| Content | Location |
|---|---|
| Seven implementations | [`../src/`](../src/) |
| Provider | [`../provider/`](../provider/README.en.md) |
| Raw measurements | [`../data/data.xlsx`](../data/data.xlsx) |
| Overview chart script | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Charts | [`../docs/images/`](../docs/images/) |
| Build and verify | [`../build.ps1`](../build.ps1), [`../verify.ps1`](../verify.ps1) |
