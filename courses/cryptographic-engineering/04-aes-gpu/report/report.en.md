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

## 4. Implementation and per-version optimisation

### 4.1 Mapping and host-side flow

All GPU versions share one skeleton:

- **one thread per 16-byte block**: the buffer is indexed by `offset = thread_index * 16`; 16 bytes is exactly four `uint32_t`, so later versions replace `memcpy` with four 32-bit loads/stores and keep each warp's accesses contiguous;
- **round keys live on the device**: the host expands the key to 176 bytes with `aes_key_expansion` and copies it once; every thread reads it;
- **host side**: read file → PKCS#7 padding → `cudaMalloc` → H2D → launch kernel → D2H → write file;
- **timing** covers only the kernel and the necessary transfers.

| Version | File | Grid | Round function | Lookup location |
|---|---|---|---|---|
| GPU-1 | `aes_gpu_1.cu` | 1D | S-box + bit-wise permutations | `__constant__` |
| GPU-2 | `aes_gpu_2.cu` | 2D | S-box + bit-wise permutations | `__constant__` |
| T-GPU-1 | `aes_t_gpu_1.cu` | 1D | T-tables (9 rounds) | `__constant__` |
| T-GPU-2 | `aes_t_gpu_2.cu` | 2D | T-tables (shared memory) | `__shared__` |
| T-GPU-3 | `aes_t_gpu_3.cu` | 3D | T-tables (shared memory) | `__shared__` |

### 4.2 GPU-1: getting it running (1D grid + constant S-box)

The first version only had to be correct:

```cuda
unsigned long offset = blockIdx.x * THREADS_PER_BLOCK * AES_BLOCK_SIZE
                     + threadIdx.x * AES_BLOCK_SIZE;
if (offset >= numbytes) return;
uint8_t buf_t[16];
memcpy(buf_t, &buf_d[offset], 16);   // into thread-local storage
/* 10 rounds: AddRoundKey / SubBytes / ShiftRows / MixColumns */
memcpy(&buf_d[offset], buf_t, 16);   // back to global memory
```

The 256-byte S-box is placed in `__constant__` memory with `cudaMemcpyToSymbol`.

This version has a structural flaw: `gridDim.x` is the only dimension. For 1 GB with 16 bytes per thread and 1024 threads per block, 65536 blocks are needed — already near the 1D grid limit. Larger inputs would not fit.

### 4.3 GPU-2: removing the limit with a 2D grid

The second version splits the block index in two:

```cuda
block_index = blockIdx.y * gridDim.x + blockIdx.x;
thread_index = block_index * blockDim.x + threadIdx.x;
```

The host caps `gridDim.x` at 65535 and fills `gridDim.y`, and `memcpy` becomes four `uint32_t` accesses.

Result: 1 GB goes from 871.3 ms to 863.1 ms — **essentially unchanged** (1.01×). The grid shape was not the bottleneck; this step fixed *whether* it can run, not *how fast* it runs. The real bottleneck is the per-round lookup and memory access.

### 4.4 T-GPU-1: T-tables in constant memory (a negative optimisation)

Following the CPU experience, the natural idea is "fewer instructions": fuse the S-box and P permutation into four 256-entry 32-bit T-tables, so each of the first nine rounds needs only 4 tables × 4 lookups; the last round still uses the S-box.

T0–T3 are precomputed on the host and copied into `__constant__` memory (4 KB in total, well within the limit).

Measured 1 GB time: **1627.4 ms**, 1.9× slower than GPU-2. The reason is that constant-memory broadcast only works when all threads in a warp read the **same address**; with table lookups the 32 lanes almost always hit different entries, and the constant cache serialises them. T-tables raise the lookups per round from 16 to 64 (16 bytes × 4 tables), amplifying exactly that serialisation — **fewer instructions, more memory transactions, slower result**.

This version is the most valuable counter-example in the whole experiment: GPU optimisation is not about counting instructions, it is about the memory hierarchy.

### 4.5 T-GPU-2: T-tables in shared memory (the breakthrough)

If constant memory serialises, change the level: each block caches T0–T3 in 4 KB of shared memory.

```cuda
extern __shared__ uint32_t shared_Tables[];
for (int i = tid; i < 256; i += threads) {
    shared_T0[i] = T0[i];  /* all four tables */
}
__syncthreads();           // visible to the whole block before use
/* t_table_round_shared() then reads only shared memory */
```

The cost is copying 4 KB per block, but one block handles 1024 blocks of data (16 KB), so it amortises to nothing. Shared-memory latency is a few dozen cycles and accesses are bank-parallel, without the per-address serialisation of constant memory.

Result: 1 GB takes **99.0 ms**, i.e. **10.3 GB/s** — **16.4×** faster than T-GPU-1 and **93.5×** faster than the CPU. At 1 MB it takes 0.176 ms, versus 2.333 ms for the constant-memory T-table version.

### 4.6 T-GPU-3: a 3D grid to finish

`gridDim.y` has the same 65535 limit (enough for 1 GB, not for much larger inputs). The third version generalises the index to three dimensions:

```cuda
block_index = blockIdx.z * (gridDim.x * gridDim.y)
            + blockIdx.y * gridDim.x + blockIdx.x;
```

The kernel is otherwise the same as T-GPU-2; this version is mainly a cleanup plus the grid-dimension calculation. The measurement table does not list it separately; its performance is in the same range as T-GPU-2.

### 4.7 How much each step improved

At 1 GB, compared with the previous version and with the CPU:

| Version | Time (ms) | Throughput (MB/s) | vs previous | vs CPU |
|---|---:|---:|---:|---:|
| CPU | 9253.5 | 110.7 | — | 1× |
| T-CPU | 2472.0 | 414.3 | 3.7× (vs CPU) | 3.7× |
| GPU-1 | 871.3 | 1175 | 2.8× (vs T-CPU) | 10.6× |
| GPU-2 | 863.1 | 1186 | **1.01×** (grid fix) | 10.7× |
| T-GPU-1 | 1627.4 | 629 | **0.53×** (T-tables in constant memory) | 5.7× |
| T-GPU-2 | 99.0 | 10346 | **16.4×** (T-tables in shared memory) | **93.5×** |

### 4.8 The reasoning path

1. **make it run**: 1D grid with a constant-memory S-box, verified against OpenSSL;
2. **make it scale**: a 2D grid removes the 1D limit; throughput is unchanged, confirming the bottleneck is elsewhere;
3. **try fewer instructions**: T-tables in constant memory — almost twice as slow;
4. **change the memory level**: the same T-tables in shared memory — an order of magnitude faster;
5. **add headroom**: a 3D grid for inputs beyond the 2D limit.

The lesson: for AES on a GPU, **the main constraint is the memory hierarchy of the lookup tables, not the number of arithmetic instructions**; T-tables only pay off once they live in shared memory.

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
