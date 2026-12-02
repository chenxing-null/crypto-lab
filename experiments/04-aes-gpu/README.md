# 实验四：AES-128-ECB 的 GPU 实现

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

在 CUDA 上实现 AES-128-ECB，并与 CPU 查表法、CPU T 表法对比：**一个线程处理一个 16 字节分组**，把 S 盒/T 表放进常量内存或共享内存，测量 1 KB–1 GB 的加密时间。

## 实现矩阵

| 版本 | 位置 | 说明 |
|---|---|---|
| CPU | [`src/cpu/aes_cpu.cpp`](src/cpu/aes_cpu.cpp) | 基线：S 盒查表 + 逐位置换 |
| T-CPU | [`src/cpu/aes_t_cpu.cpp`](src/cpu/aes_t_cpu.cpp) | CPU T 表法（实验二同源） |
| GPU-1 | [`src/gpu/aes_gpu_1.cu`](src/gpu/aes_gpu_1.cu) | S 盒放 `__constant__`，1D 网格 |
| GPU-2 | [`src/gpu/aes_gpu_2.cu`](src/gpu/aes_gpu_2.cu) | S 盒常量化 + 2D 网格 |
| T-GPU-1 | [`src/gpu/aes_t_gpu_1.cu`](src/gpu/aes_t_gpu_1.cu) | T0–T3 放常量内存，主机端预计算 |
| T-GPU-2 | [`src/gpu/aes_t_gpu_2.cu`](src/gpu/aes_t_gpu_2.cu) | T 表缓存到共享内存，按行处理 |
| T-GPU-3 | [`src/gpu/aes_t_gpu_3.cu`](src/gpu/aes_t_gpu_3.cu) | T-GPU-2 的进一步整理版 |

## GPU 实现思路

1. 每个线程负责一个 16 字节分组，`blockIdx * blockDim + threadIdx` 映射到分组下标，网格步长循环覆盖整个缓冲区；
2. 轮密钥由主机端扩展后拷贝到设备端（176 字节），所有线程只读；
3. S 盒放 `__constant__` 内存（32 位宽广播，同一 warp 内地址一致时最快）；
4. T 表版把 S 盒与 P 置换复合为 4 张 256 项 32 位表，GPU-2/3 额外把表复制到共享内存，减少常量缓存冲突；
5. 主机端负责读文件、PKCS#7 填充、`cudaMalloc`/`cudaMemcpy`、计时与写回。

每一版的动机、踩到的坑与优化幅度（含 T 表进常量内存的负优化）见[报告第 4 节](report/report.md#4-实现与逐版优化)。

## 构建

```powershell
.\build.ps1        # 需要 CUDA 12.6 + MSVC（脚本自动定位 cl.exe）
```

产物在 `bin/`：2 个 CPU 程序、5 个 GPU 程序。

## 结果（1 GB 输入）

| 版本 | 时间 (ms) | 吞吐 (MB/s) | 相对 CPU |
|---|---:|---:|---:|
| CPU | 9253.5 | 110.7 | 1× |
| T-CPU | 2472.0 | 414.3 | 3.7× |
| GPU-1 | 871.3 | 1175 | 10.6× |
| GPU-2 | 863.1 | 1186 | 10.7× |
| T-GPU-1 | 1627.4 | 629 | 5.7× |
| T-GPU-2 | 99.0 | 10346 | 93.5× |

T 表在 GPU 上并非总是更快：T-GPU-1 的常量内存查表受 bank 冲突影响，反而慢于 S 盒版；T-GPU-2 把表放进共享内存后达到约 **10.3 GB/s**。

![吞吐](docs/images/throughput.png)

## 正确性验证

```powershell
.\verify.ps1
```

7 个实现 × 4 种大小（1 KB / 100 KB / 1 MB / 3 MB+7 B），密文 MD5 与 `openssl enc -aes-128-ecb` **全部一致（28/28）**。

## Provider 封装（CPU 变体）

CPU 的两个实现同时被包装成 OpenSSL 3 Provider，见 [`provider/`](provider/README.md)：

- `AES-128-ECB-CPU`、`AES-128-ECB-TCPU`；
- `selftest.exe`：76 项与 OpenSSL 逐字节一致；
- 文件级：8/8 一致；
- 基准（随机数据）：CPU 约 113 MB/s，T-CPU 约 435 MB/s。

GPU 版本无法通过 EVP provider 暴露（需要 CUDA 上下文），用 `bin\` 下的独立程序测量。

## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 原始数据 | [`data/data.xlsx`](data/data.xlsx) |
| 总览图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| 图表 | [`docs/images/`](docs/images/) |
