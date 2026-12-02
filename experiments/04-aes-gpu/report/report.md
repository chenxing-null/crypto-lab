# 实验四：AES-128-ECB 的 GPU 实现

> **简体中文** | [English](report.en.md)
>
> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

用 CUDA 实现 AES-128-ECB，并与 CPU 的查表法、T 表法对比，考察 GPU 的并行加速效果。

1. 实现 7 个版本：CPU、T-CPU、GPU-1、GPU-2、T-GPU-1、T-GPU-2、T-GPU-3；
2. 1 KB / 1 MB / 10 MB / 100 MB / 1 GB 五档数据各测 5 次取平均；
3. 与 OpenSSL `AES-128-ECB` 逐字节比对，验证正确性；
4. 用 Provider 机制复核 CPU 两个版本。

## 2. 实验原理

- **AES-128-ECB**：128 位分组、10 轮，ECB 各分组独立，天然适合数据并行；
- **GPU 并行**：一个线程处理一个 16 字节分组，网格步长循环覆盖整个缓冲区；
- **常量内存**：S 盒 256 字节放 `__constant__`，同一 warp 内地址一致时可广播；
- **T 表**：S 盒与 P 置换复合为 4 张 256 项 32 位表，减少每轮操作；放共享内存可避开常量缓存冲突。

## 3. 实验环境

- Windows 11；Visual Studio 2022；CUDA 12.6；`-arch=sm_86`
- GPU：NVIDIA GeForce RTX 3050 Laptop（4 GB）
- 对照：OpenSSL 3.4.1（AES-NI）

## 4. 实现与文件

| 版本 | 文件 | 关键点 |
|---|---|---|
| CPU | [`src/cpu/aes_cpu.cpp`](../src/cpu/aes_cpu.cpp) | S 盒 + 逐位置换 |
| T-CPU | [`src/cpu/aes_t_cpu.cpp`](../src/cpu/aes_t_cpu.cpp) | T 表 |
| GPU-1 | [`src/gpu/aes_gpu_1.cu`](../src/gpu/aes_gpu_1.cu) | 常量内存 S 盒，1D 网格 |
| GPU-2 | [`src/gpu/aes_gpu_2.cu`](../src/gpu/aes_gpu_2.cu) | 常量内存 S 盒，2D 网格 |
| T-GPU-1 | [`src/gpu/aes_t_gpu_1.cu`](../src/gpu/aes_t_gpu_1.cu) | T 表常量内存 |
| T-GPU-2 | [`src/gpu/aes_t_gpu_2.cu`](../src/gpu/aes_t_gpu_2.cu) | T 表共享内存 |
| T-GPU-3 | [`src/gpu/aes_t_gpu_3.cu`](../src/gpu/aes_t_gpu_3.cu) | T-GPU-2 整理版 |

构建：`.\build.ps1`（自动定位 MSVC 的 `cl.exe` 并调用 `nvcc -Xcompiler "/utf-8"`）。

## 5. 测试方法

### 5.1 计时

主机端 `cudaEvent`/`chrono` 只圈住内核执行与必要的数据传输；每个版本每档大小重复 5 次取平均，单位 ms。

### 5.2 验证方法

[`verify.ps1`](../verify.ps1)：同一明文、同一密钥（`000102…0e0f`）分别交给 7 个程序加密，密文 MD5 与 `openssl enc -aes-128-ecb` 比对；4 种大小共 28 组。

### 5.3 Provider 复核

[`provider/`](../provider/README.md) 把 CPU 两个版本包装为 `AES-128-ECB-CPU` / `AES-128-ECB-TCPU`：`selftest.exe` 76 项与 OpenSSL 逐字节比对。

## 6. 实验结果与分析

![总览](../docs/images/overview.png)

各版本 5 次平均时间（ms）：

| 大小 | CPU | T-CPU | GPU-1 | GPU-2 | T-GPU-1 | T-GPU-2 |
|---|---:|---:|---:|---:|---:|---:|
| 1 KB | 0.010 | 0.544 | 0.605 | 0.688 | 0.592 | 0.058 |
| 1 MB | 9.45 | 3.22 | 1.45 | 1.50 | 2.33 | 0.176 |
| 10 MB | 90.4 | 25.0 | 10.2 | 10.3 | 18.0 | 1.07 |
| 100 MB | 920 | 234.5 | 94.8 | 94.3 | 174.4 | 10.0 |
| 1 GB | 9253.5 | 2472.0 | 871.3 | 863.1 | 1627.4 | 99.0 |

1 GB 吞吐（MB/s）：CPU 110.7、T-CPU 414.3、GPU-1 1175、GPU-2 1186、T-GPU-1 629、T-GPU-2 10346。

分析：

1. **GPU 对大文件收益明显**：GPU-2 约 1.19 GB/s，是 CPU 的 10.7 倍；
2. **T 表在 GPU 上不一定更快**：T-GPU-1 把 T 表放常量内存，bank 冲突使其只有 629 MB/s，慢于 S 盒版；
3. **共享内存是关键**：T-GPU-2 把表复制到共享内存，达到 10.3 GB/s，是 CPU 的 93.5 倍；
4. **小文件受启动开销支配**：1 KB 时 GPU 全部慢于 CPU，因为内核启动与 H2D/D2H 传输占主导；
5. GPU 仍远低于 OpenSSL 的 AES-NI（约 12 GB/s 量级），但差距已从 CPU 的 100 倍缩小到约 1 倍。

## 7. 验证结果

| 验证项 | 结果 |
|---|---|
| 7 个实现 × 4 种大小与 OpenSSL 比对 | **28/28 全部一致** |
| CPU provider 逐字节比对 | **76 项全部通过** |
| CPU provider 文件级 | **8/8 一致** |

## 8. 结论

1. 一个线程一个分组的映射配合常量/共享内存，GPU 可把 AES-128-ECB 提升到约 10 GB/s；
2. T 表是否有效取决于内存层次：常量内存会因 bank 冲突变慢，共享内存才能发挥优势；
3. 小文件应留在 CPU；大文件批量加密适合 GPU；
4. CPU 两个版本通过 Provider 暴露给 OpenSSL，便于与标准实现对照。

## 9. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 7 个实现 | [`../src/`](../src/) |
| Provider | [`../provider/`](../provider/README.md) |
| 原始数据 | [`../data/data.xlsx`](../data/data.xlsx) |
| 总览图脚本 | [`../data/plot_summary.py`](../data/plot_summary.py) |
| 图表 | [`../docs/images/`](../docs/images/) |
| 构建与验证 | [`../build.ps1`](../build.ps1)、[`../verify.ps1`](../verify.ps1) |
