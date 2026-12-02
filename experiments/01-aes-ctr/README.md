# 实验一：AES-128-CTR 的 OpenMP 与 AES-NI 优化

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

从零实现 AES-128-CTR，并逐项量化三类优化手段的效果，最后与 OpenSSL 对照：

1. 编译优化（`-O2` / `-O3`）
2. 并行化（OpenMP）
3. 硬件指令（AES-NI）

## 实现清单

| 文件 | 优化手段 | 说明 |
|---|---|---|
| [`src/AES-128-CTR.cpp`](src/AES-128-CTR.cpp) | 无 | 查表 S 盒 + 通用 GF(2⁸) 乘法，基准实现 |
| [`src/OpenMP.cpp`](src/OpenMP.cpp) | OpenMP | `ProcessCTR` 内按块并行，计数器 `base + block_index` |
| [`src/AESNI.cpp`](src/AESNI.cpp) | AES-NI | 4 块交织，`_mm_aesenc_si128` |
| [`src/AESNI-OpenMp.cpp`](src/AESNI-OpenMp.cpp) | AES-NI + OpenMP | 每 4096 块一个 chunk，chunk 间并行 |
| [`src/Openssl.cpp`](src/Openssl.cpp) | OpenSSL | 单线程 `EVP_aes_128_ctr` |
| [`src/Openssl-OpenMp.cpp`](src/Openssl-OpenMp.cpp) | OpenSSL + OpenMP | 文件切 16 段，每线程独立 EVP 上下文 |
| [`provider/`](provider/README.md) | — | 把上述 4 个自研实现包装成 OpenSSL 3 Provider |

## 快速开始

```bash
# 编译（AES-NI + OpenMP 组合）
g++ -O3 -maes -mpclmul -msse4.1 -fopenmp src/AESNI-OpenMp.cpp -o aesni_openmp.exe
```

Provider 基准测试（推荐，口径统一、可复现）：

```powershell
cd provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe        # 720 项正确性检查
.\run_speed.ps1       # openssl speed 吞吐对比
```

## 结果摘要（1 GB 输入）

| 配置 | 吞吐 | 相对纯 AES |
|---|---:|---:|
| AES（无优化） | 1.8 MB/s | 1× |
| `-O3` | 37.5 MB/s | 21× |
| `-O3` + OpenMP | 311 MB/s | 177× |
| AES-NI | 883 MB/s | 501× |
| AES-NI + `-O3` | 8.7 GB/s | 4919× |
| AES-NI + OpenMP + `-O3` | 18.3 GB/s | 10383× |
| OpenSSL（单线程） | 7.8 GB/s | 4431× |
| OpenSSL + OpenMP | 15.3 GB/s | 8660× |

1 KB 小文件则相反：并行化（约 1.4–1.8 ms）远慢于 AES-NI（约 1 μs）。详见[报告](report/report.md)。

> 表中未标注 -O2/-O3 的行为 -O0 构建。

## 正确性验证

实现完成后与 OpenSSL 做了逐字节比对：

- **流式 / 分块测试**：720 项（长度 0–1 MiB、分块 1 B–随机、就地加解密），结果全部与 OpenSSL `AES-128-CTR` 一致；
- **文件级验证**：1 KB / 100 KB / 1 MB / 3 MB+7 B 四种文件，密文 MD5 与 `openssl enc -aes-128-ctr` 完全相同，并可由 OpenSSL 正确解密还原。

复现见 [`provider/`](provider/README.md) 中的 `selftest.exe` 与 `test_files.ps1`。
## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [eport/report.md](report/report.md) |
| Full report (English) | [eport/report.en.md](report/report.en.md) |
| 原始数据 | [`data/data.xlsx`](data/data.xlsx) |
| 总览图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| 图表 | [`docs/images/`](docs/images/) |
