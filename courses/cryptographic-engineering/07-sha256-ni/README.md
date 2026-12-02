# 实验七：SHA-NI 加速的 SHA-256

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

实现软件 SHA-256 与基于 **Intel SHA 扩展（SHA-NI）** 的 SHA-256，对比两者性能，并把两个实现包装成 OpenSSL Provider 做统一验证与基准。

## SHA-256 与 SHA-NI

SHA-256 是 Merkle–Damgård 结构：消息按 512 位分组，每组做 64 轮压缩；每轮需要消息扩展 `W[t]`（σ0/σ1 递推）与轮函数（Σ0/Σ1、Ch、Maj）。

**SHA-NI** 提供三条指令完成核心计算：

- `SHA256RNDS2`：一次算 2 轮压缩（含 Σ0/Σ1、Ch、Maj 与轮常数）；
- `SHA256MSG1` / `SHA256MSG2`：加速消息扩展的 σ0/σ1 递推；
- 配合 `PSHUFB` 做字节序翻转（SHA-256 是大端）。

本实现的软件版逐轮展开；SHA-NI 版每条 `SHA256RNDS2` 处理两轮，用 `MSG1/MSG2` 预生成后续 `W[t]`，单分组约 64 轮由 32 条 `RNDS2` 完成。

## 源码

| 版本 | 位置 | 说明 |
|---|---|---|
| 软件 | [`src/sha256/`](src/sha256/) | `SHA256_Init/Update/Final`，逐轮展开 |
| SHA-NI | [`src/shani/`](src/shani/) | 同样的 API，内部用 `_mm_sha256rnds2_epu32` 等 |

## 结果

程序级（5 次取最小，含文件读取）：

| 大小 | 软件 SHA-256 | SHA-NI | 加速比 |
|---|---:|---:|---:|
| 1 KB | 60.0 μs | 48.4 μs | 1.24× |
| 1 MB | 5.787 ms | 1.328 ms | 4.36× |
| 10 MB | 58.27 ms | 12.68 ms | 4.59× |
| 100 MB | 583.1 ms | 129.2 ms | 4.51× |
| 1 GB | 6008.9 ms | 1339.9 ms | 4.48× |

吞吐：1 GB 时软件约 **170 MB/s**，SHA-NI 约 **764 MB/s**。

Provider 基准（8 MB 缓冲区，EVP 接口）：

| 实现 | MB/s |
|---|---:|
| SHA256-SW | 249 |
| **SHA256-NI** | **1934** |
| OpenSSL 内置 SHA2-256 | 1921 |

SHA-NI 版与 OpenSSL 内置实现基本持平（两者都用 SHA-NI）。

## Provider

[`provider/`](provider/README.md) 把两个实现包装成 digest 类型 Provider：

- `SHA256-SW`、`SHA256-NI`，参数：block size 64、digest size 32；
- `selftest.exe`：**100 项**与 OpenSSL `SHA2-256` 逐字节一致；
- 文件级：4 种大小 × 2 实现，**8/8 一致**。

## 正确性验证

```powershell
.\build.ps1
.\verify.ps1
```

- 程序级：2 个程序 × 4 种大小与 `openssl dgst -sha256` 一致；
- Provider：`selftest.exe` 100 项 + 文件级 8 项全部通过。

## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 程序级数据 | [`data/program_results.csv`](data/program_results.csv) |
| 绘图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| Provider 数据 | [`data/provider_results.csv`](data/provider_results.csv) |
| 原始数据 | [`data/data.xlsx`](data/data.xlsx) |
| 图表 | [`docs/images/`](docs/images/) |
