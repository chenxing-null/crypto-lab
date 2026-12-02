# 实验七：SHA-NI 加速的 SHA-256

> **简体中文** | [English](report.en.md)
>
> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

实现软件 SHA-256 与基于 Intel SHA 扩展（SHA-NI）的 SHA-256，比较两者在 1 KB–1 GB 上的性能；再把两个实现包装成 OpenSSL Provider，用 EVP 统一验证与基准。

## 2. 实验原理

### 2.1 SHA-256

Merkle–Damgård 结构：消息填充后按 512 位分组，每组 64 轮压缩。记 `W[0..63]` 为消息扩展字：

```
W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]   (16 ≤ t < 64)
```

每轮：

```
T1 = H + Σ1(E) + Ch(E,F,G) + K[t] + W[t]
T2 = Σ0(A) + Maj(A,B,C)
H=G, G=F, F=E, E=D+T1, D=C, C=B, B=A, A=T1+T2
```

### 2.2 SHA-NI

Intel SHA 扩展提供三条指令：

- `SHA256RNDS2`：输入两个状态向量与 `W[t]+K[t]`，一次完成 **2 轮**压缩（Σ、Ch、Maj、加法都在硬件里）；
- `SHA256MSG1` / `SHA256MSG2`：按 σ0/σ1 递推预生成消息字，减少软件消息扩展；
- `PSHUFB`：SHA-256 按大端解释，x86 是小端，用字节翻转掩码一次转换 16 字节。

因此一个 512 位分组需要 32 条 `RNDS2`（64 轮 ÷ 2），消息扩展由 `MSG1/MSG2` 与少量异或完成。

## 3. 实验环境

- Windows 11；GCC 14.2（MSYS2 UCRT64）
- 软件版 `-O3`；SHA-NI 版 `-O3 -msha -mssse3`
- CPU：i5-12500H（支持 SHA-NI）
- 对照：OpenSSL 3.4.1 `openssl dgst -sha256` 与内置 `SHA2-256`

## 4. 实现

| 文件 | 说明 |
|---|---|
| [`src/sha256/sha256.c`](../src/sha256/sha256.c) | 软件实现：逐轮展开的压缩函数 |
| [`src/shani/sha256.c`](../src/shani/sha256.c) | SHA-NI 实现：`RNDS2` + `MSG1/MSG2` + `PSHUFB` |
| [`src/*/main.c`](../src/) | 读取文件、计时、输出摘要 |

两个版本暴露相同的 `SHA256_Init / SHA256_Update / SHA256_Final` 接口，便于用同一套 Provider 包装。

## 5. 测试方法

### 5.1 程序级

[`verify.ps1`](../verify.ps1)：2 个程序 × 4 种大小（1 KB / 100 KB / 1 MB / 3 MB+7 B），与 `openssl dgst -sha256` 比对。

### 5.2 Provider 级

[`provider/`](../provider/README.md)：

- `selftest.exe`：长度 0/1/55/56/63/64/65/128/1000/65536 × 分块 0/1/3/64/1000，共 **100 项**；
- 文件级：4 种大小 × 2 实现。

## 6. 实验结果与分析

![总览](../docs/images/overview.png)

程序级（5 次取最小，含文件读取与进程开销）：

| 大小 | 软件 | SHA-NI | 加速比 |
|---|---:|---:|---:|
| 1 KB | 60.0 μs | 48.4 μs | 1.24× |
| 1 MB | 5.787 ms | 1.328 ms | 4.36× |
| 10 MB | 58.27 ms | 12.68 ms | 4.59× |
| 100 MB | 583.1 ms | 129.2 ms | 4.51× |
| 1 GB | 6008.9 ms | 1339.9 ms | 4.48× |

Provider 基准（8 MB 缓冲区）：

| 实现 | MB/s |
|---|---:|
| SHA256-SW | 249 |
| SHA256-NI | 1934 |
| OpenSSL SHA2-256 | 1921 |

分析：

1. 大文件下 SHA-NI 约为软件的 **4.5 倍**；1 KB 时受启动开销影响只有 1.24 倍；
2. SHA-NI 版与 OpenSSL 内置 `SHA2-256` 基本持平（1633–1954 MB/s），说明两者都吃到了硬件指令的收益；
3. 程序级 764 MB/s 低于 Provider 的 1934 MB/s，因为程序计时包含文件读取（32 KB 缓冲）与进程开销，而 Provider 基准只测内存中的 EVP 调用；
4. 软件版在 Provider 基准中约 250–330 MB/s，比程序级 170 MB/s 高，原因相同。

## 7. 验证结果

| 验证项 | 结果 |
|---|---|
| 程序级（2 × 4）与 OpenSSL 比对 | **8/8 一致** |
| Provider 逐字节（长度 × 分块） | **100 项全部通过** |
| Provider 文件级（2 × 4） | **8/8 一致** |

## 8. 结论

1. SHA-NI 把 SHA-256 从约 170 MB/s 提升到约 760 MB/s（程序级），内存基准下约 1.9 GB/s，约 4.5 倍；
2. SHA-NI 版与 OpenSSL 内置实现基本持平，说明已充分利用硬件指令；
3. 小数据受固定开销影响，硬件加速收益有限；
4. 两个实现通过 Provider 暴露为 `SHA256-SW` / `SHA256-NI`，可被 EVP 统一调用与比对。

## 9. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 软件实现 | [`../src/sha256/`](../src/sha256/) |
| SHA-NI 实现 | [`../src/shani/`](../src/shani/) |
| Provider | [`../provider/`](../provider/README.md) |
| 程序级数据 | [`../data/program_results.csv`](../data/program_results.csv) |
| 绘图脚本 | [`../data/plot_summary.py`](../data/plot_summary.py) |
| Provider 数据 | [`../data/provider_results.csv`](../data/provider_results.csv) |
| 图表 | [`../docs/images/`](../docs/images/) |
| 构建与验证 | [`../build.ps1`](../build.ps1)、[`../verify.ps1`](../verify.ps1) |
