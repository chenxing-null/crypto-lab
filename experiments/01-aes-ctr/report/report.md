# 实验一：基于 OpenMP 与 AES-NI 的 AES-128-CTR 优化实现

> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

用 C++ 从零实现 AES-128-CTR，并在同一份代码骨架上逐项验证编译优化、并行化、硬件指令三种手段对加解密效率的影响，最后与 OpenSSL 的实现对照，分析不同文件规模下的收益与开销。

具体内容：

1. 参照 `Python.Crypto.Cipher.AES` 重写一份无优化的 C++ 基准实现；
2. 在基准上分别叠加 `-O2`/`-O3`、OpenMP、AES-NI 及其组合；
3. 对 1 KB / 1 MB / 10 MB / 100 MB / 1 GB 五档文件测加密时间；
4. 用相同 key/iv 与 OpenSSL 比对密文 MD5，验证正确性；
5. 对代码做静态分析（Cppcheck），并分析计时侧信道的安全性。

## 2. 实验原理

- **CTR 模式**：把 128 位计数器用 AES 加密得到密钥流，再与明文异或。加解密同构，可任意并行，且不需要填充。
- **AES-NI**：x86 的 AES 专用指令（`AESENC`/`AESENCLAST`/`AESKEYGENASSIST`），单条指令完成一轮变换；CTR 模式下可多块交织以隐藏指令延迟。
- **OpenMP**：在 `ProcessCTR` 内对数据块做 `parallel for`，每块用 `base_counter + block_index` 独立计算计数器，避免数据竞争。
- **编译器优化**：`-O2/-O3` 会做循环展开、函数内联、自动向量化，并可能自动选用部分指令集。

理论上，CTR 各块相互独立，并行与硬件加速应能叠加；但并行区创建/销毁、线程调度、内存带宽都会带来固定或非线性开销，这正是本实验要量化的部分。

## 3. 实验环境

- 操作系统：Windows 11
- 语言：C++；编译器：GCC（MSYS2 UCRT64，`-O0/-O2/-O3`）、MSVC（VS2022，Debug/Release）
- 机器：16 逻辑核
- 对照实现：OpenSSL 3.4.1

> 报告要求为 MSVC 调试模式，但实测 `GCC > MSVC(编译运行) > MSVC(debug)`，且 MSVC 下 OpenMP 的循环变量必须为有符号类型，代码需做小幅修改，故主要数据取自 GCC。

## 4. 实现与文件结构

| 文件 | 优化手段 | 说明 |
|---|---|---|
| [`src/AES-128-CTR.cpp`](../src/AES-128-CTR.cpp) | 无 | 逐字节 S 盒查表 + 通用 GF(2⁸) 乘法 |
| [`src/OpenMP.cpp`](../src/OpenMP.cpp) | OpenMP | 在 `ProcessCTR` 内按块并行，计数器 `base + block_index` |
| [`src/AESNI.cpp`](../src/AESNI.cpp) | AES-NI | 4 块交织，`_mm_aesenc_si128` 实现轮函数 |
| [`src/AESNI-OpenMp.cpp`](../src/AESNI-OpenMp.cpp) | AES-NI + OpenMP | 每 4096 块一个 chunk，chunk 间并行、chunk 内 4 路交织 |
| [`src/Openssl.cpp`](../src/Openssl.cpp) | OpenSSL | 单线程调用 `EVP_aes_128_ctr` |
| [`src/Openssl-OpenMp.cpp`](../src/Openssl-OpenMp.cpp) | OpenSSL + OpenMP | 文件切 16 段，每线程独立 EVP 上下文 |
| [`provider/`](../provider/README.md) | — | 把以上 4 个自研实现包装成 OpenSSL 3 Provider，供 `openssl speed` 测试 |

编译示例：

```bash
# 基准 / OpenMP
g++ -O3 -fopenmp src/OpenMP.cpp -o openmp.exe
# AES-NI
g++ -O3 -maes -mpclmul -msse4.1 src/AESNI.cpp -o aesni.exe
# AES-NI + OpenMP
g++ -O3 -maes -mpclmul -msse4.1 -fopenmp src/AESNI-OpenMp.cpp -o aesni_openmp.exe
# OpenSSL 对照
g++ -O3 -fopenmp src/Openssl-OpenMp.cpp -o openssl_openmp.exe -lcrypto
```

## 5. 测试方法

### 5.1 原始方法

每个程序读入整个文件 → `chrono::high_resolution_clock` 圈住 `ProcessCTR` → 输出耗时与吞吐。计时不含 key/iv 生成，也不含 T 表预计算。

### 5.2 改进方法：Provider + `openssl speed`

手工计时会把文件 IO、进程启动等开销混进来，且每个实现各写一套 `main`。本仓库把 4 个自研实现包装成 OpenSSL 3 Provider，改用标准命令测吞吐：

```powershell
cd experiments/01-aes-ctr/provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
openssl speed -elapsed -provider default -provider aesctr_ni -evp AES-128-CTR-NI -bytes 1048576
```

两个关键点：

- 必须加 **`-elapsed`**：`openssl speed` 默认按 CPU user time 计时，OpenMP 多线程的 CPU 时间会被累加，导致并行版本被低估约 10 倍；
- **`-bytes N`** 表示每次 `EVP_EncryptUpdate` 的数据量，等价于"一次加密 N 字节文件"，与原始方法的口径一致。

### 5.3 正确性验证

1. 与 OpenSSL 用相同 key/iv 加密同一文件，比较密文 MD5；
2. Provider 化之后补充了 720 项流式/分块/就地测试（长度 0–1 MiB、分块 1 B–随机、`out == in`），全部与 OpenSSL `AES-128-CTR` 逐字节一致。

## 6. 实验结果与分析

![总览](../docs/images/overview.png)

左图：吞吐量随输入规模的变化（双对数）；右图：1 GB 输入下各方案吞吐与相对纯 AES 的加速比。

### 6.1 小文件（1 KB）

1 KB 时并行化收益为负，因为线程创建/销毁与并行区开销大于计算量本身：

| 配置 | 时间 (μs) |
|---|---:|
| AES（无优化） | 898.9 |
| `-O2` | 124.6 |
| `-O3` | 35.6 |
| OpenMP | 1668.3 |
| `-O2` + OpenMP | 1462.4 |
| `-O3` + OpenMP | 1381.7 |
| AES-NI | 1.2 |
| AES-NI + `-O2` / `-O3` | < 0.1（低于计时精度） |
| AES-NI + OpenMP（`-O0/-O2/-O3`） | 1487.5 / 1789.7 / 1655.1 |

结论：小文件下 **硬件加速 ≫ 编译优化 ≫ 不优化 ≫ 复合优化 > 并行化**；1 KB 只有 16 个 AES 块，并行度不足以摊薄开销。

> 注：表中未标注 -O2 / -O3 的列均为 **-O0** 构建（AES-NI 列同样是 -O0）；开启优化后的数字见对应的 + -O2 / + -O3 行。第 5.2 节的 Provider 基准使用 -O3 构建，因此绝对吞吐更高。


### 6.2 大文件吞吐（MB/s）

| 配置 | 1 MB | 10 MB | 100 MB | 1 GB |
|---|---:|---:|---:|---:|
| AES（无优化） | 1.2 | 1.2 | 1.2 | 1.8 |
| `-O3` | 31.6 | 34.2 | 32.9 | 37.5 |
| `-O3` + OpenMP | 158.5 | 218.8 | 267.6 | 311.1 |
| AES-NI | 716.8 | 805.2 | 811.1 | 883.1 |
| AES-NI + `-O3` | **9487.7** | 7817.4 | 7227.8 | 8669.3 |
| AES-NI + OpenMP + `-O3` | 680.1 | 3583.5 | 13564.8 | **18298.0** |
| OpenSSL（单线程） | — | — | — | 7809.1 |
| OpenSSL + OpenMP | — | — | — | 15261.1 |

几点现象：

1. **AES-NI 是决定性的**：单线程 8.7 GB/s，是纯软件 `-O3` 的 230 倍左右；
2. **并行只在足够大时才划算**：AES-NI + OpenMP 在 1 MB 时只有 680 MB/s（远低于纯 AES-NI 的 9.5 GB/s），到 100 MB 才反超，1 GB 达到 18.3 GB/s；
3. 软件实现的 OpenMP 提升约 8 倍（37.5 → 311 MB/s），符合 16 线程的预期；
4. 自研 AES-NI + OpenMP（18.3 GB/s）略高于 OpenSSL + OpenMP（15.3 GB/s）。

> 注：表中未标注 -O2 / -O3 的列均为 **-O0** 构建（AES-NI 列同样是 -O0）；开启优化后的数字见对应的 + -O2 / + -O3 行。第 5.2 节的 Provider 基准使用 -O3 构建，因此绝对吞吐更高。


### 6.3 图形化分析

**OpenMP 优化对比**

![OpenMP 对比](../docs/images/openmp-comparison.png)

**AES-NI 优化对比**

![AES-NI 对比](../docs/images/aesni-comparison.png)

**关键优化对比（性能提升最显著的几组）**

![关键优化](../docs/images/key-optimizations.png)

**1 KB 小文件的并行化开销**

![1KB 对比](../docs/images/1kb-encryption-time.png)

![OpenMP 开销分析](../docs/images/openmp-overhead-1kb.png)

**1 GB 大文件对比**

![1GB 对比](../docs/images/1gb-encryption-time.png)

**加速比热力图（相对基准 AES）**

![加速比热力图](../docs/images/speedup-heatmap.png)

**按优化级别划分**

![按优化级别](../docs/images/by-optimization-level.png)

**加密时间与文件大小的线性关系**（12 种配置中有 11 种拟合系数接近 1，只有 AES-NI + OpenMP + O3 约为 1/2）

![线性关系](../docs/images/time-vs-size-linear.png)

### 6.4 三种并行方式的对比

本实验写了三种并行实现，思路差别很大：

| 实现 | 并行粒度 | 计数器偏移 | 每线程额外开销 | 1 GB 吞吐 |
|---|---|---|---|---:|
| [`OpenMP.cpp`](../src/OpenMP.cpp) | 每个 AES 块 | `base + block_index`（`CalculateCounter`） | 无（共享 key schedule，只读） | 311 MB/s（配 `-O3`） |
| [`AESNI-OpenMp.cpp`](../src/AESNI-OpenMp.cpp) | 每 4096 块一个 chunk | `iv_counter + chunkStart` | 无（直接使用共享 round keys） | 18.3 GB/s |
| [`Openssl-OpenMp.cpp`](../src/Openssl-OpenMp.cpp) | 文件固定切 16 段 | `iv + start_idx / 16`（大端 128 位加法） | 每线程新建 `EVP_CIPHER_CTX` 并 `EVP_EncryptInit_ex`（等于重做一次密钥扩展） | 15.3 GB/s |
| OpenSSL 单线程 | — | — | — | 7.8 GB/s |

`Openssl-OpenMp.cpp` 的做法是：先按线程数把文件均分成 16 段（向上对齐到 16 字节），每段计算自己的初始 IV（`iv + start_block`），然后每线程各自 `EVP_EncryptInit_ex` 后一次性 `EVP_EncryptUpdate` 处理整段。

分析：

1. OpenSSL 单线程已达 7.8 GB/s，16 线程只到 15.3 GB/s（约 1.95 倍），说明瓶颈已从 CPU 转到**内存带宽与线程调度**；
2. 自研 AES-NI 版本反而更快（18.3 GB/s），因为省掉了每线程创建 EVP 上下文与重复密钥扩展的开销，且 chunk 内保留 4 路 AES 流水；
3. 三者的计时都包含"并行区创建"这一固定成本，所以文件越小越吃亏——这正是 1 MB 时 AES-NI+OpenMP 反而慢于纯 AES-NI 的原因。

## 7. 正确性验证与两个已修复的缺陷

初版仅用"加密后能用同一程序解回原文"自测。但 **CTR 加解密互为逆运算，自洽并不等于符合 AES 标准**，只有与 OpenSSL 比密文才会暴露问题。Provider 化之后与 OpenSSL 逐一比对，发现并修复了两处：

1. **`RotWord` 方向错误**（`AES-128-CTR.cpp`、`OpenMP.cpp`）：原代码 `temp = (temp << 8) | (temp >> 24)` 在小端、按字节存放 key schedule 的布局下实际是右旋，导致从 `w4` 起密钥扩展全错。
   - 证据：零密钥零计数器时 `E(0)` 为 `f6c80a35…`，标准值应为 `66e94bd4…`；FIPS-197 C.1 向量也算错。
   - 修复：改为左旋 `(temp >> 8) | (temp << 24)`。
2. **`CalculateCounter` 丢失进位**（`OpenMP.cpp`）：逐字节加 `block_index` 后未传递 `sum >> 8` 的进位，计数器某字节为 `0xFF` 时 `IV + 1` 算错，表现为长度 ≥ 32 字节时密文与 OpenSSL 不一致。
   - 修复：改为标准进位传播 `carry = (carry >> 8) + (sum >> 8)`。

修复后的验证结果：4 个变体 × 720 项流式/分块/就地检查**全部通过**；1 KB / 100 KB / 1 MB / 3 MB+7 B 四种文件与 `openssl enc -aes-128-ctr` 的密文 MD5 完全一致。

## 8. 静态分析

用 Cppcheck 12.8 扫描各 `.cpp`，主要告警为指针未初始化、以及 `AES-128-CTR.cpp` 中同名类的重复定义。按报告修改后复扫，相关问题消除。

> 原始的安全分析截图未随仓库保存，如需可补充到 `docs/images/`。

## 9. 结论

1. 对 AES-128-CTR，**单优化方向的效果排序为**：AES-NI > `-O3` > OpenMP > `-O2`；
2. **小文件（1 KB）不适合并行**，硬件加速或编译优化都更划算；
3. **大文件**下 `AES-NI + OpenMP + -O3` 相对纯软件基准提升约 1.0×10⁴ 倍（1.8 MB/s → 18.3 GB/s）；
4. 加密时间与文件大小基本呈线性，说明实现没有随规模退化的隐藏开销；
5. 自研 AES-NI 实现达到 OpenSSL 的 85%–95%，加上 OpenMP 后可略超 OpenSSL 的并行方案。

## 10. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 6 个实现 | [`../src/`](../src/) |
| Provider 脚手架与测试 | [`../provider/`](../provider/README.md) |
| 原始实验数据（5 个工作表） | [`../data/data.xlsx`](../data/data.xlsx) |
| 数据绘图脚本 | [`../data/data_analysis.py`](../data/data_analysis.py)、[`../data/data_analysis_pro.py`](../data/data_analysis_pro.py) |
| 本报告总览图脚本 | [`../data/plot_summary.py`](../data/plot_summary.py) |
| 图表 | [`../docs/images/`](../docs/images/) |
