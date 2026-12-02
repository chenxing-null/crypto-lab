# 实验二：DES 算法 CBC 模式的 T 表法软件实现

> **简体中文** | [English](report.en.md)
>
> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

用 C++ 实现 DES-CBC，并通过预计算 T 表把 S 盒与 P 盒复合，减少每轮的查表与置换开销；在相同数据规模下与普通查表实现对比，最后分析查表实现面临的**计时侧信道**风险。

具体内容：

1. 实现基准 DES（S 盒逐项查表 + 通用置换）；
2. 实现 T 表版本：8 张 64 项的 T 表，每表把 6 bit 输入直接映射为 32 bit 轮输出；
3. 对 1 KB / 1 MB / 10 MB / 100 MB / 1 GB 五档数据测加密时间；
4. 与 OpenSSL 的 DES-CBC 比对密文，验证正确性；
5. 用同一明文、不同密钥测量加密耗时差异，演示计时侧信道。

## 2. 实验原理

- **DES**：64 位分组、56 位有效密钥、16 轮 Feistel 结构，每轮含扩展置换、S 盒代换、P 置换与轮密钥异或。
- **CBC 模式**：每个明文块先与前一密文块异或再加密，首块使用 IV；需要填充（本实现用 PKCS#7）。
- **T 表法**：把 S 盒与 P 盒复合预计算成 8 张表，每张 64 项、每项 32 bit；轮函数只需 8 次查表和 7 次异或，省去逐位 P 置换。
- **计时侧信道**：查表访问的 cache 行为依赖索引（即依赖密钥与数据），不同密钥可能带来可测量的时间差异。

## 3. 实验环境

- 操作系统：Windows 11
- 语言：C++；编译器：GCC（MSYS2 UCRT64，`-O3`）
- 对照实现：OpenSSL 3.4.1（DES 位于 **legacy provider**）
- 机器：16 逻辑核

> OpenSSL 3 的 default provider 已不再提供 DES-CBC，需要显式加载 legacy provider；本实验的对照与适配层均基于这一点。

## 4. 实现与文件结构

| 文件 | 版本 | 说明 |
|---|---|---|
| [`src/DES-CBC.cpp`](../src/DES-CBC.cpp) | 基准 | S 盒查表 + 逐位置换，作为对照 |
| [`src/DES-T.cpp`](../src/DES-T.cpp) | T 表 | 构造 8×64 的 T 表，轮函数为 8 次查表 |
| [`src/DES-T-Pro.cpp`](../src/DES-T-Pro.cpp) | T 表优化 | 展开 16 轮、预计算 IP/FP/扩展表 |
| [`src/DES-CBC-Final.cpp`](../src/DES-CBC-Final.cpp) | 最终版 | OpenSSL 风格：SP 表 + 旋转的半块 |
| [`src/DES-OpenSSL.cpp`](../src/DES-OpenSSL.cpp) | 对照 | 直接调用 OpenSSL `EVP_des_cbc` |
| [`provider/`](../provider/README.md) | — | 把 4 个自研实现包装成 OpenSSL 3 Provider，并加载 legacy provider 作参照 |

编译示例：

```bash
g++ -O3 src/DES-T.cpp -o des_t.exe
g++ -O3 src/DES-CBC.cpp -o des_cbc.exe
```

## 5. 测试方法

### 5.1 原始方法

读入整个文件 → `chrono` 圈住 CBC 加密 → 输出耗时。计时不含 key/iv 生成与 T 表预计算。

### 5.2 Provider + legacy Provider 适配层

把 4 个自研实现包装成 Provider（算法名 `DES-CBC-SW` / `-T` / `-TPRO` / `-FINAL`），CBC 链式与 PKCS#7 填充在包装层完成；参照实现从 **legacy provider** 取得：

```powershell
cd courses/cryptographic-engineering/02-des-cbc/provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe        # 168 项正确性比对
.\test_files.ps1      # 文件级 MD5 比对
.\bench_des.exe 2     # 同构吞吐基准
```

说明：`openssl speed` 在读取非原生 provider 的 keylen 时存在兼容问题（其内部用 `size_t` 构造参数、却用 `get_int` 读取），因此自研变体改用进程内基准 `bench_des`，与 legacy DES-CBC 走完全相同的 EVP 调用序列，保证口径一致。

### 5.3 验证方法

1. 4 个变体与 legacy DES-CBC 逐字节比对：长度 0/1/7/8/9/15/16/17/31/64/1000/65536，填充开/关，一次性/3 字节/7 字节分块，共 168 项；
2. 文件级：1 KB / 100 KB / 1 MB / 3 MB+7 B 的密文 MD5 与 `openssl enc -des-cbc` 一致。

## 6. 实验结果与分析

![总览](../docs/images/overview.png)

左：查表法与 T 表法吞吐随数据规模的变化；中：1 GB 输入下各版本吞吐；右：同一明文、两种密钥的加密耗时。

### 6.1 查表法 vs T 表法

| 数据规模 | Table | T-Table | 加速比 |
|---|---:|---:|---:|
| 1 KB | 2.93 MB/s | 25.6 MB/s | 8.7× |
| 1 MB | 3.53 MB/s | 59.9 MB/s | 17.0× |
| 10 MB | 3.53 MB/s | 64.3 MB/s | 18.2× |
| 100 MB | 3.56 MB/s | 64.9 MB/s | 18.2× |
| 1 GB | 3.2 MB/s | 57.1 MB/s | 17.9× |

T 表法把每轮 8 次 S 盒查表 + 32 位 P 置换合并为 8 次 32 位查表，稳定带来约 **18 倍**提升；大文件下两者吞吐都不再随规模变化，说明开销已经固定。

### 6.2 1 GB 输入下的各版本

| 版本 | 时间 (s) | 吞吐 (MB/s) |
|---|---:|---:|
| Table | 320.0 | 3.2 |
| T-Table | 17.9 | 57.1 |
| T-Table-pro | 15.8 | 64.8 |
| Final | 17.0 | 60.1 |
| OpenSSL | 12.3 | 83.1 |

T 表优化与最终版性能接近（约 65 / 60 MB/s），均低于 OpenSSL 的 DES-CBC（约 83 MB/s）。表中为多次测量的平均值，机器负载会带来约 10% 的波动。

### 6.3 图形化分析

**查表法与 T 表法对比**

![T 表对比](../docs/images/table-vs-ttable-comparison.png)

**趋势图**

![T 表趋势](../docs/images/table-vs-ttable-trend.png)

**1 GB 性能对比**

![1GB 对比](../docs/images/1gb-comparison.png)

## 7. 计时侧信道攻击

### 7.1 实验设计

DES-CBC 的 T 表法虽然快，但每轮查表的表项索引由密钥与数据共同决定，cache 命中情况因而与密钥相关。设计两组对照：

1. **同明文、不同密钥**：固定 10 条 1 KB 明文，分别用密钥 `(0,0)` 与 `(f,f)` 加密，记录耗时；
2. **同密钥、不同字节模式**：用 16 种填充字节构造 1 KB 数据，观察耗时随字节模式的变化。

每个样本重复测量取平均，单位 μs。

### 7.2 测量结果

| 明文 | key (0,0) | key (f,f) | 差值 |
|---|---:|---:|---:|
| message1 | 21 | 32 | 11 |
| message2 | 21 | 27 | 6 |
| message3 | 30 | 18 | 12 |
| message4 | 10 | 14 | 4 |
| message5 | 11 | 11 | 0 |
| message6 | 20 | 13 | 7 |
| message7 | 18 | 24 | 6 |
| message8 | 14 | 13 | 1 |
| message9 | 14 | 14 | 0 |
| message10 | 26 | 26 | 0 |

- 最大差值 12 μs；相对较快的一次（18 μs）达到 **约 67%**，相对较慢的一次约 40%；
- 10 组中有 3 组无差异，说明泄漏并非必然出现，而是取决于具体密钥/数据落在哪些表项上。

字节模式测试（`/x00` 至 `/xff` 填充，1 KB）：

| 填充 | 时间 (μs) | 填充 | 时间 (μs) |
|---|---:|---|---:|
| 0x00 | 30 | 0x88 | 27 |
| 0x11 | 27 | 0x99 | 32 |
| 0x22 | 49 | 0xaa | 43 |
| 0x33 | 44 | 0xbb | 27 |
| 0x44 | 32 | 0xcc | 43 |
| 0x55 | 42 | 0xdd | 38 |
| 0x66 | 27 | 0xee | 30 |
| 0x77 | 33 | 0xff | 41 |

同一密钥下，仅改变填充字节，耗时在 27–49 μs 之间波动（约 1.8 倍），进一步说明时间与数据相关。

### 7.3 分析

1. 计时差异的来源是 **cache 行命中率**：T 表共 512 项（8×64，每项 4 字节），访问集中在少数 cache 行时更快；
2. 差值可达数十个百分点，足以在大量样本下区分密钥猜测，属于典型的 cache-timing 泄漏；
3. 防御方向：常数时间实现（位切片/逻辑门电路，见实验三）、表项随机化或掩码；
4. 本实验的复现脚本与数据均在 `provider/` 与 `data/` 中，可自行调整密钥复测。

## 8. 验证结果

| 验证项 | 结果 |
|---|---|
| Provider 流式/分块比对（4 变体 × 长度 × 分块 × 填充开关） | **168 项，全部通过** |
| 文件级 MD5（1 KB / 100 KB / 1 MB / 3 MB+7 B） | **16/16 与 OpenSSL 一致**，且可正确解密 |

## 9. 结论

1. T 表法把 DES-CBC 吞吐从约 3.2 MB/s 提升到约 57 MB/s（**约 18 倍**），是分组密码软件优化的经典手段；
2. 进一步优化（预计算 IP/FP、展开轮、SP 表 + 半块旋转）把吞吐提升到约 60–65 MB/s，但仍低于 OpenSSL 的 DES-CBC（约 83 MB/s）；
3. 查表实现的性能提升以 **计时侧信道** 为代价：同明文不同密钥可产生最高约 67% 的时间差异；
4. 要同时获得高性能与抗侧信道，需要常数时间实现（实验三的比特切片正是为此）。

## 10. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 5 个实现 | [`../src/`](../src/) |
| Provider 适配层（含 legacy provider 参照） | [`../provider/`](../provider/README.md) |
| 原始数据（T 表法 / 侧信道） | [`../data/data.xlsx`](../data/data.xlsx) |
| 数据绘图脚本 | [`../data/data_analysis_1.py`](../data/data_analysis_1.py)、[`../data/data_analysis_2.py`](../data/data_analysis_2.py) |
| 总览图脚本 | [`../data/plot_summary.py`](../data/plot_summary.py) |
| 图表 | [`../docs/images/`](../docs/images/) |
