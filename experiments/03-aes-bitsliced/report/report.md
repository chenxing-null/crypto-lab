# 实验三：AES-128-ECB 的比特切片实现

> **简体中文** | [English](report.en.md)
>
> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

用**比特切片**实现 AES-128-ECB：把 S 盒写成布尔电路，在 64 个分组的比特平面上并行运算，得到无查表、常数时间的加密实现，并测量其正确性与性能。

具体内容：

1. 实现 64 路比特切片的 AES-128-ECB；
2. S 盒用 113 门布尔电路代替查表；
3. 对 1 KB / 1 MB / 10 MB / 100 MB / 1 GB 五档数据测加密时间；
4. 与 OpenSSL 的 AES-128-ECB 比对密文，验证正确性。

## 2. 实验原理

### 2.1 AES-128-ECB

128 位分组、128 位密钥、10 轮；每轮为字节代换（S 盒）、行移位、列混淆、轮密钥加，末轮省略列混淆。ECB 对各分组独立加密。

### 2.2 比特切片

把 64 个分组按位转置：128 个 64 位字，第 *i* 个字汇总所有分组的第 *i* 位。

![切片布局](../docs/images/bitslicing-transpose.png)

这样一条 64 位指令同时作用于 64 个分组，S 盒由布尔电路计算，全程没有依赖数据的访存，执行时间与密钥、明文无关。

## 3. 实验环境

- 操作系统：Windows 11
- 语言：C++17；编译器：GCC（MSYS2 UCRT64，`-O3`）
- 对照实现：OpenSSL 3.4.1（`openssl enc -aes-128-ecb`）
- 机器：16 逻辑核

## 4. 实现与文件结构

| 文件 | 作用 |
|---|---|
| [`src/slicing.h`](../src/slicing.h) | 字节视图 ↔ 128 个位平面的双向转置；轮密钥广播 |
| [`src/sbox.h`](../src/sbox.h) | 113 门布尔 S 盒；字节版与 64 路切片版 |
| [`src/shift_rows.h`](../src/shift_rows.h) | 16 字节位置的置换表 |
| [`src/mix_columns.h`](../src/mix_columns.h) | GF(2⁸) 乘 2 的位运算实现与列组合 |
| [`src/add_round_key.h`](../src/add_round_key.h) | 128 个位平面异或 |
| [`src/key_expansion.h`](../src/key_expansion.h) | AES-128 密钥扩展与轮密钥切片 |
| [`src/aes_encryptor.h`](../src/aes_encryptor.h) | 单批（≤64 分组）加密流程 |
| [`src/large_file_aes_encryptor.h`](../src/large_file_aes_encryptor.h) | 大文件按 64 分组分批 |
| [`src/main.cpp`](../src/main.cpp) | 文件读写、随机密钥、PKCS#7 填充、计时 |

密钥扩展仍在字节域完成（用同一套布尔 S 盒），完成后把 11 组轮密钥切成位平面并广播到 64 个 lane。

## 5. 测试方法

### 5.1 原始方法

程序读入文件、补 PKCS#7 填充，`high_resolution_clock` 只圈住加密过程，输出每个文件的毫秒数与平均值；密钥随机生成并写入 `key/`。

### 5.2 改进方法：固定密钥对照 OpenSSL

[`verify.ps1`](../verify.ps1) 读取程序输出的密钥，用 `openssl enc -aes-128-ecb -K <key> -nopad` 对填充后的明文生成参照密文，比较 MD5；再用 OpenSSL 解密本程序的密文，确认还原为填充后明文。

### 5.3 验证方法

1. 4 种文件大小（1 KB / 100 KB / 1 MB / 3 MB+7 B）的密文 MD5 与 OpenSSL 一致；
2. 解密检查：OpenSSL 解出的内容等于填充后的明文；
3. Provider 封装：`provider/` 中把实现包装为 `AES-128-ECB-BIT`，`selftest.exe` 与 OpenSSL 逐字节比对 38 项。

## 6. 实验结果与分析

![总览](../docs/images/overview.png)

| 文件 | 加密时间 (ms) | 吞吐 (MB/s) | 每 MB 耗时 (ms) |
|---|---:|---:|---:|
| 1 KB | 0.07 | 14.0 | 71.7 |
| 1 MB | 61.75 | 16.2 | 61.8 |
| 10 MB | 626.51 | 16.0 | 62.7 |
| 100 MB | 6221.71 | 16.1 | 62.2 |
| 1 GB | 65008.24 | 15.8 | 63.5 |

分析：

1. **线性**：时间与文件大小严格成正比（对数坐标下为直线），每 MB 约 62 ms，说明批处理与还原开销没有随规模增长；
2. **吞吐稳定**：除 1 KB 受启动开销影响偏低外，各档吞吐都在 16 MB/s 左右；
3. **常数时间**：布尔电路不含数据相关分支与查表，加密时间不随密钥或明文变化——这正是比特切片相对 T 表法（实验二）的核心优势；
4. **性能取舍**：16 MB/s 远低于 AES-NI 的 GB/s 级，但比特切片的目标是抗侧信道与硬件友好，而非峰值吞吐。

## 7. 验证结果

| 验证项 | 结果 |
|---|---|
| 4 种文件大小的密文 MD5 与 OpenSSL 比对 | **4/4 完全一致** |
| 用 OpenSSL 解密本程序密文 | **4/4 正确还原填充后明文** |
| Provider（EVP）逐字节比对 | **38 项全部通过** |

## 8. 结论

1. 用 113 门布尔 S 盒 + 64 路位平面，实现了无查表的 AES-128-ECB；
2. 与 OpenSSL 逐字节一致，验证了切片、轮函数与填充均正确；
3. 吞吐约 16 MB/s，时间随规模线性增长，且与密钥/明文无关；
4. 比特切片以吞吐换取常数时间，是抗计时侧信道的软件实现路线，也适合映射到硬件。

## 9. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 11 个实现文件 | [`../src/`](../src/) |
| 原始数据 | [`../data/data.xlsx`](../data/data.xlsx) |
| 原始分析脚本 | [`../data/data_analysis.py`](../data/data_analysis.py) |
| 总览图脚本 | [`../data/plot_summary.py`](../data/plot_summary.py) |
| 图表 | [`../docs/images/`](../docs/images/) |
| 构建与验证 | [`../build.ps1`](../build.ps1)、[`../verify.ps1`](../verify.ps1) |
