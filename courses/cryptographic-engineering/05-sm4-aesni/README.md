# 实验五：基于 AES-NI 的 SM4 实现

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

利用 **SM4 与 AES 的 S 盒在 GF(2⁸) 上仿射等价（同构）** 这一性质，用 AES-NI 的 `AESENCLAST` 完成 SM4 的字节代换，在不查表的情况下加速 SM4-ECB，并与查表法、OpenSSL 对比。

## 为什么能用 AES-NI 算 SM4

SM4 与 AES 的 S 盒都是"GF(2⁸) 求逆 + 仿射变换"：

```
S_r(x) = A_r · Inv_r(x) + C_r        （AES）
S_m(x) = A_m · Inv_m(A_m·x + C_m) + C_m   （SM4）
```

两个 GF(2⁸) 之间存在同构 `T`（双射且保持运算），于是 `Inv_m = T⁻¹ ∘ Inv_r ∘ T`，SM4 的 S 盒可以写成

```
S_m(x) = P · S_r(Q·x + R) + S
```

即：前处理 `Q·x + R` → 一条 `AESENCLAST` → 后处理 `P·v + S`。`Q`、`P` 是 8×8 线性变换，用 `PSHUFB` 查表实现；`AESENCLAST` 的 ShiftRows 副作用用一次 `PSHUFB` 抵消。

**详细推导、指令序列与 8 块流水**见[报告第 2 节](report/report.md#2-实验原理)。

## 实现版本

| 版本 | 文件 | S 盒 | 并行度 |
|---|---|---|---|
| 查表法 | [`src/sm4.cpp`](src/sm4.cpp) | 256 项查表 | 4 块 |
| AES-NI | [`src/aesni-sm4.cpp`](src/aesni-sm4.cpp) | `AESENCLAST` | 4 块 |
| 最终版 | [`src/finalfinal.cpp`](src/finalfinal.cpp) | `AESENCLAST` | **8 块流水** |

## 结果（最小时间，5 次取小）

| 大小 | 查表法 | AES-NI 4 块 | 最终版 8 块 |
|---|---:|---:|---:|
| 1 MB | 8.897 ms | 4.211 ms | 2.891 ms |
| 100 MB | 853.4 ms | 365.0 ms | 276.8 ms |
| 1 GB | 8728.3 ms | 3058.5 ms | 3058.5 ms |

1 GB 下 AES-NI 约为查表法的 **2.85 倍**；中小文件 8 块流水再快 1.3–1.5 倍（1 GB 受内存带宽限制，两者趋同）。

Provider 基准（1 MB，随机数据）：查表 122 MB/s、AES-NI 339 MB/s、最终版 505 MB/s、OpenSSL `SM4-ECB` 166 MB/s。

## 正确性验证

```powershell
.\build.ps1
.\verify.ps1
```

- 3 个版本 × 4 种大小，密文 MD5 与 `openssl enc -sm4-ecb` **12/12 一致**；
- Provider：`selftest.exe` **114 项全部通过**，文件级 **12/12**。

## Provider

[`provider/`](provider/README.md) 把三个版本包装成 `SM4-ECB-REF` / `SM4-ECB-AESNI` / `SM4-ECB-FINAL`，可直接用 EVP 或 `openssl enc` 调用。

## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 原始数据 | [`data/data.xlsx`](data/data.xlsx)、[`data/final_data.xlsx`](data/final_data.xlsx) |
| 总览图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| 图表 | [`docs/images/`](docs/images/) |
