# 实验二：DES 算法 CBC 模式的 T 表法实现

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

用 C++ 实现 DES-CBC，通过预计算 T 表把 S 盒与 P 盒复合以提升吞吐，并与 OpenSSL 对照；同时演示查表实现面临的计时侧信道风险。

## 实现清单

| 文件 | 版本 | 说明 |
|---|---|---|
| [`src/DES-CBC.cpp`](src/DES-CBC.cpp) | 基准 | S 盒查表 + 逐位置换 |
| [`src/DES-T.cpp`](src/DES-T.cpp) | T 表 | 8×64 的 T 表，轮函数 8 次查表 |
| [`src/DES-T-Pro.cpp`](src/DES-T-Pro.cpp) | T 表优化 | 展开 16 轮，预计算 IP/FP/扩展表 |
| [`src/DES-CBC-Final.cpp`](src/DES-CBC-Final.cpp) | 最终版 | SP 表 + 半块旋转 |
| [`src/DES-OpenSSL.cpp`](src/DES-OpenSSL.cpp) | 对照 | OpenSSL `EVP_des_cbc` |
| [`provider/`](provider/README.md) | — | 4 个实现包装成 Provider，参照实现取自 **legacy provider** |

## 快速开始

```bash
g++ -O3 src/DES-T.cpp -o des_t.exe
```

Provider 适配层（含 legacy provider 参照）：

```powershell
cd provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe        # 168 项正确性比对
.\test_files.ps1      # 文件级 MD5 比对
.\bench_des.exe 2     # 同构吞吐基准
```

## 结果摘要

1 GB 输入：

| 版本 | 吞吐 | 相对查表法 |
|---|---:|---:|
| 查表法 | 3.2 MB/s | 1× |
| T 表法 | 57.1 MB/s | 17.9× |
| T 表优化 | 64.8 MB/s | 20.3× |
| 最终版 | 60.1 MB/s | 18.8× |
| OpenSSL DES-CBC | 83.1 MB/s | 26.0× |

T 表优化与最终版接近，均低于 OpenSSL 的 DES-CBC。

计时侧信道：同一明文、不同密钥的最大耗时差约 12 μs（相对较快者约 67%）；同一密钥下改变填充字节，耗时在 27–49 μs 之间波动。

## 验证

- Provider 流式/分块/填充开关比对：**168 项全部通过**；
- 文件级：1 KB / 100 KB / 1 MB / 3 MB+7 B 的密文 MD5 与 `openssl enc -des-cbc` 一致，且可正确解密。

## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 原始数据 | [`data/data.xlsx`](data/data.xlsx) |
| 总览图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| 图表 | [`docs/images/`](docs/images/) |
