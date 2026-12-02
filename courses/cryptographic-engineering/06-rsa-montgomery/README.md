# 实验六：基于蒙哥马利算法的 RSA 实现与优化

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

在蒙哥马利模乘的基础上实现 RSA-2048，并针对私钥运算做优化：原实现用 2048 位私钥指数 `d` 逐位平方-乘、单线程；本实验加入 **CRT（中国剩余定理）拆分、4 位固定窗口、p/q 双线程并行**，并讨论"大数模幂能否并行化"。

## 原实现的瓶颈

- 私钥运算直接对 2048 位 `d` 做平方-乘：约 2048 次平方 + 约 1024 次乘法，每次都是 32 limb × 32 limb 的蒙哥马利模乘；
- 没有 CRT：d 的位长是 p、q 的两倍，模乘的 limb 数也是两倍，工作量约 **4 倍**；
- 没有窗口法：每一次"1"比特都要多一次模乘；
- 单线程：而 CRT 拆出的 p、q 两路天然独立。

## 优化点

1. **CRT**：`mp = c^dp mod p`、`mq = c^dq mod q`，再合成 `m = mq + q·(qinv·(mp−mq) mod p)`。模幂从 2048 位降到 1024 位（16 limb），理论工作量约 1/4；
2. **窗口法**：先做 4 位固定窗口（乘法约减 20%），再试 5 位滑动窗口（并行路径再快约 4–6%）；
3. **双线程并行**：p、q 两路互不依赖，各自一个线程，主线程等待后合成；
4. **专用平方（尝试后未启用）**：利用对称性把乘法次数减半，但逐项进位传播的开销更大，实测反而慢于"用乘法做平方"。

## 大数模幂能否并行化

- **单次模幂内部**：平方-乘/阶梯的每一步都依赖上一步结果，**无法把同一次模幂的平方并行**；窗口法的预计算表项彼此独立，可并行，但占比很小；
- **CRT**：p、q 两路完全独立，是最自然的并行点（本实验采用）；
- **批量场景**：多条消息、多个 RSA 操作可以跨消息并行，这是吞吐型并行；
- **字内并行**：CIOS 的进位链使 limb 级并行困难，多线程分块乘法的同步开销通常得不偿失。

所以结论是：**模幂本身是串行的，能并行的是"多个模幂"**——CRT 正好把一个私钥运算拆成两个。

## 结果（2048 位私钥运算，10 次平均）

| 路径 | 时间 (ms/op) | 相对 baseline |
|---|---:|---:|
| baseline（2048 位 d，逐位） | 3.50 | 1× |
| CRT + 4 位窗口，串行 | 0.92 | 3.80× |
| CRT + 4 位窗口 + 双线程 | 0.71 | 4.93× |
| CRT + 5 位滑动窗口，串行 | 0.88 | 3.98× |
| CRT + 5 位滑动窗口 + 双线程 | 0.68 | **5.15×** |
| OpenSSL `BN_mod_exp`（无 CRT） | 1.46 | 2.40× |

## 与 OpenSSL RSA-2048 的对比

| 实现 | ms/op | 相对 OpenSSL |
|---|---:|---:|
| OpenSSL RSA-2048（EVP_PKEY，无填充） | 0.445 | 1× |
| 本实现 baseline | 3.50 | 7.9× 慢 |
| 本实现 CRT + 滑窗 + 双线程 | 0.68 | 1.53× 慢 |
| 本实现 provider CRT | 0.84 | 1.89× 慢 |

> `openssl speed rsa2048` 交叉验证：6512 次私钥签名 / 3.02 s ≈ 0.464 ms/op，与上表一致。OpenSSL 用 CRT + 汇编（ADX/BMI2）实现，经过优化后本实现与它的差距从 7.9 倍缩小到约 1.5 倍。

## Provider

RSA 属非对称原语，OpenSSL provider 需要 keymgmt + asym_cipher；这里用 **KDF 接口**把模幂原语暴露为 `MONT-MODEXP`，供 EVP 统一调用与基准（详见 [`provider/`](provider/README.md)）：

- 普通模幂：与 `BN_mod_exp` **逐字节一致**；
- CRT 模式：解出明文，与原文一致；
- 吞吐：provider 普通模幂 3.55 ms/op，provider CRT 0.84 ms/op。

## 正确性验证

```powershell
.\build.ps1
.\verify.ps1
```

- `rsa_mont.exe`：baseline / CRT / CRT+并行 三条路径结果一致；
- `modexp_check.exe`：provider 与 OpenSSL BN 逐字节一致，CRT 解密还原明文。

## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 原始实现（MSVC） | [`src/rsa2048.c`](src/rsa2048.c) |
| 优化实现 | [`src/rsa_mont.cpp`](src/rsa_mont.cpp) |
| 数据 | [`data/results.csv`](data/results.csv) |
| 绘图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| 图表 | [`docs/images/`](docs/images/) |
