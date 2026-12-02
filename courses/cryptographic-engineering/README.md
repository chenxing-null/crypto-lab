# 密码工程：实验 01–08

**简体中文** | [English](README.en.md)

> 课程：密码工程（Cryptographic Engineering）
>
> 返回：[crypto-lab](../../README.md)

该课程的实验是投入心血非常多的一个课程，在这个过程中学习到了很多密码学软件实现的知识和技能，由于在前期学习的过程中，并没有了解过openssl的provider机制，性能对比主要靠测试CPU的运行之间来裁定，此后在完成创新实验的时候了解到了openssl的该机制，在AI的辅助下完成了该功能的集成，进一步优化了实验测量结果。

每个实验包含可编译源码、实验报告、原始数据与图表；多数实验附带 OpenSSL 3 Provider 适配层，用于统一验证与基准测试。

## 实验进度

| # | 实验 | 关键技术 | 状态 |
|:---|:---|:---|:---|
| 01 | [AES-128-CTR 优化](01-aes-ctr/README.md) | OpenMP、AES-NI、Provider 基准测试 | ✅ 完成 |
| 02 | [DES-CBC T 表法](02-des-cbc/README.md) | T 表预计算、计时侧信道 | ✅ 完成 |
| 03 | [AES-128-ECB 比特切片](03-aes-bitsliced/README.md) | 布尔门电路 S 盒、常数时间 | ✅ 完成 |
| 04 | [AES-128-ECB GPU 实现](04-aes-gpu/README.md) | CUDA、常量/共享内存、Provider | ✅ 完成 |
| 05 | [SM4 的 AES-NI 实现](05-sm4-aesni/README.md) | 同构映射、AES-NI、8 块流水 | ✅ 完成 |
| 06 | [RSA 与蒙哥马利模幂](06-rsa-montgomery/README.md) | CRT、窗口法、双线程、Provider | ✅ 完成 |
| 07 | [SHA-NI 加速 SHA-256](07-sha256-ni/README.md) | SHA 扩展指令、Digest Provider | ✅ 完成 |
| 08 | [TLS 1.3 自研 Provider](08-tls-provider/README.md) | Provider 注入、AES-GCM、完整性校验 | ✅ 完成 |

## 与 OpenSSL 的对比

本机（i5-12500H，OpenSSL 3.4.1）按同口径（EVP/Provider、随机数据）复核后，**确实优于 OpenSSL** 的是：

| 实验 | 本实现 | OpenSSL | 结果 |
|---|---:|---:|---|
| 05 SM4-ECB（AES-NI） | ~500 MB/s | ~165 MB/s | **约 3.0 倍** |
| 01 AES-128-CTR（AES-NI + 16 线程） | 22.4 GB/s（8 MB） | 10.2 GB/s（单线程） | 约 2.2 倍（线程数不同） |
| 01 同上，同样 16 线程切分 | 18.3 GB/s（1 GB） | 15.3 GB/s | 约 1.2 倍（同口径） |

其余实验未超过 OpenSSL：SHA-256（SHA-NI）1934 vs 1921 MB/s 基本持平；RSA 0.68 vs 0.445 ms/op、GPU AES 10.3 vs 12.7 GB/s 更慢。DES-CBC 复核后低于 OpenSSL（约 60–65 vs 83 MB/s），不计入；08 的 AES-GCM 约 1.7 GB/s（OpenSSL 6–7 GB/s，0.23–0.27×），TLS 传输约 0.78×，同样未超过。

## 实验目录结构

多数实验采用同一套布局（实验八为 Linux 布局：Provider 位于 `src/optimized/`，使用 `build.sh` / `verify.sh`）：

```
01-aes-ctr/
├─ src/            实现源码
├─ provider/       OpenSSL 3 Provider（构建、自检、基准）
├─ data/           原始数据与绘图脚本
├─ report/         实验报告（中文 / English）
├─ docs/images/    图表
├─ build.ps1       构建
└─ verify.ps1      验证
```

## 快速开始

以实验一为例：

```powershell
cd 01-aes-ctr\provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\run_speed.ps1
```

实验八（WSL/Linux）：

```bash
cd 08-tls-provider
./build.sh
./verify.sh
```

绘图：

```powershell
python 01-aes-ctr/data/plot_summary.py
```
