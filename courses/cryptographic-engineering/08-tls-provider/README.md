# 实验八：在 TLS 1.3 中挂载自研密码原语

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 背景

第 08 讲的主题是“如何在 TLS 安全连接中使用自定制的加解密算法”。课程先讲 TLS 1.3 的记录层与握手、密码套件的正交化设计，再讲 OpenSSL 3 的 Provider 机制：**保持标准套件名不变，用属性查询把底层原语换成自己的实现**。业务场景是电力物联网的电表数据采集：端侧（Bob）上报遥测，网关（Alice）接收并入库，要求 mTLS、AEAD 通道与白名单授权。

## 本实验完成的工作

1. **重写 AES-128-GCM Provider**（`src/optimized/gcm_provider.hpp`）：
   - 解密校验 tag，失败返回 0；
   - 显式块计数器 + 遗留密钥流，部分块更新不复用计数器；
   - GHASH 改为 **PCLMUL + 4/8 块聚合**（预计算 H²…H⁸）；
   - AES-CTR 一次 8 块（AES-NI 流水）。
2. **TLS 1.3 两端命中自研 Provider**：`EVP_CIPHER_get0_provider` 输出 `AES-128-GCM <- custom_gcm`，握手、文件传输、SHA-256 校验全部成功。
3. **业务协议加固**：文件头带 SHA-256，边收边校验，`.part` 临时文件校验后原子 rename，回 ACK 后客户端才归档。
4. **SHA-256 与 RSA 的可行性结论**：SHA-NI 通过向量，但未注入 TLS；RSA 需要 keymgmt + signature，本实验给出边界。

## 结果（i5-12500H，OpenSSL 3.6.5）

| 项目 | 自研 | OpenSSL | 对比 |
|---|---:|---:|---|
| AES-128-GCM 16 KB | 1695 MB/s | 7219 MB/s | 0.23× |
| AES-128-GCM 1 MB | 1759 MB/s | 7344 MB/s | 0.24× |
| AES-128-GCM 8 MB | 1609 MB/s | 5942 MB/s | 0.27× |
| TLS 1.3 传输 32 MB | 428 MB/s | 546 MB/s | 0.78× |
| TLS 握手 | 3.00 ms | 3.96 ms | 接近 |

**结论**：PCLMUL 把 GCM 从约 0.9 GB/s 提升到约 1.7 GB/s（约 1.9 倍），TLS 吞吐提升到 OpenSSL 的约 0.78 倍，但**仍未超过 OpenSSL**。原因是本实现是 128 位 PCLMUL 的 C intrinsics 版本，而 OpenSSL 使用 VAES + VPCLMULQDQ（本机支持）的手写汇编与更激进的聚合/调度；要进一步逼近需要 AVX2/VAES 版 256 位实现或汇编级优化，本次未完成。

## 优化方法调研

- Intel 白皮书《Carry-Less Multiplication and Its Usage for Computing the GCM Mode》：GHASH 的 PCLMUL 乘法与归约；
- Linux 内核 `arch/x86/crypto/ghash-clmulni-intel_asm.S`：本实验 PCLMUL 归约的直接来源；
- OpenSSL `crypto/modes/asm/ghash-x86_64.pl` 与 `aesni-gcm-x86_64.pl`：8 块聚合、VAES/VPCLMULQDQ 调度；
- 本机 CPU 支持 `vaes`、`vpclmulqdq`，但 OpenSSL 的对应汇编未在 C 层直接可用。

## 快速开始

```bash
./build.sh
./verify.sh
```

`verify.sh` 依次运行 GCM 向量、SHA-256 向量与 TLS 1.3 端到端，通过时输出 `verification: ALL PASSED`。

## 目录

| 路径 | 内容 |
|---|---|
| `src/original/` | 原始项目（Alice/Bob、custom_crypto.hpp、TLS/SHA/ZUC 示例、IEC 104 解析） |
| `src/optimized/` | 改进后的 Provider、Alice/Bob、SHA-NI 源 |
| `tests/` | GCM 自检、SHA-256 向量 |
| `data/` | GCM/TLS 基准数据与绘图脚本 |
| `report/` | 实验报告（中文 / English） |

## 说明

- 环境：WSL2 Ubuntu 24.04、GCC 13、OpenSSL 3.6.5；
- 证书由 `src/original/generate_certs.sh` 生成，不随仓库提交；
- IEC 104 模拟器、数据库与前端属于业务侧，见 `src/original/` 与报告。
