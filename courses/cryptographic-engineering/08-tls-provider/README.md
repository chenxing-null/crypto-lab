# 实验八：把自研密码原语并入 TLS 1.3

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

把课程实验一至七的自研原语通过 OpenSSL 3 Provider 注入 TLS 1.3，并落到 IEC 104 电力数据上传这一真实业务场景：客户端（Bob）周期性上传遥测文件，服务端（Alice）接收、校验并落盘。

## 本实验完成的工作

1. **重写 AES-128-GCM Provider**（`src/optimized/gcm_provider.hpp`）：解密校验 tag、显式计数器、8 位表 GHASH、8 路 AES-NI；
2. **TLS 1.3 两端均命中自研 Provider**：`EVP_CIPHER_get0_provider` 显示 `AES-128-GCM <- custom_gcm`，握手与文件传输成功；
3. **业务协议加固**：文件头带 SHA-256，Alice 边收边校验、原子 rename 后回 ACK，Bob 收到 ACK 才归档；
4. **SHA-256 与 RSA 的可行性验证**：SHA-NI 通过向量；RSA 需要 keymgmt + signature，给出结论；
5. 原始项目代码保留在 `src/original/`。

## 结果（i5-12500H，OpenSSL 3.6.5）

| 项目 | 自研 | OpenSSL | 结论 |
|---|---:|---:|---|
| AES-128-GCM（8 MB） | 884 MB/s | 6567 MB/s | 慢（GHASH 表法受限） |
| TLS 1.3 批量传输（32 MB） | 310 MB/s | 509 MB/s | 慢 |
| TLS 握手 | 3.65 ms | 3.00 ms | 接近 |

**结论**：TLS 1.3 + 自研 AEAD + 完整性校验的链路已打通并可复现；性能尚未超过 OpenSSL，瓶颈在 GHASH（PCLMUL 版本未完成），报告中有分析。

## 快速开始

```bash
./build.sh
./verify.sh
```

全部通过时输出 `verification: ALL PASSED`。

## 目录

| 路径 | 内容 |
|---|---|
| `src/original/` | 课程原始实现（Alice/Bob、custom_crypto.hpp、TLS/SHA/ZUC 示例、IEC 104 解析） |
| `src/optimized/` | 改进后的 Provider、Alice/Bob、SHA-NI 源 |
| `tests/` | GCM 自检、SHA-256 向量 |
| `data/` | GCM/TLS 基准数据与绘图脚本 |
| `report/` | 实验报告（中文 / English） |

## 说明

- 环境：WSL2 Ubuntu 24.04、GCC 13、OpenSSL 3.6.5；
- 证书由 `src/original/generate_certs.sh` 生成，不随仓库提交；
- IEC 104 模拟器、数据库与前端属于业务侧，见 `src/original/` 与报告第 7 节。
