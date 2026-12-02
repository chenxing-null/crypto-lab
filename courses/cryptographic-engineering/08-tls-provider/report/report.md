# 实验八：在 TLS 1.3 中挂载自研密码原语

> **简体中文** | [English](report.en.md)
>
> 源码、测试与数据在本目录；概览见 [README.md](../README.md)。

## 1. 背景

第 08 讲从 TCP/IP 的内生安全缺陷讲到 TLS 1.3：记录层负责分片与 AEAD 封装，握手层完成套件协商、证书认证与密钥派生；TLS 1.3 把密钥交换与认证移到扩展，套件只剩 AEAD + HKDF 哈希。

课程的核心工程问题是：**已经写出更优的原语，如何在不改 OpenSSL 源码、不改标准套件名的前提下用进 TLS？** 答案是 Provider：把自研实现注册成标准算法名，用属性查询（property query）让它优先命中。

业务场景是电力物联网的电表数据采集：端侧（Bob）周期上报电压/电流，网关（Alice）接收并入库；威胁包括窃听、篡改读数、伪造终端与重放，因此需要 mTLS、AEAD 通道与应用层白名单。

## 2. 本次工作

原项目已经用 Provider 替换了 AES-GCM 并跑通 TLS 文件传输，但只覆盖服务端、实现存在功能缺口。本次聚焦：

1. 重写 AES-128-GCM Provider：tag 校验、计数器、PCLMUL GHASH；
2. TLS 两端都命中自研 Provider，并验证握手与传输；
3. 上传协议加 SHA-256、ACK、原子落盘；
4. 验证 SHA-256、RSA 能否进入 TLS 1.3。

## 3. Provider 注入方式

```c
OSSL_PROVIDER_add_builtin(NULL, "custom_gcm", custom_gcm_provider_init);
OSSL_PROVIDER_load(NULL, "custom_gcm");
OSSL_PROVIDER_load(NULL, "default");
EVP_set_default_properties(NULL, "?provider=custom_gcm");
```

启动时打印实际命中：

```
[provider] AES-128-GCM <- custom_gcm
[custom-gcm] provider is in use
```

TLS 1.3 套件固定 `TLS_AES_128_GCM_SHA256`，握手、证书校验、文件传输全部成功。

## 4. AES-128-GCM 的实现与优化

- **CTR**：8 块一批，AES-NI 流水；显式 64 位块计数器与遗留密钥流，部分块跨 update 不复用计数器；
- **GHASH**：从 8 位表法改为 **PCLMUL**：
  - 块先做字节序翻转；
  - 用 3 次 `pclmulqdq` 做 128×128 乘法，按 Intel 的两阶段归约（`0xc2` 常量）；
  - 预计算 H²…H⁸，一次处理 8 块，把依赖链摊开；
- **tag**：解密 `final` 用 `CRYPTO_memcmp` 比较，失败返回 0；
- **参数**：实现 DUPCTX、gettable/settable params，并修正 OpenSSL 3.6 对 keylen/ivlen/taglen 的类型读取。

## 5. 业务链路

- mTLS：自建 CA 签发服务端/客户端证书，双向校验；
- 上传头带 32 字节 SHA-256；
- Alice 边收边算摘要，写 `.part`，校验通过后原子 `rename` 并回 `'1'`，失败回 `'0'`；
- Bob 收到 ACK 才归档；
- IEC 104 模拟器、数据库解析与前端沿用原项目（`src/original/`）。

## 6. 正确性

- NIST GCM 向量 1、2 通过；
- 12 组随机数据与 OpenSSL 的密文/tag 逐字节一致，分块 1/8/15 字节、原地解密均通过；
- 篡改 tag 被拒绝；
- TLS 端到端通过，服务端输出 `SHA-256 verified`。

## 7. 性能与差距

| 项目 | 自研 | OpenSSL | 比值 |
|---|---:|---:|---:|
| AES-128-GCM 16 KB | 1695 MB/s | 7219 MB/s | 0.23× |
| AES-128-GCM 1 MB | 1759 MB/s | 7344 MB/s | 0.24× |
| AES-128-GCM 8 MB | 1609 MB/s | 5942 MB/s | 0.27× |
| TLS 1.3 传输 32 MB | 428 MB/s | 546 MB/s | 0.78× |
| TLS 握手 | 3.00 ms | 3.96 ms | 接近 |

PCLMUL 把 GCM 从约 0.9 GB/s 提升到约 1.7 GB/s（约 1.9 倍），TLS 提升到 OpenSSL 的约 0.78 倍，但仍未超过。

**差距来源**：

1. 本实现是 128 位 PCLMUL 的 C intrinsics，OpenSSL 用 **VAES + VPCLMULQDQ**（本机支持）的 256 位手写汇编；
2. OpenSSL 的 GHASH 聚合与 AES-CTR 调度经过汇编级流水安排，C 版本难以达到同样 ILP；
3. 未做 H 幂的预计算表与多块交织的极致调优。

## 8. SHA-256 与 RSA

**SHA-256**：SHA-NI 实现通过 `abc` 向量并与 OpenSSL 一致；注入 TLS 时受 OpenSSL 3.6 digest 的参数/属性机制限制，最终 TLS transcript 使用 OpenSSL 内置 SHA-256（本身已 SHA-NI）。实验七的 Provider 保留为独立实现。

**RSA**：TLS 1.3 的 CertificateVerify 用 RSA-PSS，证书链验证也用 RSA；替换模幂必须同时实现 `OSSL_OP_KEYMGMT` 与 `OSSL_OP_SIGNATURE`，否则链验证失败。本实验未替换，给出边界。

## 9. 优化方法调研

- Intel 白皮书 *Carry-Less Multiplication and Its Usage for Computing the GCM Mode*：PCLMUL 乘法与 GHASH 归约；
- Linux 内核 `arch/x86/crypto/ghash-clmulni-intel_asm.S`：本实验归约的直接来源；
- OpenSSL `ghash-x86_64.pl` / `aesni-gcm-x86_64.pl`：8 块聚合与 VAES/VPCLMULQDQ 调度；
- 本机 `vaes`、`vpclmulqdq` 均支持，但未在 C 层使用 256 位 intrinsic。

## 10. 结论与后续

- TLS 1.3 + 自研 AEAD + 完整性校验的完整链路已打通并可复现；
- PCLMUL 带来约 1.9 倍提升，但性能仍低于 OpenSSL，**没有达到“比 OpenSSL 更优”的目标**；
- 后续：VAES/VPCLMULQDQ 256 位实现、SHA 完整注入、RSA keymgmt/signature、业务侧异步解析与授权。

## 11. 复现

```bash
./build.sh
./verify.sh
```

环境：WSL2 Ubuntu 24.04、GCC 13、OpenSSL 3.6.5。原始实现与证书脚本在 `src/original/`。
