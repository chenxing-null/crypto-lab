# 实验八：把自研密码原语并入 TLS 1.3

> **简体中文** | [English](report.en.md)
>
> 源码、测试与数据均在本目录；概览见 [README.md](../README.md)。

## 1. 目标与场景

课程前七个实验完成了 AES、DES、SM4、RSA、SHA-256 等原语的软件优化。本实验把这些原语通过 OpenSSL 3 Provider 注入 TLS 1.3，并落到 IEC 104 电力遥测文件上传场景：Bob 周期上传，Alice 接收、校验、落盘，数据库侧解析入库。

## 2. 原项目与本次工作

原始项目已经完成 Provider 注入与 TLS 文件传输，但只覆盖 AES-GCM，且实现中存在功能缺口。本次工作聚焦四件事：

1. 重写 AES-128-GCM Provider，补齐 tag 校验、计数器管理与 Provider 参数；
2. 让 TLS 1.3 两端都真正命中自研 Provider，并验证握手与传输；
3. 给上传协议加 SHA-256 完整性校验与 ACK，落盘改为临时文件 + 原子 rename；
4. 验证 SHA-256、RSA 能否进入 TLS 1.3，给出结论与边界。

## 3. AES-128-GCM Provider 的实现

- **CTR**：一次处理 8 个块，利用 AES-NI 的流水；显式维护 64 位块计数器与遗留密钥流，部分块跨 update 时不重复计数器；
- **GHASH**：预计算 16×256 个 128 位表项（64 KB），每块 16 次查表异或；解密时先对密文做 GHASH，再原地解密，避免原地操作把明文当密文；
- **tag**：解密 `final` 用 `CRYPTO_memcmp` 与对端 tag 比较，失败返回 0；
- **参数**：实现 DUPCTX、gettable/settable params，并按 OpenSSL 的实际读写类型返回 keylen/ivlen/taglen 等参数。

## 4. TLS 1.3 集成

两端启动时注册 builtin Provider：

```c
OSSL_PROVIDER_add_builtin(NULL, "custom_gcm", custom_gcm_provider_init);
OSSL_PROVIDER_load(NULL, "custom_gcm");
OSSL_PROVIDER_load(NULL, "default");
EVP_set_default_properties(NULL, "?provider=custom_gcm");
```

应用启动时用 `EVP_CIPHER_get0_provider()` 打印实际命中：

```
[provider] AES-128-GCM <- custom_gcm
[custom-gcm] provider is in use
```

TLS 1.3 的套件固定为 `TLS_AES_128_GCM_SHA256`；握手、证书校验、文件传输全部成功。

## 5. 正确性与性能

正确性：

- NIST GCM 测试向量 1、2 通过；
- 12 组随机数据与 OpenSSL 的密文/tag 逐字节一致，分块 1/8/15 字节与原地解密均通过；
- 篡改 tag 被拒绝；
- TLS 端到端：文件 SHA-256 校验通过，落盘内容一致。

性能（i5-12500H，OpenSSL 3.6.5）：

| 项目 | 自研 | OpenSSL |
|---|---:|---:|
| AES-128-GCM 16 KB | 404 MB/s | 6814 MB/s |
| AES-128-GCM 1 MB | 864 MB/s | 7754 MB/s |
| AES-128-GCM 8 MB | 884 MB/s | 6567 MB/s |
| TLS 1.3 传输 32 MB | 310 MB/s | 509 MB/s |
| TLS 握手 | 3.65 ms | 3.00 ms |

**分析**：AES-CTR 部分不是瓶颈，GHASH 的 64 KB 表在每块 16 次随机查表，L2 延迟主导；要接近 OpenSSL 需要 PCLMUL 或 4-bit 小表 + 移位，本次未完成。TLS 吞吐约为 OpenSSL 的 0.61 倍，与 GCM 单次基准的比例一致。

## 6. SHA-256 与 RSA 的可行性

**SHA-256（SHA-NI）**：实验七的 SHA-NI 实现单独验证通过（`abc` 向量、与 OpenSSL 一致）。把它并入 TLS 时需要同时提供 digest 的 DUPCTX 与正确的参数类型；本实验尝试后，OpenSSL 3.6 的 TLS 记录层在参数读取上仍有限制，最终 TLS 的 transcript 使用 OpenSSL 内置 SHA-256（它本身已走 SHA-NI），实验七的实现保留为独立 Provider 供业务摘要使用。

**RSA**：TLS 1.3 的 CertificateVerify 使用 RSA-PSS，证书链验证也走 RSA。要替换模幂，Provider 必须同时实现 `OSSL_OP_KEYMGMT`（导入 n/e/d、导出、密钥检查）与 `OSSL_OP_SIGNATURE`（RSA-PSS、RSA-PKCS1），否则证书链验证会失败。工作量大且与本次“记录层 AEAD 替换”正交，因此本实验未替换 RSA，给出上述边界结论。

## 7. 业务链路改进

- 上传头增加 32 字节 SHA-256；
- Alice 边收边算摘要，写入 `.part` 临时文件，校验通过后 `rename` 为正式文件并回 `'1'`，失败回 `'0'` 并删除临时文件；
- Bob 只有收到 ACK 才把文件移入归档目录，避免“写成功但服务端失败”的静默丢失；
- IEC 104 模拟器、数据库解析与前端沿用原项目（`src/original/`），本次未改动。

## 8. 未完成与后续

1. GHASH 的 PCLMUL 实现（预计可到 GB/s 量级）；
2. SHA-256 Provider 完整接入 TLS（需处理 OpenSSL 3.6 的参数/属性细节）；
3. RSA keymgmt + signature Provider；
4. 业务侧：异步解析队列、数据库幂等、授权与前端。

## 9. 复现

```bash
./build.sh
./verify.sh
```

环境：WSL2 Ubuntu 24.04、GCC 13、OpenSSL 3.6.5。原始实现与证书脚本在 `src/original/`。
