# 实验三 AES-128-ECB：Provider 封装

**简体中文** | [English](README.en.md)

把实验三的比特切片 AES-128-ECB 包装成 OpenSSL 3 Provider，算法名 **`AES-128-ECB-BIT`**，可直接被 `openssl enc`、EVP 接口调用。

| 文件 | 作用 |
|---|---|
| `prov_ecb_common.hpp` | ECB 包装层：分组缓冲、PKCS#7 填充、参数上报 |
| `prov_aes_bit.cpp` | 包装单元，复用 `../src/` 的 `LargeFileAESEncryptor` |
| `build.ps1` | 构建 DLL 与测试工具 |
| `selftest.c` | 38 项与 OpenSSL `AES-128-ECB` 的逐字节比对 |
| `aes_tool.c` | 指定算法加密文件 |
| `test_files.ps1` | 文件级 MD5 验证 |
| `bench_aes.c` / `run_bench.ps1` | 同构吞吐基准（随机数据） |

## 构建与验证

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

结果：

- `selftest.exe`：**38 项，全部通过**（长度 0–65536，填充开/关，一次性/3 字节/7 字节分块）；
- `test_files.ps1`：1 KB / 100 KB / 1 MB / 3 MB+7 B，**密文与 OpenSSL 一致**且可正确解密。

## 吞吐

`openssl speed` 读取非原生 Provider 的 `keylen` 时有兼容问题（内部用 `size_t` 构造参数、却用 `get_int` 读取，导致 `keylen=-1`），因此自研变体用 `bench_aes` 在进程内测量，与 OpenSSL 默认实现走完全相同的 EVP 序列；数据用随机字节（切片循环的分支对规律数据更易预测，会虚高）。

| 算法 | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| AES-128-ECB-BIT | 15.1 | 15.4 | 15.2 |
| OpenSSL AES-128-ECB（AES-NI） | 9804 | 13045 | 12082 |

单位 MB/s。比特切片约 15 MB/s，与文件级测量的 16 MB/s 一致；OpenSSL 走 AES-NI，属于专用指令路径，量级不同。

## 限制

- 仅实现加密方向（比特切片实现本身只提供加密）；
- ECB 无 IV（`ivlen = 0`）；
- 包装层按 16 字节分组缓冲，`EVP_EncryptUpdate` 可分块调用。
