# 实验四 CPU 变体：Provider 封装

**简体中文** | [English](README.en.md)

把 CPU 的两个 AES-128-ECB 实现包装成 OpenSSL 3 Provider，供 EVP/`openssl enc` 直接调用。

| 算法名 | DLL | 源文件 |
|---|---|---|
| `AES-128-ECB-CPU` | `aes_cpu_prov.dll` | `../src/cpu/aes_cpu.cpp` |
| `AES-128-ECB-TCPU` | `aes_tcpu_prov.dll` | `../src/cpu/aes_t_cpu.cpp` |

包装层（`prov_ecb_cpu.hpp`）负责分组缓冲、PKCS#7 填充与参数上报；`IMPL_ENCRYPT` 宏调用各实现的就地加密函数。基线版的 `aes128_encrypt_block` 需要**已扩展的 176 字节轮密钥**，包装层先做 `aes_key_expansion` 再逐块加密；T 表版在首次使用时调用 `initT_tables()`。

## 构建与验证

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

- `selftest.exe`：**76 项全部通过**；
- `test_files.ps1`：1 KB / 100 KB / 1 MB / 3 MB+7 B，**8/8 一致**。

## 吞吐（随机数据）

| 算法 | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| AES-128-ECB-CPU | 113.0 | 113.1 | 113.0 |
| AES-128-ECB-TCPU | 65.8 | 435.4 | 426.1 |
| OpenSSL AES-128-ECB（AES-NI） | 10088 | 13370 | 11860 |

单位 MB/s。T 表版在小文件上略慢（首次调用要建表），大文件约为基线版的 3.8 倍。

> T-CPU 原实现在函数内部打印进度信息（原程序行为），通过 provider 调用时也会输出，属正常现象。

## 限制

- 仅加密方向；
- GPU 版本无法通过 provider 暴露（需要 CUDA 上下文）。
