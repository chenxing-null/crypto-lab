# 实验五 SM4：Provider 封装

**简体中文** | [English](README.en.md)

把实验五的三个 SM4-ECB 实现包装成 OpenSSL 3 Provider，可直接用 EVP/`openssl enc` 调用。

| 算法名 | DLL | 源文件 | 说明 |
|---|---|---|---|
| `SM4-ECB-REF` | `sm4_ref_prov.dll` | `../src/sm4.cpp` | 查表法（无填充） |
| `SM4-ECB-AESNI` | `sm4_aesni_prov.dll` | `../src/aesni-sm4.cpp` | AES-NI 4 块 |
| `SM4-ECB-FINAL` | `sm4_final_prov.dll` | `../src/finalfinal.cpp` | AES-NI 8 块流水 |
| `SM4-ECB` | 内置 default | OpenSSL 参照 | 逐字节对照 |

包装层（`prov_sm4.hpp`）负责 16 字节分组缓冲、PKCS#7 与参数上报；各实现通过 `Impl` 类的 `blocks(out, in, n)` 提供整块加密。

## 构建与验证

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

- `selftest.exe`：**114 项全部通过**；
- `test_files.ps1`：3 算法 × 4 种大小，**12/12 一致**。

## 吞吐（随机数据，1 秒/项）

| 算法 | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| SM4-ECB-REF | 119.6 | 122.4 | 121.4 |
| SM4-ECB-AESNI | 325.7 | 339.4 | 337.5 |
| SM4-ECB-FINAL | 461.4 | 505.5 | 501.9 |
| OpenSSL SM4-ECB | 166.0 | 165.9 | 165.5 |

单位 MB/s。最终版约为 OpenSSL 通用实现的 3 倍。

## 限制

- 仅加密方向；
- 需要 CPU 支持 AES-NI 与 SSSE3。
