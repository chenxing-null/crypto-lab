# 实验七 SHA-256：Provider 封装

**简体中文** | [English](README.en.md)

把实验七的软件 SHA-256 与 SHA-NI 版本包装成 OpenSSL 3 Provider（digest 类型），可直接用 EVP/`openssl dgst` 调用。

| 算法名 | DLL | 源文件 |
|---|---|---|
| `SHA256-SW` | `sha_sw_prov.dll` | `../src/sha256/sha256.c` |
| `SHA256-NI` | `sha_ni_prov.dll` | `../src/shani/sha256.c` |

参数：block size 64、digest size 32；两者共用同一套 `SHA256_Init/Update/Final` 接口。

## 文件

| 文件 | 作用 |
|---|---|
| `prov_sha256.hpp` | 公共包装层（digest 方法表、参数上报） |
| `prov_sw.cpp` / `prov_ni.cpp` | 两个包装单元 |
| `build.ps1` | 构建 DLL 与工具 |
| `selftest.c` | 100 项与 OpenSSL `SHA2-256` 的逐字节比对 |
| `digest_tool.c` | 指定算法计算文件摘要 |
| `bench_sha.c` | 同构吞吐基准 |

## 构建与验证

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\bench_sha.exe 2
```

- `selftest.exe`：**100 项全部通过**；
- 文件级：2 实现 × 4 种大小，**8/8 与 OpenSSL 一致**。

## 吞吐（随机数据）

| 算法 | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| SHA256-SW | 328.7 | 292.5 | 249.3 |
| SHA256-NI | 1638.3 | 1892.5 | 1934.2 |
| OpenSSL SHA2-256 | 1633.0 | 1953.7 | 1920.6 |

单位 MB/s。SHA-NI 版与 OpenSSL 内置实现基本持平。
