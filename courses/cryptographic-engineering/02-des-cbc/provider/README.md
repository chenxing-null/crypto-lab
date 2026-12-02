# 实验二 DES-CBC：Provider 脚手架与 legacy provider 参照

**简体中文** | [English](README.en.md)

把实验二的 4 个自研实现包装成 OpenSSL 3 Provider，并用 **legacy provider** 里的 `DES-CBC` 作参照（OpenSSL 3 的 default provider 已不提供 DES）。

| 算法名 | Provider (DLL) | 源文件 | 说明 |
|---|---|---|---|
| `DES-CBC-SW` | `des_sw.dll` | `../src/DES-CBC.cpp` | 基准查表法 |
| `DES-CBC-T` | `des_t.dll` | `../src/DES-T.cpp` | T 表法 |
| `DES-CBC-TPRO` | `des_tpro.dll` | `../src/DES-T-Pro.cpp` | T 表优化 |
| `DES-CBC-FINAL` | `des_final.dll` | `../src/DES-CBC-Final.cpp` | SP 表最终版 |
| `DES-CBC` | 内置 **legacy** | OpenSSL 参照 | `-provider legacy` |

包装层只复用各类的 `encryptBlock`，CBC 链式与 PKCS#7 填充在 [`prov_des_common.hpp`](prov_des_common.hpp) 中完成；原实现的查表初始化在 `main()` 里，provider 通过 `IMPL_INIT()` 钩子补做一次。

## 文件

| 文件 | 作用 |
|---|---|
| `prov_des_common.hpp` | Provider 公共层：CBC 链式、填充、参数上报 |
| `prov_sw.cpp` / `prov_t.cpp` / `prov_tpro.cpp` / `prov_final.cpp` | 各变体的包装单元 |
| `build.ps1` | 构建 4 个 DLL 与 3 个测试工具 |
| `selftest.c` | 168 项正确性比对（与 legacy DES-CBC 逐字节） |
| `des_tool.c` | 用指定算法加密文件，便于与 `openssl enc` 对比 |
| `test_files.ps1` | 文件级 MD5 验证 |
| `bench_des.c` | 同构吞吐基准（4 变体 + legacy） |
| `run_bench.ps1` | 运行基准并保存结果 |

## 构建与验证

```powershell
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_bench.ps1 -Seconds 2
```

> `build.ps1` 会把系统的 `legacy.dll` 复制到本目录：`OPENSSL_MODULES` 只能指定一个搜索路径，而自研 DLL 与 legacy.dll 需要同时可见。

当前结果：

- `selftest.exe`：**168 项，全部通过**；
- `test_files.ps1`：4 个变体 × 4 种文件大小，**全部与 OpenSSL 一致**。

## 吞吐基准

`openssl speed` 在读取非原生 Provider 的 `keylen` 时存在兼容问题（内部用 `size_t` 构造参数、却用 `get_int` 读取），因此自研变体用 `bench_des` 测量，与 legacy 参照走完全相同的 EVP 调用序列。

本机（2 秒/项，加密方向，填充关闭，单位 MB/s）：

| 算法 | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| DES-CBC-SW | 3.67 | 3.33 | 3.14 |
| DES-CBC-T | 61.5 | 60.0 | 58.7 |
| DES-CBC-TPRO | 62.6 | 64.3 | 61.9 |
| DES-CBC-FINAL | 58.8 | 59.0 | 62.2 |
| legacy DES-CBC | 78.9 | 82.2 | 77.3 |

## 已知限制

- 仅实现加密方向（原实现的类只提供 `encryptBlock`）；
- `des_tool` 的加解密对比以 `openssl enc`（legacy）为参照；
- 小缓冲区（1 KB）下 T 表优势仍然明显，但受函数调用与初始化开销影响，绝对数值低于大缓冲区。
