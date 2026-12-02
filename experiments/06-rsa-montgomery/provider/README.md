# 实验六 模幂：Provider 封装

**简体中文** | [English](README.en.md)

RSA 是非对称原语，OpenSSL provider 要暴露 RSA 需要 keymgmt + asym_cipher（密钥对象、编解码等）。为了能像前几个实验一样用 EVP 统一调用与基准，这里用 **KDF 接口** 把底层的"蒙哥马利模幂"暴露出来，算法名 **`MONT-MODEXP`**。

| 参数 | 类型 | 说明 |
|---|---|---|
| `mod` | octet string | 模数 N（大端，≤ 2048 bit） |
| `base` | octet string | 底数（大端） |
| `exp` | octet string | 指数（大端，普通模式必需） |
| `p`、`q`、`dp`、`dq`、`qinv` | octet string | 可选；五个都给出时走 CRT 模式 |

`EVP_KDF_derive` 输出 `base^exp mod N`（大端，长度 = 输出缓冲区长度）；CRT 模式下 `base` 传密文，输出明文。

## 文件

| 文件 | 作用 |
|---|---|
| `modexp_prov.cpp` | Provider 实现（复用 `../src/rsa_mont.cpp` 的模板数学） |
| `modexp_check.c` | 与 OpenSSL `BN_mod_exp` 比对 + 基准 |
| `build.ps1` | 构建 DLL 与检查程序 |

## 构建与验证

```powershell
cd provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\modexp_check.exe
```

结果：

- 普通模幂：与 `BN_mod_exp` **逐字节一致**；
- CRT 模式：解密还原明文；
- 基准（20 次平均）：

| 路径 | ms/op |
|---|---:|
| OpenSSL `BN_mod_exp`（无 CRT） | 1.45 |
| provider 普通模幂 | 3.63 |
| provider CRT | **0.83** |

普通模幂比 OpenSSL BN 慢（BN 用汇编与更细的窗口），CRT 模式在实际私钥运算场景下更快。

## 说明

- 仅加密方向（模幂）；
- 需要 CPU 支持 64 位乘加（`unsigned __int128`）；
- KDF 只是承载接口，不代表模幂在密码学上是一个 KDF。
