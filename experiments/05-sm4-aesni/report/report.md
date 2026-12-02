# 实验五：基于 AES-NI 的 SM4 算法软件实现

> **简体中文** | [English](report.en.md)
>
> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

SM4 是我国的分组密码标准，常规实现靠查表完成 S 盒。本实验利用 **SM4 与 AES 的 S 盒在 GF(2⁸) 上仿射等价（同构）** 这一性质，用 AES-NI 指令（`AESENCLAST`）完成 SM4 的字节代换，从而在不查表的情况下加速 SM4-ECB。

1. 实现查表法 SM4-ECB（基线）；
2. 用 AES-NI 实现 SM4 S 盒，完成 4 块并行的 AES-NI 版本；
3. 进一步做 8 块流水（最终版），并测量 1 KB–1 GB 的加密时间；
4. 与 OpenSSL 的 `SM4-ECB` 逐字节比对，验证正确性；
5. 用 Provider 机制把三个版本暴露给 EVP/`openssl enc`。

## 2. 实验原理

### 2.1 SM4-ECB

SM4 分组 128 位、密钥 128 位、32 轮。轮函数为

```
X[i+4] = X[i] ^ T(X[i+1] ^ X[i+2] ^ X[i+3] ^ rk[i])
```

其中 `T(·) = L(τ(·))`：`τ` 对 4 个字节分别做 S 盒代换，`L` 是字级线性变换

```
L(B) = B ^ (B <<< 2) ^ (B <<< 10) ^ (B <<< 18) ^ (B <<< 24)
```

密钥扩展用同一 S 盒和 `L'(B) = B ^ (B <<< 13) ^ (B <<< 23)`。

### 2.2 S 盒不是"任意表"：仿射-求逆结构

AES 的 S 盒可以写成

```
S_r(x) = A_r · Inv_r(x) + C_r
```

即"GF(2⁸) 求逆 + 仿射变换"；SM4 的 S 盒同样可以写成

```
S_m(x) = A_m · Inv_m(A_m·x + C_m) + C_m
```

两者都是"某个 GF(2⁸) 上的求逆"再套仿射变换。**关键在于：两个域是同构的**。

### 2.3 何谓同构

设 `G`、`H` 是两个代数结构，映射 `φ: G → H` 若满足

1. `φ` 是双射；
2. `φ` 保持运算：`φ(a·b) = φ(a)·φ(b)`；

则称 `G` 与 `H` 同构，记作 `G ≅ H`。

GF(2⁸) 上的同构一定是一个 **GF(2)-线性的可逆映射**，可以用 8×8 的 0/1 矩阵 `T` 表示。同构最重要的性质是它把"求逆"搬过去：

```
Inv_m = T⁻¹ ∘ Inv_r ∘ T
```

也就是说：要算 SM4 域里的求逆，可以先映射到 AES 域、用 AES 的求逆、再映射回来。**AES-NI 的 `AESENCLAST` 正好提供 AES 域的"求逆 + 仿射"这一整块**，于是可以借它算 SM4 的 S 盒。

### 2.4 推导：把 SM4 S 盒化成一次 AES 指令

把 `Inv_m = T⁻¹ ∘ Inv_r ∘ T` 代入 SM4 的 S 盒：

```
S_m(x) = A_m · T⁻¹ · Inv_r( T · A_m·x + T·C_m ) + C_m
```

再令 `Inv_r(z) = A_r⁻¹ · (S_r(z) + C_r)`（把 AES 的仿射拆开），得到

```
S_m(x) = P · S_r(Q·x + R) + S
P = A_m · T⁻¹ · A_r⁻¹
Q = T · A_m
R = T · C_m
S = P · C_r + C_m
```

于是 SM4 的字节代换被化简为三步：

1. **前处理** `v1 = Q·x + R`：8×8 线性变换 + 常数；
2. **AES 指令** `v2 = AESENCLAST(v1, K)`：K 取固定常数 `0x0F`（用于抵消 AES 的仿射常数 `0x63`），轮密钥为 0 时这一条指令就是"AES 域求逆 + 仿射"；
3. **后处理** `v2' = P·v2 + S`：再次线性变换 + 常数。

8×8 线性变换在 SIMD 里用 **`PSHUFB` 查表** 实现：把 128 位拆成高低两半，用 `PSHUFB` 以低 4 位为索引查表、再与高 4 位的结果异或。代码里的 `M1L/M1H`、`M2L/M2H` 就是 `Q`、`P` 的查表形式；`C0F = _mm_set1_epi8(0x0F)` 是 `AESENCLAST` 的轮密钥。

`AESENCLAST` 还自带 **ShiftRows**，会把字节顺序打乱，所以中间要用一次 `PSHUFB`（常量 `SHR`）把它转回去。

### 2.5 SM4 线性变换 L 的 SIMD 实现

`L(B) = B ^ (B<<<2) ^ (B<<<10) ^ (B<<<18) ^ (B<<<24)`。按字节看：

- `<<<8`、`<<<16`、`<<<24` 是字节轮换，用 `PSHUFB`（`R08`、`R16`、`R24`）一次完成；
- `<<<2` 是 32 位字内循环左移 2，用 `_mm_slli_epi32` / `_mm_srli_epi32` 拼出来；
- 剩下的 `<<<10 = <<<8 ^`、`<<<18 = <<<16 ^`、`<<<24` 用异或组合。

一个 128 位寄存器里并排放 4 个 32 位字，于是 **4 个分组共用同一条 L 变换**——这是 AES-NI 版 SM4 的基本并行粒度。

### 2.6 8 块流水（最终版）

4 块并行时，`AESENCLAST` 的延迟（约 4–7 周期）会在每条指令之间暴露。最终版把 **8 个分组** 分成两组 4 块，用转置把 8 个块映射到 4 个 lane 的两套状态 `X0–X3`、`Y0–Y3`，然后 **交错执行两套的 32 轮**：当 X 组在等 `AESENCLAST` 的结果时，Y 组的运算正好填进流水线空档。收尾时再转置回 8 个块。尾部不足 8 块时退回 4 块函数，不足 4 块时补零处理。

## 3. 实验环境

- Windows 11；GCC 14.2（MSYS2 UCRT64），`-O3 -maes -mssse3`
- CPU 支持 AES-NI 与 SSSE3；OpenSSL 3.4.1（用于对照 `SM4-ECB`）
- 对照程序：`openssl enc -sm4-ecb`

## 4. 实现与逐版优化

| 版本 | 文件 | S 盒 | 并行度 | 填充 |
|---|---|---|---|---|
| 查表法 | [`src/sm4.cpp`](../src/sm4.cpp) | 256 项查表 | 4 块展开 | 无（与 GMSSL 对齐） |
| AES-NI | [`src/aesni-sm4.cpp`](../src/aesni-sm4.cpp) | `AESENCLAST` | 4 块 | PKCS#7 |
| 最终版 | [`src/finalfinal.cpp`](../src/finalfinal.cpp) | `AESENCLAST` | **8 块流水** | PKCS#7 |

关键常量（`aesni-sm4.cpp` / `finalfinal.cpp` 相同）：

```cpp
const __m128i SHR = _mm_set_epi64x(0x0306090C0F020508, 0x0B0E0104070A0D00);
const __m128i M1L = _mm_set_epi64x(0xC7C1B4B222245157, 0x9197E2E474720701);
const __m128i M1H = _mm_set_epi64x(0xF052B91BF95BB012, 0xE240AB09EB49A200);
const __m128i M2L = _mm_set_epi64x(0xEDD14478172BBE82, 0x5B67F2CEA19D0834);
const __m128i M2H = _mm_set_epi64x(0x11CDBE62CC1063BF, 0xAE7201DD73AFDC00);
```

一轮 S 盒 + L 的组合就是：

```cpp
x = sm4_sbox_core(x);              // PSHUFB(Q) -> AESENCLAST -> PSHUFB(SHR) -> PSHUFB(P)
x = sm4_linear_enc(x);             // L 变换：PSHUFB 字节轮换 + 32 位循环左移 2
```

## 5. 测试方法

### 5.1 程序级验证

[`verify.ps1`](../verify.ps1)：

- 查表版输出 1024 字节无填充密文，密钥从 `key_iv_sm4_ref.bin` 读取，与 `openssl enc -sm4-ecb -nopad` 比对；
- AES-NI / 最终版使用固定密钥 `a51d2a77…6f299`，输出 PKCS#7 密文，与 `openssl enc -sm4-ecb` 比对；
- 4 种大小（1 KB / 100 KB / 1 MB / 3 MB），共 **12 组**。

### 5.2 Provider 验证

[`provider/`](../provider/README.md) 把三个实现包装成 `SM4-ECB-REF` / `SM4-ECB-AESNI` / `SM4-ECB-FINAL`：

- `selftest.exe`：**114 项**（长度 0–65536、填充开关、1/3/7 字节分块）与 OpenSSL `SM4-ECB` 逐字节比对；
- `test_files.ps1`：**12 组**文件级 MD5 比对。

## 6. 实验结果与分析

![总览](../docs/images/overview.png)

三个版本的最小加密时间（ms，5 次取小）：

| 大小 | 查表法 | AES-NI（4 块） | 最终版（8 块） |
|---|---:|---:|---:|
| 1 KB | 0.011 | 0.0076 | 0.004 |
| 1 MB | 8.897 | 4.211 | 2.891 |
| 10 MB | 85.72 | 38.72 | 29.86 |
| 100 MB | 853.4 | 365.0 | 276.8 |
| 1 GB | 8728.3 | 3058.5 | 3058.5 |

吞吐（MB/s）：

| 大小 | 查表法 | AES-NI | 最终版 |
|---|---:|---:|---:|
| 1 KB | 90.9 | 131.6 | 244.2 |
| 1 MB | 112.4 | 237.5 | 346.0 |
| 10 MB | 116.7 | 258.3 | 334.9 |
| 100 MB | 117.2 | 280.3 | 361.3 |
| 1 GB | 117.3 | 334.8 | 334.8 |

分析：

1. **AES-NI 版相对查表法**：1 GB 从 8728 ms 降到 3058 ms，约 **2.85 倍**；中小文件约 2.1–2.4 倍；
2. **8 块流水相对 4 块**：1 MB 快 1.46 倍、10 MB 快 1.30 倍、100 MB 快 1.32 倍——流水线把 `AESENCLAST` 的延迟藏了起来；
3. **1 GB 时两版相同**：数据量足够大，内存带宽成为共同上限，计算差异被掩盖；
4. Provider 基准（1 MB，随机数据）：查表 122 MB/s、AES-NI 339 MB/s、最终版 505 MB/s、OpenSSL `SM4-ECB` 166 MB/s——最终版约为 OpenSSL 的 3 倍。

## 7. 验证结果

| 验证项 | 结果 |
|---|---|
| 程序级（3 版本 × 4 种大小）与 OpenSSL 比对 | **12/12 全部一致** |
| Provider 逐字节比对（3 算法 × 长度/填充/分块） | **114 项全部通过** |
| Provider 文件级（3 算法 × 4 种大小） | **12/12 一致** |

## 8. 结论

1. SM4 与 AES 的 S 盒在 GF(2⁸) 上仿射等价，借助同构映射可以把 SM4 的字节代换交给 `AESENCLAST` 完成，**不需要查表**；
2. 单个 `AESENCLAST` 加三次 `PSHUFB` 就实现了一轮 S 盒，配合 `PSHUFB` 实现的 L 变换，4 块并行即可达到查表法的 2.1–2.4 倍；
3. 8 块流水通过交错两组状态隐藏 AES 指令延迟，中小文件再快约 1.3–1.5 倍；
4. 大文件受内存带宽限制，计算优化的收益被摊平——这与实验四在 GPU 上看到的现象一致：**吞吐的瓶颈往往在存储层次，而不是算术指令**。

## 9. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 3 个实现 | [`../src/`](../src/) |
| Provider | [`../provider/`](../provider/README.md) |
| 原始数据 | [`../data/data.xlsx`](../data/data.xlsx)、[`../data/final_data.xlsx`](../data/final_data.xlsx) |
| 总览图脚本 | [`../data/plot_summary.py`](../data/plot_summary.py) |
| 图表 | [`../docs/images/`](../docs/images/) |
| 构建与验证 | [`../build.ps1`](../build.ps1)、[`../verify.ps1`](../verify.ps1) |
