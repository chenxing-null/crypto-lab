# 实验六：基于蒙哥马利算法的 RSA 实现与优化

> **简体中文** | [English](report.en.md)
>
> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

实现基于蒙哥马利模乘的 RSA-2048，并分析原实现的优化空间：原版用 2048 位私钥指数逐位平方-乘、单线程；本实验加入 CRT 拆分、4 位窗口与双线程并行，并回答"大数模幂能否并行化"。

## 2. 实验原理

### 2.1 RSA 与私钥运算

`c = m^e mod n`，`m = c^d mod n`。公钥指数 e 很小（65537），私钥指数 d 与 n 同阶（2048 位），所以**私钥运算是瓶颈**。

### 2.2 蒙哥马利模乘

在蒙哥马利域中，`MontMul(a,b) = a·b·R⁻¹ mod n`，其中 `R = 2^(64N)`。用 CIOS/SOS 实现时：

```
for i in 0..N-1:
    T += a[i] * b          // 乘
    m = T[0] * n0'         // n0' = -n⁻¹ mod 2^64
    T = (T + m * n) / 2^64 // 约简
```

每步都是 64 位 limb 的乘加，用 `unsigned __int128` 累加进位。

### 2.3 平方-乘与窗口法

逐位平方-乘：`acc = acc²`，若指数位为 1 再 `acc *= base`。对 2048 位 d，约 2048 次平方 + 1024 次乘法。

**4 位固定窗口**：先算 `base^0..base^15`（15 次模乘），之后每 4 位只做 4 次平方 + 1 次乘法；对 1024 位指数，乘法从约 512 次降到约 256 次。

### 2.4 CRT

若 `n = p·q`，记 `dp = d mod (p-1)`、`dq = d mod (q-1)`、`qinv = q⁻¹ mod p`：

```
mp = c^dp mod p
mq = c^dq mod q
h  = qinv · (mp - mq) mod p
m  = mq + q · h          (mod n)
```

模幂从 2048 位降到 1024 位：limb 数减半，平方/乘法的复杂度约降为 **1/4**。

## 3. 实验环境

- Windows 11；GCC 14.2（MSYS2 UCRT64），`-O3 -pthread`
- OpenSSL 3.4.1（`BN_mod_exp` 作为标准答案与参照）
- 2048 位密钥由脚本生成，带 p、q、dp、dq、qinv

## 4. 原实现与瓶颈分析

原实现 `src/rsa2048.c`（MSVC）：

- 32 个 64 位 limb 的 CIOS 模乘；
- 私钥直接对 2048 位 d 做逐位平方-乘（解密还实现了蒙哥马利阶梯，但仍是 2048 位）；
- 单线程，无 CRT、无窗口；
- 预计算 `R² mod n` 用 4096 次移位+减法，只做一次，可接受。

瓶颈很明确：**d 的位长是 p、q 的两倍**，每次模乘的 limb 数也是两倍，总工作量约 4 倍；而且每次"1"比特都多一次模乘。

## 5. 优化实现

`src/rsa_mont.cpp` 用模板实现 `bn<16>` 与 `bn<32>`：

1. **CRT**：`c mod p`、`c mod q` 用二进制长除法（2048 次移位-减法，相对模幂可忽略），两路 1024 位窗口模幂；
2. **4 位窗口**：表 `table[0..15]`，从最高非零 nibble 开始，4 次平方 + 1 次乘法；
3. **并行**：`std::thread` 同时算 `mp`、`mq`，join 后合成；
4. 合成用蒙哥马利域中的一次乘法完成 `qinv·(mp−mq) mod p`。

关键代码：

```cpp
std::thread t1([&]{ crt_half(cp, k.dp, k.p, k.n0p, k.RRp, mp); });
crt_half(cq, k.dq, k.q, k.n0q, k.RRq, mq);
t1.join();
return crt_combine(k, mp, mq);
```

## 6. 结果

![总览](../docs/images/overview.png)

| 路径 | 时间 (ms/op) | 相对 baseline |
|---|---:|---:|
| baseline（2048 位 d，逐位） | 3.43 | 1× |
| CRT 串行（1024 位 + 窗口） | 0.94 | 3.66× |
| CRT + 双线程 | 0.71 | **4.85×** |
| OpenSSL `BN_mod_exp`（无 CRT） | 1.45 | 2.37× |
| provider 普通模幂 | 3.63 | — |
| provider CRT | 0.83 | — |

分析：

1. CRT 是主要收益（约 3.7 倍），与"limb 数减半、工作量约 1/4"的预期一致；
2. 4 位窗口在 CRT 基础上再省约 20% 的乘法；
3. 双线程把 p、q 两路重叠，串行 0.94 ms → 0.71 ms（约 1.32 倍）；受合成、内存与线程启动开销限制，达不到 2 倍；
4. 普通模幂（无 CRT）比 OpenSSL `BN_mod_exp` 慢（3.63 vs 1.45 ms），因为 OpenSSL 用汇编与更精细的窗口；但 CRT 版（0.83 ms）在"私钥运算"这一实际场景下反超。

## 7. 关于并行化的讨论

- **单次模幂内部不可并行**：平方-乘的每一步依赖前一步，平方链是严格串行的；
- **CRT 是最自然的并行点**：p、q 两路独立，本实验用 2 线程获得约 1.3 倍；
- **批量场景**：多消息/多操作可跨消息并行，属于吞吐并行，不降低单次延迟；
- **字内并行**：CIOS 的进位链让 limb 级并行困难，多线程切分乘法的同步开销通常超过收益；
- 因此"大数模幂并行化"的正确表述是：**模幂本身串行，能并行的是多个模幂**——CRT 正好把一个私钥运算拆成两个。

## 8. 验证结果

| 验证项 | 结果 |
|---|---|
| baseline / CRT / CRT+并行 三条路径 | 结果一致 |
| Provider 普通模幂 vs OpenSSL `BN_mod_exp` | 逐字节一致 |
| Provider CRT 解密 | 还原明文 |

## 9. 结论

1. 原实现的瓶颈是"2048 位 d 直接模幂 + 无 CRT + 无窗口"；
2. CRT + 窗口 + 双线程把私钥运算从 3.43 ms 降到 0.71 ms，约 **4.85 倍**；
3. 模幂本身不可并行，可并行的是 CRT 的两路模幂或批量消息；
4. Provider 用 KDF 接口暴露模幂原语，普通模幂与 OpenSSL BN 一致，CRT 模式 0.83 ms/op。

## 10. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 原实现（MSVC） | [`../src/rsa2048.c`](../src/rsa2048.c) |
| 优化实现 | [`../src/rsa_mont.cpp`](../src/rsa_mont.cpp) |
| Provider | [`../provider/`](../provider/README.md) |
| 数据 | [`../data/results.csv`](../data/results.csv) |
| 图表 | [`../docs/images/`](../docs/images/) |
| 构建与验证 | [`../build.ps1`](../build.ps1)、[`../verify.ps1`](../verify.ps1) |
