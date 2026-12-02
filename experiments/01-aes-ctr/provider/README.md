# 实验一 AES-128-CTR：OpenSSL 3 Provider 化 + `openssl speed` 测试方案

**简体中文** | [English](README.en.md)

## 1. 思路

原始做法是在 `main()` 里用 `chrono` 圈住一次"读文件 → 加密整个文件 → 写文件"来测时间，问题有三：

1. 计时口径混入了文件 IO、进程启动、随机数生成等开销；
2. 每个实现各写一套 `main()`，测试路径不统一；
3. 没有标准工具可复现、可对比（例如 `openssl speed`）。

新做法：**算法主体一行不改**，把它包装成 OpenSSL 3 的 provider（4 个变体各一个 `.dll`），然后用标准命令

```powershell
openssl speed -elapsed -provider default -provider aesctr_ni -evp AES-128-CTR-NI -bytes 1048576
```

测吞吐量。测试口径统一、可复现，而且顺带获得了"能被 `openssl` 命令行直接调用"的能力。

| 算法名 | provider（DLL） | 源实现 | 是否原地复用 |
|---|---|---|---|
| `AES-128-CTR-SW` | `aesctr_sw.dll` | `../src/AES-128-CTR.cpp` | 是（内部推进 counter） |
| `AES-128-CTR-NI` | `aesctr_ni.dll` | `../src/AESNI.cpp` | 是 |
| `AES-128-CTR-OMP` | `aesctr_omp.dll` | `../src/OpenMP.cpp` | 否（该实现不回写 counter，包装层自行维护并重建对象） |
| `AES-128-CTR-NIOMP` | `aesctr_niomp.dll` | `../src/AESNI-OpenMp.cpp` | 是 |
| `AES-128-CTR` | 内置 `default` | OpenSSL 自带，作参照 | — |

## 2. 文件说明

| 文件 | 作用 |
|---|---|
| `prov_common.hpp` | provider 公共层：CTR 流水式 `update`、参数上报、算法表 |
| `prov_sw.cpp` / `prov_ni.cpp` / `prov_omp.cpp` / `prov_niomp.cpp` | 每个变体一个包装单元，`#include` 原算法文件 |
| `build.ps1` | 编译 4 个 DLL + 两个测试工具 |
| `selftest.c` | 分块/流式正确性自检（720 项） |
| `ctr_tool.c` | 用指定算法加解密文件，便于和 `openssl enc` 对比 |
| `test_files.ps1` | 文件级正确性验证（对 4 种文件大小） |
| `bench_prov.c` | 进程内吞吐测量（不受进程启动/IO 干扰） |
| `run_speed.ps1` | 批量跑 `openssl speed` 并输出表格 |
| `speed_results.csv` | 最近一次基准结果 |

## 3. 过程中发现并修复的 2 个正确性 bug（重要）

> 这两个 bug 在"自测"里发现不了，因为 CTR 的加密/解密互为逆运算，能解回原文不代表符合 AES 标准；只有和 OpenSSL 比密文才会暴露。

### 3.1 `RotWord` 方向写反（`AES-128-CTR.cpp:66`、`OpenMP.cpp:71`）

原代码：

```c
temp = (temp << 8) | (temp >> 24);   // 在 x86 小端 + 按字节存 keySchedule 的布局下，这是右旋
```

在 x86 上 `keySchedule` 按字节存放，`(temp << 8) | (temp >> 24)` 实际把字节**右旋**，而 FIPS-197 要求**左旋**。结果从 `w4` 起密钥扩展全错，密文与标准 AES 无关。

证据（零密钥、零计数器）：

```
E(0) by AES-128-CTR.cpp = f6c80a3503f71dda0db50edb4e1f7b13
标准 / OpenSSL          = 66e94bd4ef8a2c3b884cfa59ca342b2e     ← AES-NI 版正确
FIPS-197 C.1 分组       = 862412197cf02ef6eb6e4868006a1434 (应为 69c4e0d86a7b0430d8cdb78070b4c55a)
```

修复：

```c
temp = (temp >> 8) | (temp << 24);   // 左旋，符合 RotWord
```

### 3.2 `CalculateCounter` 丢进位（`OpenMP.cpp`，原 199–219 行）

原实现逐字节加 `block_index`，但 `local_counter[j] = sum & 0xFF` 之后**没有把 `sum >> 8` 的进位传下去**，且 `offset == 0` 时提前 `break`。当计数器某个字节为 `0xFF` 时（测试 IV 结尾就是 `FF`），`IV + 1` 会被算成 `…FE00` 而不是 `…FF00`。

表现：`n ≤ 16` 正确，从 `n = 32` 起密文与 OpenSSL 不一致。修复为标准的进位传播：

```c
uint64_t carry = block_index;
for (int j = 15; j >= 0 && carry != 0; j--) {
    uint16_t sum = (uint16_t)local_counter[j] + (uint16_t)(carry & 0xFF);
    local_counter[j] = (uint8_t)(sum & 0xFF);
    carry = (carry >> 8) + (sum >> 8);
}
```

> 注：`../附录/AES-128-CTR.cpp` 是提交件副本，仍保留原始（有 bug）内容，未改动；原始文件完整备份在
> `Experiment/_backup/number1_原始_*/`。

## 4. 构建

```powershell
# 在 Windows PowerShell 5.1 下执行（脚本已带 BOM，中文注释不会乱码）
.\build.ps1
```

产物：`aesctr_sw.dll`、`aesctr_ni.dll`、`aesctr_omp.dll`、`aesctr_niomp.dll`、`selftest.exe`、`ctr_tool.exe`。

> 目录名含中文，因此脚本先 `Push-Location` 到本目录再用**相对路径**调用 g++；否则 `ld` 会把中文绝对路径当 ANSI 处理而报 "No such file or directory"。

## 5. 正确性验证

```powershell
$env:OPENSSL_MODULES = $PWD          # 让 libcrypto 从本目录找 provider
.\selftest.exe                       # 720 项：长度/分块/就地/解密
.\test_files.ps1                     # 文件级：与 openssl enc -aes-128-ctr 比 MD5
```

当前结果：

- `selftest.exe`：**720 项检查，失败 0 项**
- `test_files.ps1`：4 个变体 × 4 种文件大小（1 KB / 100 KB / 1 MB / 3 MB+7 B）**全部密文一致且可正确解密**

覆盖范围：长度 0/1/15/16/17/31/32/33/255/256/257/1000/4096/65536/1 MiB，分块方式 一次性/16 B/逐字节/伪随机 1–47 B/混合 15-1-17-31-3-16-2，以及 `out == in` 就地加解密。

## 6. 性能测试：`openssl speed` 的两个坑

### 6.1 必须加 `-elapsed`

`openssl speed` 默认按 **CPU user time** 计时，多线程的 CPU 时间会被累加进分母。OpenMP 版本因此被严重低估：

```
不加 -elapsed：AES-128-CTR-OMP  19756.60k   (346 ops in 19.80s)
加   -elapsed：AES-128-CTR-OMP 180053.25k   (346 ops in  2.02s)
```

本项目的 `run_speed.ps1` 已统一加 `-elapsed`（墙钟时间，与原实验口径一致）。

### 6.2 `-bytes N` 的含义

`-bytes N` 决定每次 `EVP_EncryptUpdate` 的数据量，等价于"一次加密 N 字节文件"。原实验按文件大小计时，所以用同一组 N 即可复现不同规模下的并行收益。

### 6.3 OpenMP 的固定开销

`OpenMP.cpp` 每次 `ProcessCTR` 都会 fork/join 一个并行区（本机约几十微秒）。因此 N 越小并行越吃亏，这与原报告"1 KB 并行不如串行"的结论一致。

## 7. 基准结果（本机，i7-13700H 级别，2 秒/项，墙钟）

单位 MB/s：

| 算法 | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| AES-128-CTR-SW | 34.97 | 34.88 | 35.08 |
| AES-128-CTR-NI | 8244 | 9923 | 8934 |
| AES-128-CTR-OMP | 13.44 | 250.8 | 244.9 |
| AES-128-CTR-NIOMP | 14.70 | 8827 | 24096 |
| OpenSSL AES-128-CTR（参照） | 10330 | 11583 | 10428 |

进程内交叉验证（`bench_prov.exe 8388608 30`）：SW 27.8、NI 8403、OMP 212、NIOMP 16966 MB/s，与 `speed` 同量级（NIOMP 受线程调度影响波动较大）。

结论：

1. **AES-NI 是决定性的**（约 250–280 倍于纯软件）；
2. **OpenMP 对纯软件实现有效**（35 → 250 MB/s，约 7 倍），但对 AES-NI 版本在中等块长下收益有限甚至为负（1 MB 时 NIOMP ≈ NI），只有到 8 MB 才因线程摊薄而反超（24 GB/s）；
3. **小文件（1 KB）并行化严重退化**（13–15 MB/s），与原报告结论一致；
4. 自己实现的 AES-NI 版本与 OpenSSL 内置实现同量级（约 0.85–0.95 倍）。

## 8. 复现

```powershell
cd <本目录>
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\test_files.ps1
.\run_speed.ps1 -Seconds 2 -Sizes 1024,1048576,8388608
```

## 9. 已知限制

- `AES-128-CTR-OMP` 的包装层每个 `update` 会重建一次实现对象（因为原实现不回写计数器）。实测该项开销远小于 OpenMP 并行区开销，对结论无影响。
- `-bytes 1024` 这类小块下，OpenMP 的数字主要由 fork/join 开销决定，不代表算法本身吞吐。
- `speed` 的计数在 8 MB 时样本较少（约 20–30 次），NIOMP 的数值会有 10%–30% 波动，建议多跑几次取中位数。
