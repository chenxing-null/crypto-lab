# 实验一：AES-128-CTR 的 OpenMP 与 AES-NI 优化

## 目标

用 C++ 从零实现 AES-128-CTR，并在同一份代码骨架上分别验证三种优化手段的效果：

1. **编译优化**（`-O2` / `-O3`）
2. **并行化**（OpenMP 多线程）
3. **硬件指令**（AES-NI）

最后与 OpenSSL 自带实现对照，并分析不同文件大小下并行化的收益/开销。

## 实现清单

| 文件 | 说明 |
|---|---|
| `src/AES-128-CTR.cpp` | 基准软件实现（逐块 S 盒查表 + MixColumns） |
| `src/AESNI.cpp` | AES-NI 实现（`_mm_aesenc_si128` 等，4 块交织） |
| `src/OpenMP.cpp` | 软件实现 + OpenMP 并行（按块并行，计数器用 base+i 计算） |
| `src/AESNI-OpenMp.cpp` | AES-NI + OpenMP（按 4096 块分 chunk 并行） |
| `src/Openssl.cpp` | 直接调用 OpenSSL 的对照程序 |
| `src/Openssl-OpenMp.cpp` | 对 OpenSSL 接口做并行调用的对照程序 |
| `provider/` | **把上述 4 个实现包装成 OpenSSL 3 Provider 的测试脚手架**（见下） |
| `data/` | 实验数据 `data.xlsx` 与绘图脚本 |
| `report/实验报告.md` | 原实验报告（图片链接指向旧路径，待整理） |
| `docs/images/` | 报告用图 |

## Provider 测试脚手架

原始做法是手工用 `chrono` 计时一次文件加密；本仓库改成把算法接入 **OpenSSL 3 Provider**，用标准 `openssl speed` 测吞吐：

```powershell
cd experiments/01-aes-ctr/provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe        # 720 项流式/分块/就地正确性检查
.\test_files.ps1      # 与 openssl enc -aes-128-ctr 比 MD5
.\run_speed.ps1       # openssl speed 吞吐对比
```

暴露的算法名：`AES-128-CTR-SW` / `-NI` / `-OMP` / `-NIOMP`。算法主体零改动（直接 `#include ../src/*.cpp`）。

### 两个必须注意的点

1. `openssl speed` **默认按 CPU user time 计时**，OpenMP 多线程会被累加进分母（低估约 10 倍），必须加 `-elapsed`。
2. `-bytes N` 表示每次 `EVP_EncryptUpdate` 的数据量，等价于"一次加密 N 字节文件"；N 越小，OpenMP 的 fork/join 开销占比越大。

## 结果（墙钟，MB/s）

| 算法 | 1 KB | 1 MB | 8 MB |
|---|---:|---:|---:|
| AES-128-CTR-SW | 34.97 | 34.88 | 35.08 |
| AES-128-CTR-NI | 8244 | 9923 | 8934 |
| AES-128-CTR-OMP | 13.44 | 250.8 | 244.9 |
| AES-128-CTR-NIOMP | 14.70 | 8827 | 24096 |
| OpenSSL 内置 | 10330 | 11583 | 10428 |

结论：AES-NI 提升约 250 倍；OpenMP 对纯软件实现约 7 倍，对 AES-NI 版本在 1 MB 块长下无收益；1 KB 小文件并行反而变慢。

## 过程中修复的两个正确性 bug

CTR 加解密互为逆运算，**"能解回原文"不等于符合 AES 标准**；只有和 OpenSSL 比密文才会暴露。

1. `src/AES-128-CTR.cpp`、`src/OpenMP.cpp` 的 `RotWord` 写成了右旋（`(temp << 8) | (temp >> 24)`），导致密钥扩展从 `w4` 起全错。已改为左旋。
2. `src/OpenMP.cpp` 的 `CalculateCounter` 丢失进位，计数器字节为 `0xFF` 时 `IV+1` 计算错误。已改为标准进位传播。

修复后 4 个变体在 720 项检查与 4 种文件大小的 MD5 对比中全部与 OpenSSL 一致。

## 待整理

- [ ] `report/实验报告.md` 里的图片仍指向旧机器绝对路径，需改为 `../docs/images/`
- [ ] 统一数据图命名、补一张总览图
- [ ] 把 `Openssl-OpenMp.cpp` 的并行方式写进报告对照
