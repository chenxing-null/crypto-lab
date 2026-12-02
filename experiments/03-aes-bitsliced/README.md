# 实验三：AES-128-ECB 的比特切片实现

**简体中文** | [English](README.en.md)

![总览](docs/images/overview.png)

## 目标

用**比特切片（bit-slicing）**实现 AES-128-ECB：不查 S 盒表，而是把 S 盒写成布尔电路，在比特平面上并行处理 64 个分组，从而得到**常数时间**的加密实现。

## 什么是比特切片

常规 AES 一次处理一个 128 位分组，S 盒靠查表完成。比特切片换一种数据布局：

- 把 64 个分组（64×128 bit）按**比特位置**重新排列；
- 得到 **128 个 64 位字**，第 *i* 个字汇总了所有 64 个分组的第 *i* 位；
- 之后所有操作都变成对这 128 个字的**按位与/或/异或/取反**——一条 `uint64_t` 指令同时处理 64 个分组。

![切片布局](docs/images/bitslicing-transpose.png)

## 为什么要比特切片

1. **抗计时侧信道**：全程没有依赖数据的查表，cache 命中情况与密钥、明文无关，执行时间恒定；
2. **并行度高**：64 路并行，把布尔电路的门数摊薄到每个分组；
3. **适合硬件**：布尔电路可直接映射为逻辑门，面积小于 S 盒 ROM。

代价是需要把 S 盒展开成门电路，代码体积大、单分组延迟高。

## 当前最优实现如何做比特切片

以 [`src/`](src/) 中的 `AES-128-ECB-bit` 工程为准（64 位字宽，`SLICE_WIDTH = 64`）。

### 1. 数据布局：128 个位平面

[`slicing.h`](src/slicing.h) 的 `BitSlicer::slice_blocks` 做转置：

```
for block b in [0, n):
  for bit p in [0, 128):
    if plaintext[b] 的第 p 位为 1:
      plane[p] |= (1 << b)
```

`plane[0..127]` 就是状态；`unslice_blocks` 做逆变换。轮密钥用 `slice_round_key` 把 16 字节密钥的每一位**广播**到全部 64 个 lane。

### 2. 轮密钥加：128 次异或

[`add_round_key.h`](src/add_round_key.h)：`state[i] ^= rk[i]`，128 个 64 位字各一次，无分支。

### 3. S 盒：113 门布尔电路直接作用在 8 个平面上

[`sbox.h`](src/sbox.h) 用 Boyar–Peralta 电路（113 门）实现 S 盒：

- **线性层**：只含异或，生成 `y1..y21`；
- **乘法层**：只含与、异或，生成 `t2..t45`；
- **输出层**：再与、异或，得到 8 个输出比特 `S0..S7`。

关键点是 `boolean_sbox_bit_sliced`：把输入 8 个 `slice_reg`（每个 64 位）当作 8 个比特变量，所有 `^`、`&`、`~` 直接用 64 位指令完成，**一次调用同时算出 64 个分组的 S 盒输出**。字节版 `boolean_sbox` 与它共用同一套门，前者只用于密钥扩展。

`apply_bit_sliced_direct` 对 16 个字节位置逐一取 8 个平面、调用电路、写回结果。

### 4. 行移位：字节位置置换

[`shift_rows.h`](src/shift_rows.h) 用一个 16 项映射表 `SHIFTPERM`：

```
0,5,10,15, 4,9,14,3, 8,13,2,7, 12,1,6,11
```

每个字节对应 8 个连续平面，整体搬移即可，无计算。

### 5. 列混淆：GF(2⁸) 乘 2 写成位运算

[`mix_columns.h`](src/mix_columns.h) 对每列 4 个字节（32 个平面）计算：

- `gf_mul2_boolean_correct`：乘 2 就是左移一位、溢出位 `x7` 异或回 `x0`、`x1`、`x3`、`x4`：

```
y0=x1, y1=x2, y2=x3, y3=x4^x0, y4=x5^x0, y5=x6, y6=x7^x0, y7=x0
```

- 再用 `a02/a03` 组合出 `b0 = a02 ^ a13 ^ a2 ^ a3` 等 4 个输出字节。

### 6. 大文件分批

[`large_file_aes_encryptor.h`](src/large_file_aes_encryptor.h) 每次取 64 个分组（一个批次）做切片 → 10 轮 → 还原 → 写回，循环处理整个文件；最后一批不足 64 个分组时用 lane 掩码屏蔽多余 lane。

### 7. 加密主流程

`AddRoundKey(k0)` → 9 轮（S 盒 → 行移位 → 列混淆 → 轮密钥加）→ 末轮（S 盒 → 行移位 → 轮密钥加）。

## 结果

| 文件 | 加密时间 (ms) | 吞吐 (MB/s) |
|---|---:|---:|
| 1 KB | 0.07 | 14.0 |
| 1 MB | 61.75 | 16.2 |
| 10 MB | 626.51 | 16.0 |
| 100 MB | 6221.71 | 16.1 |
| 1 GB | 65008.24 | 15.8 |

时间随数据规模严格线性增长，每 MB 约 62 ms；比特切片以吞吐换取常数时间，不追求与 AES-NI 比速度。

## 正确性验证

```powershell
.\build.ps1
.\verify.ps1
```

- 1 KB / 100 KB / 1 MB / 3 MB+7 B 四种文件：本程序密文 MD5 与 `openssl enc -aes-128-ecb` **完全一致**，且可正确解密还原。

## Provider 封装

实现同时被包装成 OpenSSL 3 Provider（算法名 `AES-128-ECB-BIT`），可被 `openssl enc` 与 EVP 接口直接调用，见 [`provider/`](provider/README.md)：

- `selftest.exe`：38 项与 OpenSSL `AES-128-ECB` 逐字节一致；
- 文件级：4 种大小密文 MD5 一致且可正确解密；
- 随机数据下吞吐约 15 MB/s，与文件级测量一致。

## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 原始数据 | [`data/data.xlsx`](data/data.xlsx) |
| 原始分析脚本 | [`data/data_analysis.py`](data/data_analysis.py) |
| 总览图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| 图表 | [`docs/images/`](docs/images/) |
