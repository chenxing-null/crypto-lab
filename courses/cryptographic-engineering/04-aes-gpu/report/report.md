# 实验四：AES-128-ECB 的 GPU 实现

> **简体中文** | [English](report.en.md)
>
> 源码、数据与测试脚本均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

用 CUDA 实现 AES-128-ECB，并与 CPU 的查表法、T 表法对比，考察 GPU 的并行加速效果。

1. 实现 7 个版本：CPU、T-CPU、GPU-1、GPU-2、T-GPU-1、T-GPU-2、T-GPU-3；
2. 1 KB / 1 MB / 10 MB / 100 MB / 1 GB 五档数据各测 5 次取平均；
3. 与 OpenSSL `AES-128-ECB` 逐字节比对，验证正确性；
4. 用 Provider 机制复核 CPU 两个版本。

## 2. 实验原理

- **AES-128-ECB**：128 位分组、10 轮，ECB 各分组独立，天然适合数据并行；
- **GPU 并行**：一个线程处理一个 16 字节分组，网格步长循环覆盖整个缓冲区；
- **常量内存**：S 盒 256 字节放 `__constant__`，同一 warp 内地址一致时可广播；
- **T 表**：S 盒与 P 置换复合为 4 张 256 项 32 位表，减少每轮操作；放共享内存可避开常量缓存冲突。

## 3. 实验环境

- Windows 11；Visual Studio 2022；CUDA 12.6；`-arch=sm_86`
- GPU：NVIDIA GeForce RTX 3050 Laptop（4 GB）
- 对照：OpenSSL 3.4.1（AES-NI）

## 4. 实现与逐版优化

### 4.1 基本映射与主机端流程

所有 GPU 版本共用同一套骨架：

- **一个线程处理一个 16 字节分组**：把缓冲区按 `offset = thread_index * 16` 切片，线程只读写自己那 16 字节；16 字节正好是 4 个 `uint32_t`，后续版本用 4 次 32 位读写代替 `memcpy`，让一个 warp 的访存连续；
- **轮密钥常驻设备**：主机端用 `aes_key_expansion` 扩展出 176 字节，`cudaMemcpy` 到设备，所有线程只读；
- **主机端负责**：读文件 → PKCS#7 填充 → `cudaMalloc` → H2D → 启动内核 → D2H → 写回文件；
- **计时范围**只包含内核执行与必要的数据传输。

| 版本 | 文件 | 网格 | 轮函数 | 查表位置 |
|---|---|---|---|---|
| GPU-1 | `aes_gpu_1.cu` | 1D | S 盒 + 逐位置换 | `__constant__` |
| GPU-2 | `aes_gpu_2.cu` | 2D | S 盒 + 逐位置换 | `__constant__` |
| T-GPU-1 | `aes_t_gpu_1.cu` | 1D | T 表（9 轮） | `__constant__` |
| T-GPU-2 | `aes_t_gpu_2.cu` | 2D | T 表（共享内存） | `__shared__` |
| T-GPU-3 | `aes_t_gpu_3.cu` | 3D | T 表（共享内存） | `__shared__` |

### 4.2 GPU-1：先让 GPU 跑起来（一维网格 + 常量内存 S 盒）

第一版只求"能算对"：

```cuda
unsigned long offset = blockIdx.x * THREADS_PER_BLOCK * AES_BLOCK_SIZE
                     + threadIdx.x * AES_BLOCK_SIZE;
if (offset >= numbytes) return;
uint8_t buf_t[16];
memcpy(buf_t, &buf_d[offset], 16);   // 拷到线程局部
/* 10 轮：AddRoundKey / SubBytes / ShiftRows / MixColumns */
memcpy(&buf_d[offset], buf_t, 16);   // 写回
```

S 盒 256 字节用 `cudaMemcpyToSymbol` 放进 `__constant__` 内存。

这一版有一个**结构性隐患**：`gridDim.x` 是唯一维度，1 GB 数据按每线程 16 字节、每块 1024 线程计算需要 65536 个 block，已经逼近一维网格的上限；数据再大就放不下。

### 4.3 GPU-2：用二维网格消除上限

第二版把 block 索引拆成二维：

```cuda
block_index = blockIdx.y * gridDim.x + blockIdx.x;
thread_index = block_index * blockDim.x + threadIdx.x;
```

主机端让 `gridDim.x` 封顶 65535、`gridDim.y` 补齐，并把 `memcpy` 换成 4 次 `uint32_t` 读写。

结果：1 GB 从 871.3 ms 变成 863.1 ms，**几乎没变**（1.01×）。这说明**网格形状不是瓶颈**——这一版解决的是"能不能算"，不是"算得快不快"。真正的瓶颈在每轮的查表和访存。

### 4.4 T-GPU-1：把 T 表放进常量内存（一次负优化）

按 CPU 的经验，最自然的想法是"减少指令数"：把 S 盒和 P 置换复合为 4 张 256 项 32 位 T 表，前 9 轮每轮只需 4 张表 × 4 次查表，末轮仍走 S 盒。

T0–T3 由主机端预计算，用 `cudaMemcpyToSymbol` 放进 `__constant__`（共 4 KB，容量完全够）。

但实测 1 GB 用时 **1627.4 ms**，比 GPU-2 慢 1.9 倍。原因是常量内存的"广播"只在**同一 warp 内地址一致**时成立；S 盒/ T 表查表时 32 个线程的索引几乎各不相同，常量缓存只能逐个地址串行服务。T 表把每轮的查表次数从 16 次增加到 64 次（16 字节 × 4 表），正好放大了这个串行化——**指令数少了，访存次数多了，结果更慢**。

这一版是整组实验里最有价值的反例：GPU 优化不能只数指令，要先看内存层次。

### 4.5 T-GPU-2：把 T 表搬进共享内存（关键突破）

既然常量内存会串行化，就换一层：每个 block 用 4 KB 共享内存缓存 T0–T3。

```cuda
extern __shared__ uint32_t shared_Tables[];
for (int i = tid; i < 256; i += threads) {
    shared_T0[i] = T0[i];  /* 四个表一起搬 */
}
__syncthreads();           // 全 block 可见后才开始加密
/* 之后 t_table_round_shared() 只查共享内存 */
```

代价是每个 block 启动时要搬 4 KB，但一个 block 处理 1024 个分组（16 KB 数据），摊薄后可以忽略。共享内存的延迟只有几十个周期，且按 bank 并行访问，不像常量内存那样按地址串行。

结果：1 GB 用时 **99.0 ms**，吞吐 **10.3 GB/s**——相对 T-GPU-1 提升 **16.4 倍**，相对 CPU 提升 **93.5 倍**。1 MB 时 0.176 ms，而同为 T 表的 T-GPU-1 要 2.333 ms。

### 4.6 T-GPU-3：三维网格收尾

二维网格的 `gridDim.y` 同样有 65535 的上限（1 GB 时还够用，但更大数据就不够）。第三版把索引推广到三维：

```cuda
block_index = blockIdx.z * (gridDim.x * gridDim.y)
            + blockIdx.y * gridDim.x + blockIdx.x;
```

内核结构与 T-GPU-2 相同，主要做代码整理与网格维度计算。实验数据表未单列这一版，性能与 T-GPU-2 同量级。

### 4.7 优化程度对比

1 GB 输入下每一版相对上一版、相对 CPU 的变化：

| 版本 | 时间 (ms) | 吞吐 (MB/s) | 相对上一版 | 相对 CPU |
|---|---:|---:|---:|---:|
| CPU | 9253.5 | 110.7 | — | 1× |
| T-CPU | 2472.0 | 414.3 | 3.7×（vs CPU） | 3.7× |
| GPU-1 | 871.3 | 1175 | 2.8×（vs T-CPU） | 10.6× |
| GPU-2 | 863.1 | 1186 | **1.01×**（网格修正） | 10.7× |
| T-GPU-1 | 1627.4 | 629 | **0.53×**（T 表进常量内存） | 5.7× |
| T-GPU-2 | 99.0 | 10346 | **16.4×**（T 表进共享内存） | **93.5×** |

### 4.8 思考过程回顾

1. **先跑通**：一维网格 + 常量内存 S 盒，验证结果与 OpenSSL 一致；
2. **再扩展**：二维网格解决一维上限，吞吐不变，确认瓶颈不在网格；
3. **试指令优化**：T 表减少轮函数指令，放进常量内存后反而慢了近一倍；
4. **改内存层次**：T 表搬进共享内存，吞吐提高一个数量级；
5. **补可扩展性**：三维网格，为超过 2D 上限的数据留出空间。

这条路径说明：在 GPU 上做 AES，**主要矛盾是查表的内存层次，而不是算术指令数**；T 表只有在共享内存里才真正兑现了"减少操作"的收益。

## 5. 测试方法

### 5.1 计时

主机端 `cudaEvent`/`chrono` 只圈住内核执行与必要的数据传输；每个版本每档大小重复 5 次取平均，单位 ms。

### 5.2 验证方法

[`verify.ps1`](../verify.ps1)：同一明文、同一密钥（`000102…0e0f`）分别交给 7 个程序加密，密文 MD5 与 `openssl enc -aes-128-ecb` 比对；4 种大小共 28 组。

### 5.3 Provider 复核

[`provider/`](../provider/README.md) 把 CPU 两个版本包装为 `AES-128-ECB-CPU` / `AES-128-ECB-TCPU`：`selftest.exe` 76 项与 OpenSSL 逐字节比对。

## 6. 实验结果与分析

![总览](../docs/images/overview.png)

各版本 5 次平均时间（ms）：

| 大小 | CPU | T-CPU | GPU-1 | GPU-2 | T-GPU-1 | T-GPU-2 |
|---|---:|---:|---:|---:|---:|---:|
| 1 KB | 0.010 | 0.544 | 0.605 | 0.688 | 0.592 | 0.058 |
| 1 MB | 9.45 | 3.22 | 1.45 | 1.50 | 2.33 | 0.176 |
| 10 MB | 90.4 | 25.0 | 10.2 | 10.3 | 18.0 | 1.07 |
| 100 MB | 920 | 234.5 | 94.8 | 94.3 | 174.4 | 10.0 |
| 1 GB | 9253.5 | 2472.0 | 871.3 | 863.1 | 1627.4 | 99.0 |

1 GB 吞吐（MB/s）：CPU 110.7、T-CPU 414.3、GPU-1 1175、GPU-2 1186、T-GPU-1 629、T-GPU-2 10346。

分析：

1. **GPU 对大文件收益明显**：GPU-2 约 1.19 GB/s，是 CPU 的 10.7 倍；
2. **T 表在 GPU 上不一定更快**：T-GPU-1 把 T 表放常量内存，bank 冲突使其只有 629 MB/s，慢于 S 盒版；
3. **共享内存是关键**：T-GPU-2 把表复制到共享内存，达到 10.3 GB/s，是 CPU 的 93.5 倍；
4. **小文件受启动开销支配**：1 KB 时 GPU 全部慢于 CPU，因为内核启动与 H2D/D2H 传输占主导；
5. GPU 仍远低于 OpenSSL 的 AES-NI（约 12 GB/s 量级），但差距已从 CPU 的 100 倍缩小到约 1 倍。

## 7. 验证结果

| 验证项 | 结果 |
|---|---|
| 7 个实现 × 4 种大小与 OpenSSL 比对 | **28/28 全部一致** |
| CPU provider 逐字节比对 | **76 项全部通过** |
| CPU provider 文件级 | **8/8 一致** |

## 8. 结论

1. 一个线程一个分组的映射配合常量/共享内存，GPU 可把 AES-128-ECB 提升到约 10 GB/s；
2. T 表是否有效取决于内存层次：常量内存会因 bank 冲突变慢，共享内存才能发挥优势；
3. 小文件应留在 CPU；大文件批量加密适合 GPU；
4. CPU 两个版本通过 Provider 暴露给 OpenSSL，便于与标准实现对照。

## 9. 源码、数据与脚本索引

| 内容 | 位置 |
|---|---|
| 7 个实现 | [`../src/`](../src/) |
| Provider | [`../provider/`](../provider/README.md) |
| 原始数据 | [`../data/data.xlsx`](../data/data.xlsx) |
| 总览图脚本 | [`../data/plot_summary.py`](../data/plot_summary.py) |
| 图表 | [`../docs/images/`](../docs/images/) |
| 构建与验证 | [`../build.ps1`](../build.ps1)、[`../verify.ps1`](../verify.ps1) |
