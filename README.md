# crypto-lab

**简体中文** | [English](README.en.md)

《密码工程》课程实验与学习记录。每个实验都包含：可编译的源码、实验报告、原始数据与图表；部分实验附有 OpenSSL 3 Provider 化的测试脚手架。

## 实验进度

| # | 实验 | 关键技术 | 状态 |
|---|------|----------|------|
| 01 | [AES-128-CTR 优化](experiments/01-aes-ctr/README.md) | OpenMP、AES-NI、Provider 基准测试 | ✅ 完成 |
| 02 | [DES-CBC T 表法](experiments/02-des-cbc/README.md) | T 表预计算、计时侧信道 | ✅ 完成 |
| 03 | [AES-128-ECB 比特切片](experiments/03-aes-bitsliced/README.md) | 布尔门电路 S 盒、常数时间 | ✅ 完成 |
| 04 | [AES-128-ECB GPU 实现](experiments/04-aes-gpu/README.md) | CUDA、常量/共享内存、Provider | ✅ 完成 |
| 05 | [SM4 的 AES-NI 实现](experiments/05-sm4-aesni/README.md) | 同构映射、AES-NI、8 块流水 | ✅ 完成 |
| 06 | [RSA 与蒙哥马利模幂](experiments/06-rsa-montgomery/README.md) | CRT、窗口法、双线程、Provider | ✅ 完成 |
| 07 | [SHA-NI 加速 SHA-256](experiments/07-sha256-ni/README.md) | SHA 扩展指令、Digest Provider | ✅ 完成 |

## 目录结构

```
crypto-lab/
├─ experiments/
│  ├─ 01-aes-ctr/
│  │  ├─ src/            6 个实现（基准 / OpenMP / AES-NI / 组合 / OpenSSL 对照）
│  │  ├─ provider/       OpenSSL 3 Provider 脚手架（构建、自检、基准）
│  │  ├─ data/           原始数据与绘图脚本
│  │  ├─ report/         实验报告
│  │  └─ docs/images/    图表
│  └─ ...
├─ notes/                课程笔记（后续补充）
└─ tools/                通用脚本（后续补充）
```

## 环境

- Windows 11
- MSYS2 UCRT64：gcc 14、OpenSSL 3.4.1
- Visual Studio 2022 / CUDA 12.6（部分实验）
- Python 3.12（绘图，依赖见 [`requirements.txt`](requirements.txt)）

### Python 依赖安装

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

激活后即可运行绘图脚本，例如：

```powershell
python experiments/01-aes-ctr/data/plot_summary.py
```

## 快速开始

以实验一为例：

```powershell
# 编译基准实现
g++ -O3 src/AES-128-CTR.cpp -o aes.exe

# Provider 基准测试
cd experiments/01-aes-ctr/provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
.\run_speed.ps1
```

## 说明

本仓库为个人学习记录，代码为课程作业的个人实现；不包含课程课件、教材与参考资料。
