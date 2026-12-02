# crypto-lab

**简体中文** | [English](README.en.md)

> 一句话简介：<!-- 可自行补充，例如“密码学课程实验与学习记录，涵盖密码工程与密码协议分析与设计两门课程”。 -->

## 课程

| 课程 | 内容 | 实验 |
|------|------|------|
| [密码工程](courses/cryptographic-engineering/README.md) | 原语实现与优化、侧信道、Provider 基准 | 01–07 ✅ |
| [密码协议分析与设计](courses/protocol-analysis-design/README.md) | 协议分析、设计与实现 | 建设中 |

<!-- 可在此补充课程简介、学习目标、实验与课程知识点的对应关系等 -->

## 目录结构

```
crypto-lab/
├─ courses/
│  ├─ cryptographic-engineering/     密码工程：实验 01–07
│  │  ├─ 01-aes-ctr/
│  │  ├─ 02-des-cbc/
│  │  ├─ 03-aes-bitsliced/
│  │  ├─ 04-aes-gpu/
│  │  ├─ 05-sm4-aesni/
│  │  ├─ 06-rsa-montgomery/
│  │  └─ 07-sha256-ni/
│  └─ protocol-analysis-design/      密码协议分析与设计（建设中）
├─ requirements.txt
└─ .gitignore
```

## 环境

- Windows 11
- MSYS2 UCRT64：gcc 14、OpenSSL 3.4.1
- Visual Studio 2022 / CUDA 12.6（部分实验）
- Python 3.12（绘图，依赖见 [`requirements.txt`](requirements.txt)）

### Python 依赖

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 快速开始

以密码工程的实验一为例：

```powershell
cd courses\cryptographic-engineering\01-aes-ctr\provider
.\build.ps1
$env:OPENSSL_MODULES = $PWD
.\selftest.exe
```

## 约定

- 每个实验包含 `src/`、`provider/`、`data/`、`report/`、`docs/images/`、`build.ps1`、`verify.ps1`；
- README 与报告均为中英双语，顶部有语言切换；
- 验证脚本统一输出 `[ OK ]` / `[FAIL]`，并以“全部通过”结束。

<!-- 可自行补充：仓库约定、贡献方式、致谢等 -->
## 说明

本仓库为个人学习记录，代码为课程作业的个人实现；不包含课程课件、教材与参考资料。
