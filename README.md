# crypto-lab

**简体中文** | [English](README.en.md)

谨以该项目记录在本科期间完成的密码学相关实验。该项目绝大部分内容由本人独立完成。由于前期完成实验任务时，自己并没有结构性总结整理的意识，再加上当时AI的能力并没有现在这么强，内容非常琐碎。现在在AI的辅助下总结开放这个项目，主要目的是用于自己后续的学习以及后续进一步完成密码算法的软件实现优化。

由于本人能力有限，代码以及项目结构并没有那么完善。如果发现该项目中存在错误或者更好的优化实现建议，请直接联系该github账号即可。

## 课程

| 课程 |
|------|
| [密码工程](courses/cryptographic-engineering/README.md) |
| [密码协议分析与设计](courses/protocol-analysis-design/README.md) |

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

该仓库的贡献和使用方式不限。

## 说明

本仓库为个人学习记录，代码为课程作业的个人实现；不包含课程课件、教材与参考资料。
