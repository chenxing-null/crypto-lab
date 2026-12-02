# 密码协议分析与设计

**简体中文** | [English](README.en.md)

> 课程：密码协议分析与设计
> 返回：[crypto-lab](../../README.md)

本目录用于《密码协议分析与设计》课程的实验。课程以形式化验证为主，实验布局按这一特点组织，与[密码工程](../cryptographic-engineering/README.md)（性能优化方向）不同。

## 实验列表

| # | 实验 | 主题 | 状态 |
|---|------|------|------|
| 01 | [Needham-Schroeder 公钥协议](01-needham-schroeder-proverif/README.md) | ProVerif 形式化分析、中间人攻击、认证与机密性复核 | ✅ 完成 |
| 02 | [TLS 握手](02-tls-handshake-proverif/README.md) | 中间人攻击、双向认证、前向保密、RoR | ✅ 完成 |

## 环境准备

- [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/)：Windows 二进制包解压即可使用；
- PowerShell 5.1 及以上；
- 进入任一实验目录执行 `.\verify.ps1`，即可复跑该实验的全部模型并核对预期结果。

## 目录规划

每个实验按本课程的特点组织（以形式化验证为主，不涉及性能基准）：

```
01-xxx/
├─ src/            协议模型（ProVerif 等）；复核后的修复模型放在 src/fixed/
├─ report/         实验报告（中文 / English）
├─ docs/images/    协议流程图；原始实验截图放在 docs/images/original/
└─ verify.ps1      一键复跑与结果核对
```

## 约定

- 每个实验提供双语 README 与报告；
- 报告由原始 `.doc` / `.docx` 整理精简，原始截图保留作为实验记录；
- 漏洞模型与修复模型分开存放（`src/` 与 `src/fixed/`），修复模型必须带事件可达性检查；
- `verify.ps1` 复跑全部模型：漏洞模型应复现，修复模型应成立且事件可达；
- 需要图示时提供协议流程 / 攻击流程示意图。
