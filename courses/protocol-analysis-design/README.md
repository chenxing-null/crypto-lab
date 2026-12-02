# 密码协议分析与设计

**简体中文** | [English](README.en.md)

> 课程：密码协议分析与设计
> 返回：[crypto-lab](../../README.md)

本目录用于《密码协议分析与设计》课程的实验，实验布局与[密码工程](../cryptographic-engineering/README.md)保持一致。

## 实验列表

| # | 实验 | 主题 | 状态 |
|---|------|------|------|
| 01 | [Needham-Schroeder 公钥协议](01-needham-schroeder-proverif/README.md) | ProVerif 形式化分析、中间人攻击、认证与机密性复核 | ✅ 完成 |

## 目录规划

每个实验预计采用与密码工程相同的布局：

```
01-xxx/
├─ src/            协议实现 / 攻击 / 分析代码
├─ provider/       OpenSSL 3 Provider（涉及原语性能时）
├─ data/           原始数据与绘图脚本
├─ report/         实验报告（中文 / English）
├─ docs/images/    图表
├─ build.ps1       构建
└─ verify.ps1      验证
```

## 约定

- 每个实验提供双语 README 与报告；
- 数据、图表、构建与验证脚本齐全；
- 涉及密码原语性能时，提供 OpenSSL Provider 基准，与密码工程部分口径一致。
