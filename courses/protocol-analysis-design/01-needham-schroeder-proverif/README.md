# 实验一：Needham-Schroeder 公钥协议的 ProVerif 形式化分析

**简体中文** | [English](README.en.md)

![协议流程](docs/images/protocol-flow.png)

## 目标

1. 掌握 ProVerif 2.05 的安装与基本用法；
2. 对课程下发的 `NS.pv` 做代码审计，复现 Needham-Schroeder 公钥协议的中间人攻击；
3. 分析课程给出的 5 个变体（密钥服务器、动态注册、证书分发）各自的问题；
4. 复跑 5 个修复模型，修正其中会让验证结果失真的建模缺陷。

## 模型清单

`src/` 是课程原始模型（漏洞版）；`src/fixed/` 是复核整理后的修复版。

| 文件 | 类别 | 说明 | 复跑结论 |
|---|---|---|---|
| [`src/NS.pv`](src/NS.pv) | 漏洞 | Needham-Schroeder 公钥协议（Lowe 攻击） | 攻击可复现：响应者认证失败，B 的 nonce 泄露 |
| [`src/NeedhamSchroederPK-var1.pv`](src/NeedhamSchroederPK-var1.pv) | 漏洞 | 与 `NS.pv` 同构的精简版 | 结果与 `NS.pv` 完全一致 |
| [`src/NeedhamSchroederPK-var2.pv`](src/NeedhamSchroederPK-var2.pv) | 漏洞 | 引入密钥服务器与动态注册 | 攻击者注册恶意主机名后仍可中间人 |
| [`src/NeedhamSchroederPK-var3.pv`](src/NeedhamSchroederPK-var3.pv) | 漏洞 | 更复杂的进程交互与完整事件 | `endBfull` 对应关系失败 |
| [`src/NeedhamSchroederPK-var4.pv`](src/NeedhamSchroederPK-var4.pv) | 漏洞 | 注册限制为“非 A/B 主机” | 仍出现反射轨迹，认证失败 |
| [`src/NeedhamSchroederPK-var5.pv`](src/NeedhamSchroederPK-var5.pv) | 漏洞 | 去掉服务器、回到裸公钥交换 | 中间人攻击重新出现 |
| [`src/fixed/NSfix.pv`](src/fixed/NSfix.pv) | 修复 | CA 证书绑定身份与公钥（**已重写**） | 双向认证成立，四个事件均可达 |
| [`src/fixed/NeedhamSchroederPK-var2fix.pv`](src/fixed/NeedhamSchroederPK-var2fix.pv) | 修复 | 会话号 + 身份绑定（查询改为跨方） | 成立 |
| [`src/fixed/NeedhamSchroederPK-var3fix.pv`](src/fixed/NeedhamSchroederPK-var3fix.pv) | 修复 | 关闭外部注册（**已修正会话号**） | 成立 |
| [`src/fixed/NeedhamSchroederPK-var4fix.pv`](src/fixed/NeedhamSchroederPK-var4fix.pv) | 修复 | 注册表 + 证书 | 成立 |
| [`src/fixed/NeedhamSchroederPK-var5fix.pv`](src/fixed/NeedhamSchroederPK-var5fix.pv) | 修复 | Lowe 修正式（**已修正会话密钥**） | 成立 |

## 快速开始

需要 [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/)（Windows 二进制包解压即用）。

```powershell
.\verify.ps1                                  # 复跑 11 个模型并核对预期结果
.\verify.ps1 -Proverif 'D:\tools\proverif\proverif2.05\proverif.exe'
```

单独运行某个模型：

```powershell
proverif src\NS.pv
proverif src\fixed\NSfix.pv
```

## 结果摘要

| 模型 | 响应者认证 | 发起者认证 | A 的机密性 | B 的机密性 |
|---|:---:|:---:|:---:|:---:|
| `NS.pv` / `var1` | ✗ | ✓\* | ✓ | ✗ |
| `var2` | ✗ | ✓\* | ✓ | ✗ |
| `var3` / `var4` | ✗ | ✓ | ✓ | ✗ |
| `var5` | ✗ | ✓\* | ✓ | ✗ |
| 5 个修复模型 | ✓ | ✓ | ✓ | ✓ |

\* 这几个模型的 `endAparam` 记录的是“自己的公钥”（`var2` 直接写死常量 `A`），
并不表示“发起者认证了响应者”；只有 `var3` / `var4` 的参数是正常的 (发起者, 响应者)。

## 复核说明

原报告“5 个修复版本全部达到安全要求”的结论并不成立：`NSfix` 证书校验从未生效（查询空真）、
`var3fix` 两端会话号不一致、`var5fix` 的会话密钥从未传输；`var2fix` 的查询则是同义反复。
三个模型已修正，全部查询统一为跨方语义，详见[报告](report/report.md)第 8 节。

## 报告与截图

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 协议流程图 | [`docs/images/`](docs/images/) |
| 本次复跑截图 | [`docs/images/runs/`](docs/images/runs/) |
| 原始实验记录（附录，图 1–13） | [`docs/images/original/`](docs/images/original/) |
