# 实验一：Needham-Schroeder 公钥协议的 ProVerif 形式化分析

**简体中文** | [English](README.en.md)

![协议流程](docs/images/protocol-flow.png)

## 目标

1. 掌握 ProVerif 2.05 的安装与基本用法；
2. 对课程下发的 `NS.pv` 做代码审计，复现 Needham-Schroeder 公钥协议的中间人攻击；
3. 分析 5 个变体（密钥服务器、动态注册、证书分发）在身份与公钥绑定上的不同做法；
4. 给出经形式化验证的修复模型，并说明怎样排除“查询通过但实际没验证到东西”的假通过。

## 模型清单

`src/` 是课程下发的协议模型（漏洞版）；`src/fixed/` 是修复版。

| 文件 | 类别 | 说明 |
|---|---|---|
| [`src/NS.pv`](src/NS.pv) | 漏洞 | Needham-Schroeder 公钥协议（Lowe 攻击） |
| [`src/NeedhamSchroederPK-var1.pv`](src/NeedhamSchroederPK-var1.pv) | 漏洞 | 与 `NS.pv` 同构的精简版 |
| [`src/NeedhamSchroederPK-var2.pv`](src/NeedhamSchroederPK-var2.pv) | 漏洞 | 密钥服务器 + 动态注册 |
| [`src/NeedhamSchroederPK-var3.pv`](src/NeedhamSchroederPK-var3.pv) | 漏洞 | 更复杂的交互与完整事件 |
| [`src/NeedhamSchroederPK-var4.pv`](src/NeedhamSchroederPK-var4.pv) | 漏洞 | 注册限制为“非 A/B 主机” |
| [`src/NeedhamSchroederPK-var5.pv`](src/NeedhamSchroederPK-var5.pv) | 漏洞 | 去掉服务器，回到裸公钥交换 |
| [`src/fixed/NSfix.pv`](src/fixed/NSfix.pv) | 修复 | CA 证书把身份与公钥绑定 |
| [`src/fixed/NeedhamSchroederPK-var2fix.pv`](src/fixed/NeedhamSchroederPK-var2fix.pv) | 修复 | 会话号 + 身份绑定，跨方认证查询 |
| [`src/fixed/NeedhamSchroederPK-var3fix.pv`](src/fixed/NeedhamSchroederPK-var3fix.pv) | 修复 | 关闭外部注册，沿用发起者会话号 |
| [`src/fixed/NeedhamSchroederPK-var4fix.pv`](src/fixed/NeedhamSchroederPK-var4fix.pv) | 修复 | 注册表 + 证书 |
| [`src/fixed/NeedhamSchroederPK-var5fix.pv`](src/fixed/NeedhamSchroederPK-var5fix.pv) | 修复 | Lowe 修正式，`Nb` 作会话密钥 |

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

\* 这几个模型的 `endAparam` 记录的是发起者自己的公钥（`var2` 写死常量 `A`），
它表示“发起者会话可以正常结束”，不表示“发起者认证了响应者”；只有 `var3` / `var4`
的参数是正常的 (发起者, 响应者)。

## 建模要点

形式化分析的结论完全取决于查询怎么写，本实验在建模时固定检查三件事：

- **事件可达**：每个修复模型额外带 `query event(endX(...))`，输出 `is false` 才说明事件确实能发生，
  否则认证查询会空真成立；
- **查询跨方**：认证查询比较的是双方的事件（`endB(i,r,s) ==> beginA(r,i,s)`），
  而不是同一进程内的 `begin`/`end`；
- **密钥共享**：机密性所依赖的会话密钥必须由双方共同掌握（本实验用 `Nb`），
  不能是一个谁也没收到的随机值。

## 报告与截图

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 协议流程图 | [`docs/images/`](docs/images/) |
| 运行截图 | [`docs/images/runs/`](docs/images/runs/) |
| 过程截图（附录，图 1–13） | [`docs/images/original/`](docs/images/original/) |
