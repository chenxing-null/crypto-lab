# 实验一：Needham-Schroeder 公钥协议的 ProVerif 形式化分析

**简体中文** | [English](README.en.md)

![结果总览](docs/images/overview.png)

## 目标

1. 掌握 ProVerif 2.05 的安装与基本用法；
2. 对课程下发的 `NS.pv` 做代码审计，复现 Needham-Schroeder 公钥协议的中间人攻击；
3. 分析课程给出的 5 个变体（密钥服务器、动态注册、证书分发）各自的问题；
4. 对 5 个“修复版”模型逐条复核，指出会让验证结果失真的建模缺陷，并给出修正实现。

## 模型清单

`src/` 是课程原始模型（漏洞版）；`src/fixed/` 是本次复核整理后的修复版。

| 文件 | 类别 | 说明 | 复核结论 |
|---|---|---|---|
| [`src/NS.pv`](src/NS.pv) | 漏洞 | Needham-Schroeder 公钥协议（Lowe 攻击） | 攻击可复现：响应者认证失败，B 的 nonce 泄露 |
| [`src/NeedhamSchroederPK-var1.pv`](src/NeedhamSchroederPK-var1.pv) | 漏洞 | 与 `NS.pv` 同构的精简版 | 结果与 `NS.pv` 完全一致 |
| [`src/NeedhamSchroederPK-var2.pv`](src/NeedhamSchroederPK-var2.pv) | 漏洞 | 引入密钥服务器与动态注册 | 攻击者可注册任意主机名并绑定任意公钥（反例中为自己的公钥），再转发完成中间人 |
| [`src/NeedhamSchroederPK-var3.pv`](src/NeedhamSchroederPK-var3.pv) | 漏洞 | 更复杂的进程交互、证书与完整事件 | 注册缺陷仍在，`endBfull` 对应关系失败 |
| [`src/NeedhamSchroederPK-var4.pv`](src/NeedhamSchroederPK-var4.pv) | 漏洞 | 注册限制为“非 A/B 主机” | 攻击者仍可注册其他主机名并绑定任意公钥；反例中出现 A 与自己通信的反射轨迹 |
| [`src/NeedhamSchroederPK-var5.pv`](src/NeedhamSchroederPK-var5.pv) | 漏洞 | 去掉服务器、回到裸公钥交换 | 中间人攻击重新出现，B 的 nonce 泄露 |
| [`src/fixed/NSfix.pv`](src/fixed/NSfix.pv) | 修复 | 用 CA 证书把身份与公钥绑定（**已重写**） | 双向认证成立，四个事件（beginA/endA/beginB/endB）均可达 |
| [`src/fixed/NeedhamSchroederPK-var2fix.pv`](src/fixed/NeedhamSchroederPK-var2fix.pv) | 修复 | 会话号 + 身份绑定（查询已改为跨方） | 成立 |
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
并不是“发起者认定的对方身份”，所以该查询为真只能说明发起者会话正常结束，不能当作“A 能认证 B”的证据。
`var3` / `var4` 的 `endAparam(xA, hostX)` 才是正常的 (发起者, 响应者) 参数。

## 复核与修正

原报告里“5 个修复版本全部达到安全要求”的结论**并不成立**，复核发现三类建模缺陷：

1. **`NSfix.pv`：证书校验从未生效，属性查询全部空真。**
   模型里 `free ca: spkey` 与 `free sskCA: sskey [private]` 是两个互不相关的自由名称，
   `checksign(sign(...), ca)` 永远不会化简；证书又用 `cert(id, pk)` 构造，却按二元组 `(id, pk)` 匹配。
   结果 4 个事件全部不可达，6 条认证/机密性查询“为真”只是空真。修正后（`pkCA = spk(skCA)`、证书用二元组签名）重写通过。

2. **`var3fix.pv`：两端会话号不一致。**
   响应者自己 `new sessionId`，与发起者的会话号永远不等，跨方认证查询必然为假；
   原来的查询只在同一方进程内比较 `endB` 与 `beginB`，把这个问题掩盖了。改为沿用发起者会话号后成立。

3. **`var5fix.pv`：会话密钥从未传输。**
   秘密用 `new sessionKey` 加密，而这个密钥谁也没拿到，机密性查询空真。
   改用 `Nb` 作为会话密钥后仍有意义地成立。

另外，`var2fix` 原本的认证查询把 `beginB` 与 `endB` 放在同一个进程里比较，属于同义反复；
改为跨方查询后仍成立。`var4fix` 的查询本身是跨方的，直接通过。

## 报告与数据

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 复跑结果 | [`data/verify_results.csv`](data/verify_results.csv) |
| 绘图脚本 | [`data/plot_summary.py`](data/plot_summary.py) |
| 图表 | [`docs/images/`](docs/images/) |
