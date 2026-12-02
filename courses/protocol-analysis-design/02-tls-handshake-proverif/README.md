# 实验二：TLS 握手的 ProVerif 形式化分析与设计

**简体中文** | [English](README.en.md)

![握手流程](docs/images/handshake-flow.png)

## 目标

1. 用 ProVerif 分析简化版 TLS 握手，复现单向认证下的中间人攻击；
2. 比较三种双向认证的修复路径（CA 证书、服务器端校验、签名内绑定）；
3. 分析前向保密：分别泄露 `skA` 与 `skB`，看已结束会话是否仍安全；
4. 用 `choice` 证明 RoR 安全性，并说明重放为什么会让它失效。

## 模型清单

`src/` 是课程下发的模型；`src/fixed/` 是整理后的分析模型与修复模型。

| 文件 | 类别 | 说明 | 验证结果 |
|---|---|---|---|
| [`src/ex_handshake.pv`](src/ex_handshake.pv) | 课程 | 单向认证的握手 | `s` 泄露（中间人） |
| [`src/ex_handshake_fix.pv`](src/ex_handshake_fix.pv) | 课程 | CA 证书 + nonce | `s` 保密 |
| [`src/ex_handshake_annotated.pv`](src/ex_handshake_annotated.pv) | 课程 | 加事件，服务器端校验 `pkX = pkA` | `s` 保密，认证成立 |
| [`src/ex_handshake_annotated_fixed.pv`](src/ex_handshake_annotated_fixed.pv) | 课程 | 签名内绑定 `pkA` | `s` 保密，认证查询成立 |
| [`src/ex_handshake_forward_secrecy_skA.pv`](src/ex_handshake_forward_secrecy_skA.pv) | 课程 | skA 泄露语句被注释 | `s` 保密 |
| [`src/ex_handshake_forward_secrecy_skB.pv`](src/ex_handshake_forward_secrecy_skB.pv) | 课程 | 协议一开始即公开 `skB` | `s` 泄露 |
| [`src/ex_handshake_RoR.pv`](src/ex_handshake_RoR.pv) | 课程 | 无 `choice`，不构成 RoR 证明 | `s` 保密 |
| [`src/fixed/handshake_mutual_auth.pv`](src/fixed/handshake_mutual_auth.pv) | 修复 | 双向认证 + 事件可达 | 全部成立 |
| [`src/fixed/fs_skA_leak.pv`](src/fixed/fs_skA_leak.pv) | 分析 | `phase 1` 泄露 `skA` | 不满足前向保密 |
| [`src/fixed/fs_skB_safe.pv`](src/fixed/fs_skB_safe.pv) | 分析 | `phase 1` 泄露 `skB` | 满足前向保密 |
| [`src/fixed/ror_replay.pv`](src/fixed/ror_replay.pv) | 分析 | 无新鲜性的 RoR 模型 | 可区分（RoR 失败） |
| [`src/fixed/ror_nonce.pv`](src/fixed/ror_nonce.pv) | 修复 | nonce + RoR | 观测等价成立 |

## 快速开始

需要 [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/)。

```powershell
.\verify.ps1                                  # 复跑 12 个模型并核对预期
.\verify.ps1 -Proverif 'D:\tools\proverif\proverif2.05\proverif.exe'
```

单独运行：

```powershell
proverif src\ex_handshake.pv
proverif src\fixed\ror_nonce.pv
```

## 结果摘要

| 模型 | `s` 保密 | 双向认证 | 前向保密 | RoR |
|---|:---:|:---:|:---:|:---:|
| `ex_handshake` | ✗ | ✗ | — | — |
| `ex_handshake_fix` | ✓ | ✓ | — | — |
| `ex_handshake_annotated` | ✓ | ✓ | — | — |
| `ex_handshake_annotated_fixed` | ✓ | ✓\* | — | — |
| `fs_skA_leak` / `fs_skB_safe` | ✓ | ✓ | ✗ / ✓ | — |
| `ror_replay` / `ror_nonce` | — | — | — | ✗ / ✓ |

\* 该模型的 `termServer` 事件被注释，认证查询是空真；`handshake_mutual_auth` 恢复事件并加了可达性检查。

## 建模要点

- **认证事件成对出现**，且跨方比较：`termClient(k,pkA) ==> acceptsServer(k,pkX)`；
- **前向保密用 `phase 1`**：协议在阶段 0 结束，长期密钥在阶段 1 才泄露；查询会自动变成 `attacker_p1`；
- **RoR 用 `choice[k, rand]`**：含 `choice` 的模型不能再写其他 `query`，需要单独建模；
- **`phase` 的边界**：它假设泄露后不再有新会话；若泄露后仍可建新会话，`skB` 泄露就可以让攻击者
  伪造服务器、让客户端使用攻击者选定的密钥。

## 报告与截图

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 协议流程图 | [`docs/images/`](docs/images/) |
| 运行截图 | [`docs/images/runs/`](docs/images/runs/) |
| 过程截图（附录，图 1–19） | [`docs/images/original/`](docs/images/original/) |
