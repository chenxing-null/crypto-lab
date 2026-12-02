# 实验一：基于 ProVerif 的密码协议形式化分析

> **简体中文** | [English](report.en.md)
>
> 本文由原始实验报告（`.doc`）整理精简，原始截图保留在 [`docs/images/original/`](../docs/images/original/)。
> 第 5 节是复跑后的修订说明：原报告里三个“修复成功”的结论并不成立。

## 1. 实验目的

1. 掌握 ProVerif 工具的安装方法；
2. 利用 ProVerif 对 Needham-Schroeder 公钥协议进行形式化安全分析；
3. 对实验结果进行分析和总结。

## 2. 实验环境

- 原始实验：Windows 11 + WSL Ubuntu，ProVerif 2.05、Graphviz 2.43
- 本次复跑：Windows 11，ProVerif 2.05（官方 Windows 二进制包）
- 脚本：PowerShell 5.1

## 3. 实验原理

### 3.1 Needham-Schroeder 公钥协议

![NS 公钥协议消息流程](../docs/images/protocol-flow.png)

协议假定双方事先知道对方的公钥，三条消息为：

```text
1. A → B : {Na, A}pkB
2. B → A : {Na, Nb}pkA
3. A → B : {Nb}pkB
```

`Na`、`Nb` 是双方各自生成的随机数（nonce），用来保证新鲜性；会话密钥由 `Nb` 充当。
问题在于第一步：A 只是“从公共信道收到一个公钥”，并没有验证这个公钥是否真的属于 B。

### 3.2 ProVerif 的基本用法

ProVerif 在 Dolev-Yao 模型下工作：加密、签名等原语用 `fun` 声明，用 `reduc` 给出化简规则，
攻击者控制公共信道 `c`。协议写成进程，安全性用查询描述：

```proverif
query attacker(secret).                                  (* 机密性 *)
query x: pkey; inj-event(endBparam(x)) ==> inj-event(beginBparam(x)).   (* 认证 *)
```

`inj-event` 表示注入性对应：每个 `end` 事件都对应一个不同的 `begin` 事件，可以排除重放。
需要特别注意：如果 `end` 事件根本不可达，`end ==> begin` 会**空真**成立，
所以复跑时还要检查事件是否真的能发生。

## 4. 实验步骤与结果

### 4.1 安装与验证

安装 ProVerif 2.05 与 Graphviz，运行 `proverif --help` 确认可用：

![原始实验记录（图 1）](../docs/images/original/fig01.png)

### 4.2 审计 `NS.pv`

先阅读课程下发的 `NS.pv`，理清协议流程与事件的位置：

![原始实验记录（图 2）](../docs/images/original/fig02.png)

模型为双方各定义了开始/结束事件，并声明了 4 个私有秘密与 6 条查询：
响应者认证、发起者认证，以及 4 个 nonce 的机密性。

### 4.3 攻击复现

运行 `proverif NS.pv`：

![原始实验记录（图 3）](../docs/images/original/fig03.png)

ProVerif 找到的中间人攻击过程如下：

![中间人攻击流程](../docs/images/mitm-attack.png)

1. A 收到攻击者公钥 `pk(a)`（冒充 B），发送 `{Na, pkA}pka`；
2. 攻击者解出 `(Na, pkA)`，用 `pkB` 加密后转发给 B；
3. B 解出 `(Na, pkA)`，回 `{Na, Nb}pkA`；
4. 攻击者把该消息原样转发给 A；
5. A 解出 `(Na, Nb)`，回 `{Nb}pka`；
6. 攻击者解出 `Nb`，用 `pkB` 加密后发给 B，B 校验通过并发出两个秘密，攻击者用已知的 `Na`、`Nb` 解密。

查询结果：

```text
Query inj-event(endBparam(x)) ==> inj-event(beginBparam(x)) is false.
Query inj-event(endAparam(x)) ==> inj-event(beginAparam(x)) is true.
Query not attacker(secretANa[]) is true.
Query not attacker(secretANb[]) is true.
Query not attacker(secretBNa[]) is false.
Query not attacker(secretBNb[]) is false.
```

即：**响应者的认证被破坏，响应者的两个 nonce 泄露；发起者的秘密没有泄露**。
注意在这条轨迹里 A 并没有执行 `endAparam`——它发现收到的公钥不是 `pkB` 就停住了，
所以“A 的认证成立”只说明诚实执行时对应关系成立，并不代表 A 在攻击中能完成会话。

### 4.4 协议完善

修复思路是把“身份”和“公钥”强绑定：公钥不再直接从信道读取，而是使用证书机构签发的证书
`sign((id, pk), skCA)`，收到后先验证签名、再取出公钥。

![原始实验记录（图 4，原始 NSfix 的运行结果）](../docs/images/original/fig04.png)

这里需要说明：原报告的 `NSfix.pv` 在复跑时被证明是**空真**的（证书校验实际上从未生效），
已重写，详见 5.1。

### 4.5 五个变体

在 `NS.pv` 的基础上依次分析了 5 个版本：

| 变体 | 新增机制 | 复跑结果 |
|---|---|---|
| `var1` | 与 `NS.pv` 同构的精简版 | 攻击结果完全一致 |
| `var2` | 密钥服务器 + 动态注册 | 攻击者注册恶意主机名后仍可中间人 |
| `var3` | 更复杂的交互与完整事件 | 完整事件对应仍失败 |
| `var4` | 注册限制为“非 A/B 主机” | 仍可注册其他主机名，出现反射轨迹 |
| `var5` | 去掉服务器、裸公钥交换 | 退化为 var1 的中间人攻击 |

原始记录（图 5–图 13 依次为 var1 的结果、var2 的轨迹与修复结果、var3/var4/var5 的模型与结果）：

![原始实验记录（图 5）](../docs/images/original/fig05.png)

![原始实验记录（图 6）](../docs/images/original/fig06.png)

![原始实验记录（图 7）](../docs/images/original/fig07.png)

![原始实验记录（图 8）](../docs/images/original/fig08.png)

![原始实验记录（图 9）](../docs/images/original/fig09.png)

![原始实验记录（图 10）](../docs/images/original/fig10.png)

![原始实验记录（图 11）](../docs/images/original/fig11.png)

![原始实验记录（图 12）](../docs/images/original/fig12.png)

![原始实验记录（图 13）](../docs/images/original/fig13.png)

## 5. 复跑与修订

用 ProVerif 2.05 重新运行全部 11 个模型（6 个漏洞模型 + 5 个修复模型），
其中三个修复模型的“通过”并不可靠：

| 模型 | 原报告结论 | 复跑结论 |
|---|---|---|
| `NSfix` | 修复有效 | **空真**：`ca` 与 `sk(sskCA)` 无关、证书用 `cert()` 构造却按二元组匹配，4 个事件全不可达；已重写 |
| `var2fix` | 修复有效 | 有效，但原查询在同一进程内比较 `beginB/endB`，属同义反复；已改为跨方查询 |
| `var3fix` | 修复有效 | **不成立**：响应者自造会话号，与发起者不一致；已修正为沿用发起者会话号 |
| `var4fix` | 修复有效 | 成立（查询本身是跨方的），仅补可达性检查 |
| `var5fix` | 修复有效 | **机密性空真**：秘密用从未传输的 `sessionKey` 加密；改用 `Nb` 后成立 |

另外两点口径问题：

- `NS.pv`、`var2`、`var5` 的 `endAparam` 记录的是发起者**自己的公钥**（`var2` 直接写死常量 `A`），
  不能直接读作“发起者认证了响应者”；
- `var2` 的攻击在反例中绑定的是攻击者自己的公钥（`get keys(a_3, pk(a_9))`），原报告写的“绑定 Bob 的公钥”不准确。

修正后的模型放在 [`src/fixed/`](../src/fixed)，全部模型可用 [`verify.ps1`](../verify.ps1) 一键复跑：

```powershell
.\verify.ps1
```

## 6. 实验总结

- ProVerif 不需要实现协议细节，只要给出密码原语的抽象和双方的通信过程，就能自动搜索攻击，
  比人工代码审计快得多；
- NS 协议的教训是“身份必须与公钥强绑定”：即使引入了密钥服务器或证书，
  只要注册环节允许把任意主机名绑定到任意公钥，中间人就能换个形式回来；
- 修复是否成立不能只看查询返回值，还要确认被认证的事件可达、认证查询是跨方的、
  保密数据所依赖的密钥确实由双方共享——这三点正是本次复跑修正的三个模型暴露出来的问题。
