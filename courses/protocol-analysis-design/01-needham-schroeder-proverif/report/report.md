# 实验一：Needham-Schroeder 公钥协议的形式化分析与设计

> **简体中文** | [English](report.en.md)
>
> 本文记录一次完整的协议分析过程：先说明威胁模型与分析目标，再把协议写成 ProVerif 模型，
> 由工具找出攻击，最后分析“怎样修才算修好”。
> 文中截图均来自实际运行输出，实验过程中的终端截图见附录。

## 实验环境

- 操作系统：Windows 11
- 形式化工具：ProVerif 2.05（官方 Windows 二进制包，`proverif --help` 可查看版本）
- 脚本：PowerShell 5.1；模型统一通过 [`verify.ps1`](../verify.ps1) 复跑
- 图表：Python 3.12 + matplotlib（依赖见仓库根目录 [`requirements.txt`](../../../../requirements.txt)）

## 1. 实验目的

1. 掌握 ProVerif 的安装与基本用法；
2. 用 ProVerif 对 Needham-Schroeder 公钥协议（NS 公钥协议）做形式化安全分析；
3. 理解“认证”与“机密性”在符号模型下如何被精确定义、如何被攻击破坏；
4. 分析 5 个变体，搞清楚“身份与公钥的绑定”为什么会成为协议设计的核心；
5. 验证修复模型，识别“查询通过但实际没有验证到东西”的假通过。

## 2. 威胁模型与分析目标

### 2.1 Dolev-Yao 攻击者

形式化分析不假设攻击者只会偷听。在 Dolev-Yao 模型中，攻击者完全控制公共信道 `c`：

- 可以截获、删除、篡改、重放任何消息；
- 可以用自己已知的密钥加密、解密、签名；
- 可以生成任意公开项（nonce、密钥对、拼接、投影）；
- 唯一不能做的是：在不知道密钥的情况下解密，或伪造签名。

协议的正确性因此被归结为一个**符号层面的可达性问题**：从初始知识出发，
攻击者能否通过有限步推导得到某个秘密，或让某个“本不该发生”的事件发生。

### 2.2 认证与机密性的形式化定义

“认证”在形式化方法里不是一句口号，而是事件之间的**对应关系**（correspondence）：

```proverif
(* 只要响应者 B 结束，就说明发起者 A 曾经开始过 *)
query x: pkey; inj-event(endBparam(x)) ==> inj-event(beginBparam(x)).
```

- `event(...)` 是协议在关键位置埋下的标记；
- `==>` 表示“右边必须先于左边发生”；
- `inj-` 表示**注入性**：每个 `end` 必须对应一个**不同**的 `begin`，
  从而排除“把同一次会话重放多次”这种伪认证。

机密性写成 `query attacker(secret)`：ProVerif 输出 `not attacker(secret[]) is true`
表示攻击者永远推不出这个秘密。

这两类查询都有一个共同的前提：**被查询的事件必须真的能发生**。
如果 `end` 根本不可达，`end ==> begin` 会空真成立；如果秘密从来没被发出，
`attacker(secret)` 也会空真为假。后文会看到，这正是三处“修复成功”假象的根源。

## 3. NS 公钥协议的设计意图

### 3.1 协议流程

![NS 公钥协议消息流程](../docs/images/protocol-flow.png)

```text
1. A → B : {Na, A}pkB
2. B → A : {Na, Nb}pkA
3. A → B : {Nb}pkB
```

### 3.2 每条消息在做什么

- **第 1 条**：A 生成随机数 `Na`，连同自己的身份一起用 B 的公钥加密。
  `Na` 的作用是让 B 确认“这条消息是新鲜的”，防止重放；
- **第 2 条**：B 把 `Na` 原样带回，并附上自己的 `Nb`，用 A 的公钥加密。
  A 看到 `Na` 就能确认对方确实收到了自己的消息；
- **第 3 条**：A 把 `Nb` 带回，B 确认后双方以 `Nb` 作为会话密钥。

设计者假设：**双方事先知道对方的公钥**。问题正出在这个假设——在真实网络里，
A 的“B 的公钥”只能从信道或目录获得，而协议本身没有任何机制验证这个公钥真的属于 B。

## 4. 用 ProVerif 建模

### 4.1 原语抽象

ProVerif 不实现密码算法，只保留其代数性质：

```proverif
fun aenc(bitstring, pkey): bitstring.
reduc forall x: bitstring, y: skey; adec(aenc(x, pk(y)),y) = x.

fun sign(bitstring, sskey): bitstring.
reduc forall x: bitstring, y: sskey; checksign(sign(x,y), spk(y)) = x.

fun senc(bitstring, bitstring): bitstring.
reduc forall x: bitstring, y: bitstring; sdec(senc(x,y),y) = x.
```

`reduc` 给出的是“解密再加密回到原文”这种**等式**，工具据此推导攻击者能算出什么。
这个抽象忽略了分组模式、填充、实现漏洞，但对协议逻辑层面的缺陷足够敏感。

### 4.2 进程与事件埋点

课程模型把双方写成两个可重复的进程，并在关键位置埋事件：

```proverif
let processA(pkB: pkey, skA: skey) =
  in(c, pkX: pkey);                 (* 从信道“拿到 B 的公钥” *)
  event beginBparam(pkX);
  new Na: bitstring;
  out(c, aenc((Na, pk(skA)), pkX));
  in(c, m: bitstring);
  let (=Na, NX) = adec(m, skA) in
  out(c, aenc(NX, pkX));
  if pkX = pkB then
    event endAparam(pk(skA));       (* A 只有在 pkX = pkB 时才“完成” *)
  ...

let processB(pkA: pkey, skB: skey) =
  in(c, m: bitstring);
  let (NY, pkY) = adec(m, skB) in
  event beginAparam(pkY);
  new Nb: bitstring;
  out(c, aenc((NY, Nb), pkY));
  in(c, m3: bitstring);
  if Nb = adec(m3, skB) then
    if pkY = pkA then
      event endBparam(pk(skB));
  ...
```

这里有两点值得注意，它们直接影响结论怎么读：

1. A 接收 `pkX` 时没有任何验证动作，`event beginBparam(pkX)` 记录的是“A 以为对方是这把钥匙的主人”；
2. `endAparam` 的参数是 **A 自己的公钥** `pk(skA)`，而 `beginAparam` 的参数是 **B 收到的对方公钥** `pkY`。
   两侧参数含义并不对称，所以这条查询为真只能说明“诚实执行时事件能对应”，
   不能读成“A 认证了 B”。

### 4.3 查询

```proverif
query x: pkey; inj-event(endBparam(x)) ==> inj-event(beginBparam(x)).
query x: pkey; inj-event(endAparam(x)) ==> inj-event(beginAparam(x)).
query attacker(secretANa); attacker(secretANb);
      attacker(secretBNa); attacker(secretBNb).
```

建模完成后，所有问题都变成“这 6 条查询的答案是什么”。

### 4.4 建模时最容易踩的三个坑

- **空真**：`end` 不可达时对应式恒真；
- **同方比较**：把 `begin` 和 `end` 埋在同一条进程里，查询必然成立，却没有验证对方；
- **参数语义不一致**：两侧事件记录的东西不是同一回事，结论无法解释。

这三条会在第 6、8 节反复出现。

## 5. 攻击的发现与解读

### 5.1 运行

![ProVerif 版本](../docs/images/runs/run-01-version.png)

运行 `proverif src/NS.pv`，ProVerif 自动搜索到一条攻击轨迹：

![NS.pv 攻击轨迹](../docs/images/runs/run-02-ns-trace.png)

### 5.2 轨迹逐行解释

![中间人攻击流程](../docs/images/mitm-attack.png)

1. `in(c, pk(a))`：A 从信道收到的“B 的公钥”其实是攻击者的 `pk(a)`；
2. A 发出 `aenc((Na,pkA), pk(a))`，触发 `beginBparam(pk(a))`；
3. 攻击者用 `sk(a)` 解出 `(Na, pkA)`，再用真正的 `pkB` 加密转发给 B；
4. B 解出后触发 `beginAparam(pkA)`，回 `aenc((Na,Nb), pkA)`；
5. 攻击者把这条消息原样转给 A；A 解出 `(Na,Nb)`，回 `aenc(Nb, pk(a))`；
6. 攻击者解出 `Nb`，用 `pkB` 加密后发给 B；
7. B 校验通过，触发 `endBparam(pkB)`，随后发出两个秘密；
8. 攻击者用已知的 `Na`、`Nb` 解出 `secretBNa`、`secretBNb`。

关键在于：**B 从头到尾都以为自己在和 A 说话**，而 A 也确实在和“B 的公钥主人”通信——
只不过那个公钥不是 B 的。协议没有提供任何手段让 A 发现这一点。

### 5.3 查询结果怎么读

![NS.pv 查询结果](../docs/images/runs/run-03-ns-summary.png)

```text
Query inj-event(endBparam(x)) ==> inj-event(beginBparam(x)) is false.
Query inj-event(endAparam(x)) ==> inj-event(beginAparam(x)) is true.
Query not attacker(secretANa[]) is true.
Query not attacker(secretANb[]) is true.
Query not attacker(secretBNa[]) is false.
Query not attacker(secretBNb[]) is false.
```

- **响应者认证失败**：B 结束时的 `beginBparam` 对应不上——B 认为的会话伙伴是“持 `pk(a)` 的人”，
  而 A 的认知里对方是 B；
- **B 的两个 nonce 泄露**：`Na`、`Nb` 都出现在攻击者可以解密的消息里；
- **A 的秘密没有泄露**：因为 A 在 `pkX = pkB` 不成立时直接停住，根本走不到最后两条 `out`。
  这也解释了为什么 `endAparam` 的查询是 `true`：这条轨迹里 A 压根没有执行 `endAparam`。
  所以“A 的认证成立”不能理解为“攻击对 A 无效”，它只说明该事件在诚实执行时可对应。

这正是 NS 攻击的经典结论：**认证的破坏是单向的，但机密性的破坏是实打实的**。

## 6. 修复的设计

### 6.1 设计原则：把身份和公钥绑死

攻击成立的根因不是加密不够强，而是 A 无法判断“这把公钥属于谁”。因此修复必须提供
**身份到公钥的认证绑定**。课程模型采用证书机构（CA）：

```proverif
(* CA 签发 (身份, 公钥) 的证书 *)
out(c, sign((idA, pkA), skCA));
out(c, sign((idB, pkB), skCA));

(* A 只接受“属于 B”的证书 *)
in(c, certB: bitstring);
let (=idB, pkB: pkey) = checksign(certB, pkCA) in
```

注意两个细节，它们决定了修复是否真的生效：

1. `pkCA` 必须真的是 `spk(skCA)`，否则 `checksign` 永远化简不了；
2. 证书内容要按**二元组** `(id, pk)` 构造，验证时也按二元组匹配。

### 6.2 修复后的验证

![NSfix 验证结果](../docs/images/runs/run-04-nsfix.png)

双向认证与四个秘密全部成立；再加上可达性查询（`not event(...) is false`），
确认这些 `end` 事件确实能发生，不是空真。

### 6.3 为什么“查询全 true”不等于修好了

比较三个反例：

| 现象 | 症状 | 检查方法 |
|---|---|---|
| 证书校验从未生效 | 所有 `end` 事件不可达，认证/机密性查询全为真 | 加 `query event(endX(...))` 看是否可达 |
| 会话号两端不一致 | 跨方认证查询必假，但同方查询照样为真 | 把 `end`/`begin` 放到双方，检查参数是否可比 |
| 会话密钥从未传输 | 秘密没人能解，机密性查询空真 | 问一句“这个密钥对方怎么拿到” |

这三种情况都会让工具输出“true”，但协议其实没有被验证到任何东西。
形式化分析的价值有一半在于**设计查询**：查询写得不对，工具只会给你一个漂亮的假象。

## 7. 五个变体：在密钥分发上做文章

### 7.1 变体与差异

| 变体 | 引入的机制 | 想解决的问题 | 验证结果 |
|---|---|---|---|
| `var1` | 与 `NS.pv` 同构的精简版 | 作为对照 | 攻击完全一致 |
| `var2` | 密钥服务器 `processS` + 动态注册 `processK` | 用“主机名→公钥”的签名证书替代裸公钥 | 仍被中间人攻破 |
| `var3` | 更复杂的交互、完整事件（`endBfull` 等） | 用完整参数刻画认证 | 完整事件对应失败 |
| `var4` | 注册限制为“非 A/B 主机”、`choosekey` | 限制攻击者能注册的名字 | 仍出现反射轨迹 |
| `var5` | 去掉服务器，回到裸公钥交换 | 对照“无证书”情形 | 退化为 var1 的攻击 |

### 7.2 注册环节为什么是难点

`var2` 的注册进程本质上是：

```proverif
let processK =
  in(c, (h: host, k: pkey));
  insert keys(h, k).
```

它允许**任何主机名绑定任何公钥**。攻击者可以注册 `a_3 ↦ pk(a_9)`，
再让 A 与 `a_3` 握手；服务器会老老实实为 `a_3` 签发“公钥是 `pk(a_9)`”的证书。

![var2 查询结果](../docs/images/runs/run-06-var2-summary.png)

反例轨迹里可以看到 `get keys(a_3, pk(a_9))`：攻击者绑定的是自己的公钥，随后把 A 的消息转发给 B。

`var3`/`var4` 增加了完整事件，问题依旧：`endBfull` 与 `beginBfull` 对应不上，
说明“认证”要求的不只是加密正确，还要求双方对**身份、会话、nonce** 的认知一致。

## 8. 修复模型的有效性检查

修复之后最容易犯的错误，是看到“查询全为 true”就认为协议安全。有三类情况会让工具给出虚假的通过；
本节给出错误写法、症状与正确做法，这些检查都固化在 `src/fixed/` 与 `verify.ps1` 里。

### 8.1 空真：证书可能从未被验证

```proverif
free ca: spkey.
free sskCA: sskey [private].
fun cert(identity, pkey): bitstring.
let (idX: identity, pkX: pkey) = checksign(certX, ca) in
```

这段写法的两个问题：

1. `ca` 与 `spk(sskCA)` 是两个互不相关的自由名称，`checksign(sign(m, sskCA), ca)` 永远不会化简；
2. 证书用 `cert(id, pk)` 构造，却按二元组 `(id, pk)` 匹配。

症状是 `beginBparam`、`endAparam`、`beginAparam`、`endBparam` **全部不可达**，
6 条属性查询全部空真——工具输出一片 `true`，协议却什么都没验证到。

正确做法：在 `process` 中生成并发布 `pkCA = spk(skCA)`；证书用二元组签名 `sign((id, pk), skCA)`；
验证时写 `let (=idB, pkB) = checksign(certB, pkCA)`。再加
`query i: identity, r: identity, s: bitstring; event(endA(i,r,s)).` 做可达性检查：
只有输出 `not event(...) is false` 才说明事件确实能发生。

### 8.2 会话号必须两端一致

如果响应者在进程开头自己 `new sessionId`，而发起者用另一个会话号，
跨方认证查询 `endB(i,r,s) ==> beginA(r,i,s)` 必然为假——两边的会话号几乎不可能相等。

正确做法：响应者沿用发起者的会话号（`let sessionId = recvSessionId in`），
再以跨方查询验证。

### 8.3 会话密钥必须双方共享

```proverif
new sessionKey: bitstring;
out(c, senc(secretA, sessionKey))
```

`sessionKey` 既没发给对方，也没从共享 nonce 派生，攻击者本来就不可能解密，
机密性查询为真只是空真。正确做法是使用双方共享的 `Nb` 作为会话密钥。

### 8.4 认证查询必须跨方

如果 `beginB` 与 `endB` 都写在发起者进程里，查询 `endB(i,r,s) ==> beginB(i,r,s)`
只要进程能走到结尾就成立，它没有验证响应者是否参与。

正确做法是比较双方的事件：`endB(i,r,s) ==> beginA(r,i,s)` 与 `endA(r,i,s) ==> beginB(i,r,s)`。

### 8.5 检查结果

![var3fix 验证结果](../docs/images/runs/run-05-var3fix.png)

11 个模型（6 个漏洞模型 + 5 个修复模型）全部符合预期，可用 [`verify.ps1`](../verify.ps1) 一键复跑：

```powershell
.\verify.ps1
```

## 9. 结论与方法论

### 9.1 协议设计的三条教训

1. **身份与公钥必须在协议内被认证绑定**。只要 A 能接受任意公钥冒充 B，中间人攻击就成立；
2. **密钥分发/注册环节和协议正文同等重要**。证书签得再规范，注册处允许任意绑定，攻击照样成立；
3. **认证要求双方对“身份、会话、nonce”的认知一致**，不是“加密没被破解”就够。

### 9.2 一次形式化分析的完整流程

1. 写清楚威胁模型（这里用 Dolev-Yao）；
2. 把协议抽象成进程，在原语处只保留代数性质；
3. 在关键位置埋事件，把“认证”写成对应式；
4. 跑工具，读反例轨迹，把每一步翻译回协议语言；
5. 修协议，再验证；
6. **检查验证本身**：事件可达、查询跨方、密钥确实共享。

第 6 步最容易被忽略：查询写错时，工具同样会给出“全部通过”的结果。

### 9.3 局限

- 模型只覆盖协议逻辑，不覆盖实现（填充、时序、侧信道）；
- ProVerif 的无界验证依赖一定的近似，结论是“在模型下成立”；
- 事件参数的选择会直接影响结论的解释，需要结合协议语义来读。

## 参考资料

- R. M. Needham, M. D. Schroeder. *Using Encryption for Authentication in Large Networks of Computers.* Communications of the ACM, 1978.
- G. Lowe. *An Attack on the Needham-Schroeder Public-Key Authentication Protocol.* Information Processing Letters, 1995.
- B. Blanchet, V. Cheval, M. Sylvestre. *ProVerif 2.05 Manual.* <https://bblanche.gitlabpages.inria.fr/proverif/manual.pdf>

## 附录：实验过程截图

实验过程中的终端截图（图 1–图 13）。

![原始记录 图 1](../docs/images/original/fig01.png)

![原始记录 图 2](../docs/images/original/fig02.png)

![原始记录 图 3](../docs/images/original/fig03.png)

![原始记录 图 4](../docs/images/original/fig04.png)

![原始记录 图 5](../docs/images/original/fig05.png)

![原始记录 图 6](../docs/images/original/fig06.png)

![原始记录 图 7](../docs/images/original/fig07.png)

![原始记录 图 8](../docs/images/original/fig08.png)

![原始记录 图 9](../docs/images/original/fig09.png)

![原始记录 图 10](../docs/images/original/fig10.png)

![原始记录 图 11](../docs/images/original/fig11.png)

![原始记录 图 12](../docs/images/original/fig12.png)

![原始记录 图 13](../docs/images/original/fig13.png)
