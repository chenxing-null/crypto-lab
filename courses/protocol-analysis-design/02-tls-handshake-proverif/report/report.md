# 实验二：TLS 握手的 ProVerif 形式化分析与设计

> **简体中文** | [English](report.en.md)
>
> 本实验分析一个简化版 TLS 握手：先看单向认证为什么会被中间人攻破，再比较三种双向认证的修法，
> 最后把安全目标推进到前向保密与 RoR（真实密钥 / 随机值不可区分）。
> 文中截图均来自实际运行输出，过程截图见附录。

## 实验环境

- 操作系统：Windows 11
- 形式化工具：ProVerif 2.05（官方 Windows 二进制包，`proverif --help` 可查看版本）
- 脚本：PowerShell 5.1；模型统一通过 [`verify.ps1`](../verify.ps1) 复跑
- 图表：Python 3.12 + matplotlib（依赖见仓库根目录 [`requirements.txt`](../../../../requirements.txt)）

## 1. 实验目的

1. 用 ProVerif 对简化的 TLS 握手协议做形式化安全分析；
2. 复现单向认证下的中间人攻击，理解“认证”在协议中的位置为什么重要；
3. 比较三种双向认证的修复路径，并说明各自的代价；
4. 分析前向保密（分别泄露 `skA`、`skB`）与 RoR 安全性；
5. 掌握 ProVerif 中 `phase` 与 `choice` 两个专门工具的用法和限制。

## 2. 安全目标与形式化定义

### 2.1 机密性与认证

- **机密性**：`query attacker(s)`，输出 `not attacker(s[]) is true` 表示攻击者得不到秘密 `s`；
- **认证**：用事件之间的对应关系表达，例如
  `query x: key, y: pkey; event(termClient(x,y)) ==> event(acceptsServer(x,y))`
  表示客户端结束会话时，服务器必须已经用同一个 `(k, pk)` 接受过；
- **注入性**（`inj-event`）进一步要求一一对应，排除重放。

### 2.2 前向保密

前向保密（Forward Secrecy）问的是：**长期密钥泄露之后，之前已经结束的会话是否仍然安全**。

ProVerif 用 `phase` 来建模“泄露发生在协议结束之后”：

```proverif
( (!clientA(...)) | (!serverB(...)) | (phase 1; out(c, skA)) )
```

阶段 0 里协议正常执行；阶段 1 才把长期密钥交给攻击者。
此时查询会被自动改名为 `attacker_p1`，若仍为假，说明泄露后攻击者能解出之前的秘密。

### 2.3 RoR（Real-or-Random）

RoR 不满足于“攻击者拿不到密钥”，而要求**攻击者无法区分真实会话密钥与一个随机值**：

```proverif
new rand: key;
out(c, choice[k, rand])
```

`choice[k, rand]` 表示“真实世界输出 `k`、理想世界输出 `rand`”，ProVerif 会自动判断两个进程是否
观测等价。注意：**含 `choice` 的模型不能再写其他 `query`**（工具会报
`Queries are incompatible with choice`），所以 RoR 需要单独建模。

## 3. 协议

![简化 TLS 握手](../docs/images/handshake-flow.png)

```text
1. A → B : pkA
2. B → A : aenc(sign((pkX, pkB, k), skB), pkX)
3. A → B : senc(s, k)
```

- 客户端发送自己的公钥 `pkA`；
- 服务器生成会话密钥 `k`，把 `(pkX, pkB, k)` 用自己的签名私钥签好，再用 `pkX` 加密回送；
- 客户端验签、取出 `k`，用 `k` 加密秘密 `s`。

安全性取决于两件事：**`pkX` 到底是谁的**，以及**客户端是否校验签名里的内容**。

### 3.1 与真实 TLS 的差异

真实 TLS 1.3 与本模型的主要差别：密钥由 (EC)DHE 协商，而不是服务器生成后签名传输；签名覆盖握手
transcript；最后由 Finished 消息校验 transcript；记录层使用 AEAD 加密。本实验只保留
“认证绑定 + 会话密钥 + 新鲜性”这条主线，因此模型是简化版，结论也只针对这条主线。

## 4. 建模

### 4.1 原语与进程

模型沿用课程包中的抽象：对称加密 `senc/sdec`、公钥加密 `aenc/adec`、签名 `sign/checksign`。
三个协议步骤对应两个进程：

```proverif
let clientA(pkA: pkey, skA: skey, pkB: spkey) =
  out(c, pkA);
  in(c, x: bitstring);
  let y = adec(x, skA) in
  let (=pkA, =pkB, k: key) = checksign(y, pkB) in
  event acceptsClient(k);
  out(c, senc(s, k));
  event termClient(k, pkA).

let serverB(pkB: spkey, skB: sskey, pkA: pkey) =
  in(c, pkX: pkey);
  if pkX = pkA then
    new k: key;
    event acceptsServer(k, pkX);
    out(c, aenc(sign((pkX, pkB, k), skB), pkX));
    in(c, x: bitstring);
    let z = sdec(x, k) in
    event termServer(k).
```

### 4.2 三个容易忽略的细节

1. **事件要成对**：`acceptsClient/termClient` 在客户端，`acceptsServer/termServer` 在服务器；
   只写一侧，认证查询就没有意义；
2. **查询要跨方**：`termClient(k,pkA) ==> acceptsServer(k,pkX)` 比较的是双方的事件；
3. **认证要检查“谁”**：`=pkA`、`if pkX = pkA` 这类身份匹配才是认证的核心，签名本身只证明“持有私钥”。

## 5. 单向认证与中间人攻击

### 5.1 攻击过程

![中间人攻击](../docs/images/mitm-attack.png)

1. 攻击者截获 `pkA`，生成自己的密钥对并把 `pkI` 发给服务器；
2. 服务器不检查 `pkI` 是谁，照常生成 `k'` 并返回 `aenc(sign((pkB,k'),skB), pkI)`；
3. 攻击者用自己的私钥解出签名，再**原样**用 `pkA` 加密后转发给客户端；
4. 客户端验签通过（签名内容只有 `pkB`，没有绑定 `pkA`），接受 `k'`，发送 `senc(s,k')`；
5. 攻击者已知 `k'`，直接解出 `s`。

### 5.2 运行结果

![ex_handshake 运行结果](../docs/images/runs/run-01-mitm.png)

```text
The attacker has the message sdec(~M_4, ...) = s.
RESULT not attacker(s[]) is false.
```

## 6. 双向认证的三条修复路径

| 路径 | 做法 | 模型 | 结果 |
|---|---|---|---|
| CA 证书 | CA 给客户端签发 `sign((idA,pkA), skCA)`，服务器验证证书 | `ex_handshake_fix.pv` | `s` 保密 |
| 服务器端校验 | 服务器只对 `pkX = pkA` 的请求作出响应 | `ex_handshake_annotated.pv` | `s` 保密，认证成立 |
| 签名内绑定 | 服务器把 `pkX` 签进响应，客户端校验 `=pkA` | `ex_handshake_annotated_fixed.pv`、`src/fixed/handshake_mutual_auth.pv` | `s` 保密，认证成立 |

三条路径的取舍：

- **CA 证书**最接近真实 TLS（客户端证书），但引入了可信第三方和证书分发；
- **服务器端校验**最简单，但它把“客户端身份”写死在服务器里，只适用于固定一对通信方；
- **签名内绑定**不需要第三方：服务器把收到的 `pkX` 签进消息，客户端检查 `pkX` 是否等于自己，
  等价于让服务器“复述”它看到的身份。这是本实验最终采用的方案。

需要说明的是，`ex_handshake_annotated_fixed.pv` 里服务器端的 `termServer` 事件被注释掉了，
因此它的 `inj-event(termServer ...)` 查询是空真；我们的
[`handshake_mutual_auth.pv`](../src/fixed/handshake_mutual_auth.pv) 恢复了该事件，
并加上四条可达性查询，确认四个事件都真实发生：

![双向认证验证结果](../docs/images/runs/run-02-mutual-auth.png)

## 7. 前向保密

### 7.1 泄露客户端私钥 `skA`

```proverif
( (!clientA(...)) | (!serverB(...)) | (phase 1; out(c, skA)) )
```

攻击者保存会话中的 `q = aenc(sign((pkA,pkB,k),skB), pkA)`；阶段 1 拿到 `skA` 后解出签名、
取出 `k`，再解密 `senc(s,k)`。

![泄露 skA 的结果](../docs/images/runs/run-03-fs-ska.png)

结果：`not attacker_p1(s[]) is false`，**不满足前向保密**。

### 7.2 泄露服务器私钥 `skB`

把泄露换成 `skB`，其余不变：攻击者能伪造服务器签名，但解密会话中已记录的 `q` 仍然需要 `skA`，
所以已结束会话的 `s` 依然安全。

![泄露 skB 的结果](../docs/images/runs/run-04-fs-skb.png)

结果：`not attacker_p1(s[]) is true`，**满足前向保密**。

### 7.3 一个必须说明的边界

`skB` 的结果依赖 `phase` 的语义：阶段 1 之后不再有新会话。如果泄露发生后攻击者还能与客户端
建立新会话，它就可以用 `skB` 伪造服务器响应，让客户端使用攻击者选定的 `k'`，从而拿到 `s`。
也就是说：**`skB` 泄露破坏的是“服务器身份认证”，而不是历史会话密钥**；前向保密保护的是
“已经结束的会话”，不等于“密钥泄露后协议仍然安全”。

课程包里的 `ex_handshake_forward_secrecy_skB.pv` 把 `out(c, skB)` 直接放在协议开始时，
等价于攻击者一开始就掌握 `skB`，因此运行结果是 `s` 泄露；这正好从反面说明了 7.3 的边界。

## 8. RoR：真实密钥与随机值不可区分

### 8.1 模型

去掉其他查询，让客户端输出测试值：

```proverif
new rand: key;
out(c, choice[k, rand])
```

- 真实世界：输出真实的会话密钥 `k`；
- 随机世界：输出一个新鲜的 `rand`；
- 若攻击者无法区分两者，则 RoR 成立。

### 8.2 重放攻击的区分器

没有新鲜性时，攻击者把同一条服务器响应重放给客户端，两段会话使用同一个 `k`：

![重放导致 RoR 失败](../docs/images/runs/run-05-ror-replay.png)

```text
The attacker tests whether choice[k_4,rand_4] is equal to choice[k_4,rand_5].
The result in the left-hand side is different from the result in the right-hand side.
RESULT Observational equivalence cannot be proved.
```

真实世界里两次输出都是 `k`，随机世界里是两个不同的 `rand`，攻击者直接比较即可区分。

### 8.3 加入 nonce 后的 RoR

客户端每次生成 `n` 并发送 `(pkA, n)`，服务器把 `n` 签进响应；重放的响应因 `n` 不匹配被拒绝，
每次会话的 `k` 都不同：

![nonce 修复后的 RoR](../docs/images/runs/run-06-ror-nonce.png)

结果：`Observational equivalence is true`，**RoR 成立**。

## 9. 结论

1. **认证必须落在“身份”上**：签名只证明“有人持有私钥”，只有把 `pkX`/`pkA` 这类身份信息
   放进签名并双向校验，才能挡住中间人；
2. **认证的位置很重要**：同样的检查放在密钥协商之后、或者某一侧根本不检查，攻击照样成立；
3. **前向保密要看泄露的是谁的密钥**：`skA` 泄露会直接暴露会话密钥；`skB` 泄露破坏的是未来的
   认证，历史会话仍安全——两者不能混为一谈；
4. **RoR 比“密钥不泄露”更强**：没有新鲜性时，重放会让多个会话复用同一密钥，攻击者可以区分
   真实与随机；nonce 同时解决了重放和 RoR；
5. 形式化工具也有边界：`phase` 把“泄露后不再有新会话”写进了模型，`choice` 不能与普通查询混用，
   这些都需要在解读结论时说明。

## 参考资料

- E. Rescorla. *The Transport Layer Security (TLS) Protocol Version 1.3.* RFC 8446, 2018.
- B. Blanchet, V. Cheval, M. Sylvestre. *ProVerif 2.05 Manual.* <https://bblanche.gitlabpages.inria.fr/proverif/manual.pdf>
- G. Lowe. *An Attack on the Needham-Schroeder Public-Key Authentication Protocol.* Information Processing Letters, 1995.

## 附录：实验过程截图

实验过程中的终端截图（图 1–图 19）。

![过程截图 1](../docs/images/original/fig01.png)

![过程截图 2](../docs/images/original/fig02.jpg)

![过程截图 3](../docs/images/original/fig03.png)

![过程截图 4](../docs/images/original/fig04.png)

![过程截图 5](../docs/images/original/fig05.png)

![过程截图 6](../docs/images/original/fig06.png)

![过程截图 7](../docs/images/original/fig07.png)

![过程截图 8](../docs/images/original/fig08.png)

![过程截图 9](../docs/images/original/fig09.png)

![过程截图 10](../docs/images/original/fig10.png)

![过程截图 11](../docs/images/original/fig11.png)

![过程截图 12](../docs/images/original/fig12.jpg)

![过程截图 13](../docs/images/original/fig13.png)

![过程截图 14](../docs/images/original/fig14.png)

![过程截图 15](../docs/images/original/fig15.png)

![过程截图 16](../docs/images/original/fig16.png)

![过程截图 17](../docs/images/original/fig17.png)

![过程截图 18](../docs/images/original/fig18.png)

![过程截图 19](../docs/images/original/fig19.png)
