# 实验一：基于 ProVerif 的 Needham-Schroeder 公钥协议形式化分析

> **简体中文** | [English](report.en.md)
>
> 模型、验证脚本与复跑结果均在本目录；英文概览见 [README.en.md](../README.en.md)。

## 1. 实验目的与内容

本实验用 ProVerif 对 Needham-Schroeder 公钥协议（NS 公钥协议）做形式化安全分析：

1. 安装 ProVerif 并完成基本可用性测试；
2. 审计课程下发的 `NS.pv`，复现其著名的中间人攻击（Lowe 攻击）；
3. 依次分析 5 个变体：它们在密钥分发、注册、证书上的处理各不相同；
4. 对 5 个“修复版”模型逐条复核，检查修复是否真的成立；
5. 对复核中发现的问题给出修正模型，并重新验证。

## 2. 实验原理

### 2.1 Dolev-Yao 模型与 ProVerif

ProVerif 在 Dolev-Yao 符号模型下工作：密码原语被抽象为函数与化简规则（`fun` / `reduc`），
攻击者控制公共信道 `c`，可以截获、转发、重放、构造任意公开项，但不能在不知道密钥的情况下解密。
协议被写成进程演算，ProVerif 把进程与攻击者能力翻译成 Horn 子句，自动判定查询是否可达。

本实验用到的原语：

```proverif
fun aenc(bitstring, pkey): bitstring.
reduc forall x: bitstring, y: skey; adec(aenc(x, pk(y)),y) = x.

fun sign(bitstring, sskey): bitstring.
reduc forall x: bitstring, y: sskey; checksign(sign(x,y), spk(y)) = x.

fun senc(bitstring, bitstring): bitstring.
reduc forall x: bitstring, y: bitstring; sdec(senc(x,y),y) = x.
```

### 2.2 事件与注入性对应

协议里的“认证”用事件表达：参与方在关键位置触发 `event`，再用查询检查事件之间的对应关系。

- `query x: t; event(end(x)) ==> event(begin(x)).`：只要 `end` 发生，就一定有 `begin` 发生过（弱对应）；
- 前面的 `inj-event` 表示**注入性**：每个 `end` 对应一个**不同**的 `begin`，排除重放；
- 机密性写作 `query attacker(secret).`，ProVerif 输出 `not attacker(secret[]) is true` 表示攻击者永远得不到。

### 2.3 空真（vacuous truth）

对应式查询有一个陷阱：如果 `end` 事件根本不可达，那么 `end ==> begin` 恒为真，
但这是**空真**，不能说明协议安全。同理，如果秘密从来没有被任何进程发出，
`attacker(secret)` 也恒为假。

因此本次复核对每个修复模型都额外加了可达性查询：

```proverif
query i: identity, r: identity, s: bitstring; event(endA(i, r, s)).
```

输出 `RESULT not event(endA(i,r,s)) is false` 才说明事件确实可达。
这一步是本次实验与原始报告最大的差别之一（见第 7 节）。

## 3. 实验环境

- 操作系统：Windows 11
- 形式化工具：ProVerif 2.05（官方 Windows 二进制包）
- 脚本：PowerShell 5.1
- 绘图：Python 3.12 + matplotlib（依赖见仓库根目录 [`requirements.txt`](../../../../requirements.txt)）

## 4. 模型与文件结构

### 4.1 协议流程

NS 公钥协议的三条消息为：

```
1. A → B : {Na, A}_{pkB}
2. B → A : {Na, Nb}_{pkA}
3. A → B : {Nb}_{pkB}
```

协议假定双方事先知道对方的公钥。问题正出在这个假定：A 在第一步只是“从信道收到一个公钥”，
并没有验证这个公钥是否真的属于 B。

### 4.2 文件

| 路径 | 内容 |
|---|---|
| [`src/NS.pv`](../src/NS.pv) | 课程下发的原始模型，含注释，6 条查询 |
| [`src/NeedhamSchroederPK-var1.pv`](../src/NeedhamSchroederPK-var1.pv) | 与 `NS.pv` 同构的精简版 |
| [`src/NeedhamSchroederPK-var2.pv`](../src/NeedhamSchroederPK-var2.pv) | 加入密钥服务器 `processS` 与动态注册 `processK` |
| [`src/NeedhamSchroederPK-var3.pv`](../src/NeedhamSchroederPK-var3.pv) | 引入完整的 `beginBfull/endBfull` 事件与更复杂的交互 |
| [`src/NeedhamSchroederPK-var4.pv`](../src/NeedhamSchroederPK-var4.pv) | 注册表限制“非 A/B 主机”，并用 `choosekey` 选择私钥 |
| [`src/NeedhamSchroederPK-var5.pv`](../src/NeedhamSchroederPK-var5.pv) | 去掉服务器，回到裸公钥交换，额外查询 `secret NaA/NbA/NaB/NbB` |
| [`src/fixed/`](../src/fixed) | 修复模型，事件参数与查询均已统一为跨方语义 |
| [`verify.ps1`](../verify.ps1) | 一键复跑 11 个模型并核对预期 |
| [`data/verify_results.csv`](../data/verify_results.csv) | 复跑结果汇总 |

### 4.3 五个变体的差异

- **var1**：与 `NS.pv` 相同的攻击面，用来确认“精简版”没有改变结论；
- **var2**：增加密钥服务器，A 向服务器要 (主机名 → 公钥) 的签名证书；但注册进程允许任意主机名绑定任意公钥；
- **var3**：交互更复杂，事件带上完整参数（双方主机、双方公钥、双方 nonce）；
- **var4**：注册限制为“非 A、非 B 的主机”，但攻击者仍可注册 `a_3 ↦ pk(a)`；
- **var5**：回到无服务器的公钥交换，攻击面与 var1 相同。

## 5. 测试方法

所有模型都用同一份 ProVerif 2.05 复跑：

```powershell
proverif src\NS.pv
proverif src\fixed\NSfix.pv
```

批量复跑：

```powershell
.\verify.ps1
```

`verify.ps1` 做两件事：

1. **核对攻击仍可复现**：对 6 个漏洞模型统计“被违背的属性条数”，与预期值比较
   （`NS`/`var1`/`var2`/`var5` 为 3 条，`var3`/`var4` 为 4 条）；
2. **核对修复不是空真**：对 5 个修复模型要求“属性违背 0 条”，且至少 2 条可达性查询
   输出 `not event(...) is false`。

结果写入 [`data/verify_results.csv`](../data/verify_results.csv)，再由
[`data/plot_summary.py`](../data/plot_summary.py) 生成总览图。

## 6. 结果

### 6.1 `NS.pv`：中间人攻击

ProVerif 给出的反例轨迹：

1. A 收到攻击者公钥 `pk(a)`（冒充 B），发出 `aenc((Na, pkA), pk(a))`，触发 `beginBparam(pk(a))`；
2. 攻击者用 `sk(a)` 解出 `(Na, pkA)`，再用 `pkB` 加密转发给 B；
3. B 解出 `(Na, pkA)`，触发 `beginAparam(pkA)`，回 `aenc((Na, Nb), pkA)`；
4. 攻击者把这条消息原样转发给 A；
5. A 解出 `(Na, Nb)`，回 `aenc(Nb, pk(a))`；
6. 攻击者解出 `Nb`，用 `pkB` 加密后发给 B；
7. B 校验 `Nb` 通过，触发 `endBparam(pkB)`，并发出 `senc(secretBNa, Na)`、`senc(secretBNb, Nb)`；
8. 攻击者用已知的 `Na`、`Nb` 解出 B 的两个秘密。

查询结果：

```
Query inj-event(endBparam(x)) ==> inj-event(beginBparam(x)) is false.
Query inj-event(endAparam(x)) ==> inj-event(beginAparam(x)) is true.
Query not attacker(secretANa[]) is true.
Query not attacker(secretANb[]) is true.
Query not attacker(secretBNa[]) is false.
Query not attacker(secretBNb[]) is false.
```

也就是说：**响应者的认证被破坏，响应者的两个 nonce 泄露；发起者的秘密没有泄露**。

需要注意两点：

- 在这条轨迹里 A 根本没有执行 `endAparam`——它发现收到的公钥不是 `pkB` 就停住了，
  所以“A 的认证成立”只说明**诚实执行时**该事件可对应，并不说明 A 在攻击中能完成认证；
- `endAparam` 的参数是 `pk(skA)`（A 自己的公钥），`beginAparam` 的参数是 `pkY`（B 从消息里取到的对方公钥），
  两侧参数含义并不对称，这是课程模型的口径，阅读结论时要结合这一点（见 7.6 讨论）。

### 6.2 五个变体

| 模型 | 被违背的查询 | 攻击形态 |
|---|---|---|
| `var1` | 与 `NS.pv` 相同（3 条） | 同中间人攻击 |
| `var2` | `endBparam` + B 的两个秘密（3 条） | 攻击者注册主机名 `a_3` 并绑定**自己**的公钥，A 与 `a_3` 握手时被转发给 B |
| `var3` | `endBparam`、`endBfull` + B 的两个秘密（4 条） | 完整事件无法与对方对应，注册环节仍可被利用 |
| `var4` | 同 `var3`（4 条） | 注册只禁止 A/B，攻击者仍能注册 `a_3`；反例中出现 A 与 A 自己通信的反射轨迹 |
| `var5` | `endBparam` + `NaB`、`NbB`（3 条） | 无服务器时退化为 var1 的中间人攻击 |

原报告把 var2 的攻击描述为“注册主机名并绑定 **Bob 的公钥**”，但从 ProVerif 的反例看，
实际注册的是攻击者自己的公钥 `pk(a_9)`（轨迹中为 `get keys(a_3, pk(a_9))`），
随后由攻击者做转发。两者都是“恶意注册 + 转发”，但细节不同，本报告按反例修正了描述。

### 6.3 修复模型

5 个修复模型的属性查询全部成立，且 `end` 事件均可达（每个模型 2/2）：

| 模型 | 认证 | 机密性 | 事件可达 |
|---|:---:|:---:|:---:|
| `NSfix` | ✓ | ✓ | 2/2 |
| `var2fix` | ✓ | ✓ | 2/2 |
| `var3fix` | ✓ | ✓ | 2/2 |
| `var4fix` | ✓ | ✓ | 2/2 |
| `var5fix` | ✓ | ✓ | 2/2 |

## 7. 复核与修正

原报告的结论是“对 5 个版本的分析和修复，最终都达到了安全协议的要求”。复跑后发现，
其中 3 个修复模型的“通过”并不可靠，另外 1 个模型的查询本身是同义反复。

### 7.1 `NSfix.pv`：证书校验从未生效

原模型这样声明 CA 与证书：

```proverif
free ca: spkey.            (* 证书机构公钥 *)
free sskCA: sskey [private].  (* 证书机构私钥 *)
fun cert(identity, pkey): bitstring.
...
let (idX: identity, pkX: pkey) = checksign(certX, ca) in
```

问题有两处：

1. `ca` 和 `sk(sskCA)` 是两个**互不相关**的自由名称，`checksign(sign(m, sskCA), ca)` 永远不能化简；
2. 证书用 `cert(id, pk)` 构造，却按二元组 `(id, pk)` 去匹配——即使签名能验证，模式也匹配不上。

后果是 `beginBparam`、`endAparam`、`beginAparam`、`endBparam` 四个事件**全部不可达**，
6 条属性查询全部空真。加上可达性查询后一目了然：

```
RESULT not event(beginAparam(x,y)) is true.   ← 事件不可达
RESULT not event(endAparam(x,y)) is true.
RESULT not event(beginBparam(x,y)) is true.
RESULT not event(endBparam(x,y)) is true.
```

修正方式：

- 在 `process` 中用 `new skCA: sskey; let pkCA = spk(skCA)` 生成并发布 CA 公钥；
- 证书改为二元组签名 `sign((idA, pkA), skCA)`，验证时用 `let (=idB, pkB) = checksign(certB, pkCA)`；
- 事件统一为“发起者视角 `(发起者, 响应者, 会话号)`、响应者视角 `(响应者, 发起者, 会话号)`”，
  查询改为跨方的 `endA(i,r,s) ==> beginB(r,i,s)` 与 `endB(r,i,s) ==> beginA(i,r,s)`。

修正后 `NSfix.pv` 双向认证成立、4 个秘密都不泄露、4 个事件全部可达。

### 7.2 `var3fix.pv`：两端会话号不一致

原模型在响应者进程开头自己生成了会话号：

```proverif
let processResponder(...) =
    new sessionId: nonce;      (* 响应者自己的会话号 *)
    ...
    event beginA(xB, initHost, sessionId);
```

而发起者用的是它自己生成的 `sessionId`。两边会话号几乎不可能相等，
跨方查询 `endB(i,r,s) ==> beginA(r,i,s)` 必然为假。
原模型的查询只比较**同一进程内**的 `endB` 与 `beginB`，所以没有暴露这个问题。

修正方式：响应者沿用发起者的会话号（`let sessionId = recvSessionId in`），其余逻辑不动。
修正后跨方查询成立。

### 7.3 `var5fix.pv`：会话密钥从未传输

原模型用一次性随机密钥加密秘密：

```proverif
new sessionKey: bitstring;
out(c, senc(secretA, sessionKey))
```

`sessionKey` 既没有发给对方，也没有由双方共享的 nonce 派生，
攻击者本来就不可能解密——`not attacker(secretA)` 为真是**空真**。

修正方式：用双方共享的 `Nb` 作为会话密钥，机密性查询仍然成立，但此时它是有意义的结论。

### 7.4 `var2fix.pv`：认证查询是同义反复

原模型在发起者进程里先 `event beginB(...)`、结束时 `event endB(...)`，
查询却是 `endB(i,r,s) ==> beginB(i,r,s)`——比较的是同一进程内的两个事件，
只要进程能走到结尾就一定成立，说明不了“响应者确实参与了”。

修正方式：改成跨方查询 `endB(i,r,s) ==> beginA(r,i,s)` 与 `endA(r,i,s) ==> beginB(i,r,s)`。
修正后仍然成立，说明该修复本身是有效的，只是原来的查询没有测到点子上。

### 7.5 `var4fix.pv`：复核通过

`var4fix` 的事件参数与查询本身就是跨方的：发起者触发 `beginBparam/endAparam`，
响应者触发 `beginAparam/endBparam`，查询比较的是两侧同名事件，语义正确。
本次只补充了可达性检查，结果通过。

### 7.6 与原始报告的差异

| 结论 | 原报告 | 本次复核 |
|---|---|---|
| `NSfix` 修复有效 | 有效 | **不成立**：证书校验失效，查询空真；已重写 |
| `var2fix` 修复有效 | 有效 | 有效，但原查询为同义反复；已改为跨方查询 |
| `var3fix` 修复有效 | 有效 | **不成立**：两端会话号不一致；已修正 |
| `var4fix` 修复有效 | 有效 | 成立 |
| `var5fix` 修复有效 | 有效 | **机密性空真**；已修正 |
| “A 的认证是安全的” | 安全 | 口径问题：`endAparam` 记录的是发起者自己的公钥（`var2` 写死常量 A），不能直接读作“A 认证了 B” |
| `var2` 攻击细节 | 绑定 Bob 的公钥 | 反例中绑定的是攻击者自己的公钥，随后转发 |

## 8. 结论

1. NS 公钥协议的中间人攻击可以稳定复现：响应者的认证与 nonce 机密性同时被破坏，
   根因是发起者没有把“公钥”与“身份”绑定。
2. 五个变体都在“身份—公钥绑定”或“注册环节”上留了口子：
   只要攻击者能把任意主机名与任意公钥登记在一起，中间人攻击就能改头换面地回来。
3. 修复模型不能只看“查询是否返回 true”，还必须检查：
   - 被认证的事件是否可达（排除空真）；
   - 认证查询是否跨方（避免同义反复）；
   - 机密性所依赖的密钥是否真的由双方共享。
4. 本次复核修正了 `NSfix`、`var3fix`、`var5fix` 三个模型，并把全部查询统一为跨方语义；
   11 个模型现在都能用 `verify.ps1` 一键复现预期结果。
