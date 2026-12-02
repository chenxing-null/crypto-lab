# 实验五：利用 PBC-Library 实现可链接环签名

> **简体中文** | [English](report.en.md)
>
> 本实验在 WSL 中从源码编译 PBC，实现并验证了可链接环签名（LSAG 形式），
> 并用 pypbc 运行了一个 BBS04 群签名 demo。文中运行截图均来自实际输出，过程截图见附录。

## 1. 实验目的

1. 安装并熟悉 PBC（Pairing-Based Cryptography）库的配对、群元素运算接口；
2. 用 C 实现具有**可链接性**的环签名，理解匿名性与可链接性如何同时成立；
3. 用 pypbc 在 Python 中实现 BBS04 短群签名，理解群签名的“匿名 + 可打开”；
4. 记录 PBC 与 pypbc 在新环境下的编译/兼容性问题。

## 2. 实验环境

- 操作系统：Windows 11 + WSL Ubuntu 24.04
- 编译器：WSL `gcc` 13.x
- 库：PBC 0.5.14（源码编译，`/usr/local`）、GMP 6.3、OpenSSL（SHA-256）
- Python：`/usr/bin/python3.12` + pypbc 0.2（源码编译，见 6.1 的补丁）
- 脚本：Bash（`scripts/run_pbc.sh`）、PowerShell（`verify.ps1`）

## 3. 原理

### 3.1 双线性配对与 Type-A

PBC 的 Type-A 参数给出对称配对 `e: G1 × G1 → GT`，满足

```text
e(aP, bQ) = e(P, Q)^(ab)
```

本实验用一个最小 demo 验证：`e(g^a, h^b)`、`e(h^b, g^a)`、`e(g, h)^(ab)` 三者完全一致。

### 3.2 环签名

环签名让签名者在一个公钥集合 `{P_0, ..., P_{n-1}}` 中匿名地签名：
验证者能确认“环里有人签了”，但不知道是谁。AOS 构造把签名组织成一条挑战链：

```text
c_{i+1} = H(m, L_i, R_i)
L_i = r_i·G + c_i·P_i
```

签名者只需让链在自己这里闭合：先随机选 `α`，令 `c_{s+1} = H(m, αG)`，
其余成员用随机 `r_i` 推进链；最后取 `r_s = α − c_s·s_s`，于是
`r_s·G + c_s·P_s = αG`，环闭合。

### 3.3 可链接性

在环签名上再加一个“钥匙标签”（key image）：

```text
I = s_s · H_p(P_s || m)
```

- 同一签名者对同一消息的两次签名，`I` 必然相同 → 可检测重复签名（可链接）；
- 不同签名者、或同一签名者的不同消息，`I` 不同 → 不泄露身份。

验证时把 `R_i` 也纳入挑战链：

```text
R_i = r_i·H_p(P_i || m) + c_i·I
c_{i+1} = H(m, L_i, R_i)
```

走完一圈后检查 `c_n == c_0`，链闭合即签名有效。

### 3.4 BBS04 群签名

BBS04 是经典的短群签名：群管理员持有打开密钥，用户持有证书 `A_i = g1^{1/(γ+x_i)}`；
签名只包含若干群元素，验证者只能确认“群成员签的”，管理员可用打开密钥定位签名者。
本实验用 pypbc 复现其签发、签名、验证、打开四个步骤。

## 4. PBC 环境与配对验证

PBC 从源码编译安装（`./configure --prefix=/usr/local && make && make install`）。
配对 demo 输出：

![PBC 配对验证](../docs/images/runs/run-01-pairing.png)

三行结果完全相同，验证了双线性性质 `e(aP, bQ) = e(P, Q)^(ab)`。

## 5. 可链接环签名实现

![可链接环签名示意](../docs/images/linkable-ring.png)

实现要点（`src/ring/lsag.c`）：

1. 环成员各自生成 `s_i` 与 `P_i = s_i·G`；
2. 签名者计算 `I = s_s·H_p(P_s || m)`，随机 `α`，得到 `αG` 与 `α·H_p(P_s||m)`；
3. 从 `c_{s+1}` 开始，用随机 `r_i` 依次推进挑战链；
4. 用 `r_s = α − c_s·s_s` 闭合；
5. 验证者从 `c_0` 出发重算整条链，检查是否回到 `c_0`。

运行结果：

![可链接环签名运行结果](../docs/images/runs/run-02-lsag.png)

五项检查全部符合预期：

| 检查 | 结果 |
|---|---|
| 合法签名验证 | 成功 |
| 错误消息验证 | 按预期失败 |
| 同一签名者 + 同一消息 | `I` 相同（可链接） |
| 不同签名者 | `I` 不同 |
| 同一签名者 + 不同消息 | `I` 不同 |

一个实现细节：`H_p` 先把 `P_i || m` 做 SHA-256，再映射到 `G1`。
如果直接把长字节串交给 `element_from_hash`，它只会使用固定长度的前缀，消息不会真正参与哈希——
表现为“换消息后 `I` 仍然相同”，这一点在调试时暴露得很直接。

## 6. pypbc 与 BBS04 群签名

### 6.1 pypbc 的 Python 3.12 兼容性补丁

pypbc 0.2 在 Python 3.12 下执行 `Parameters(...)` 会报 `TypeError: could not parse arguments`。
原因是它的 C 扩展用了 `s#` 格式却没有定义 `PY_SSIZE_T_CLEAN`，长度参数类型不匹配。
修复只需两行：

```c
#define PY_SSIZE_T_CLEAN      /* 放在 #include <Python.h> 之前 */
...
Py_ssize_t s_len = 0;         /* 原来是 size_t */
```

重新 `pip install .` 后即可正常使用（仓库 `src/pypbc/` 内是打好补丁的源码）。

### 6.2 BBS04 演示

![BBS04 群签名运行结果](../docs/images/runs/run-03-bbs04.png)

演示流程：初始化群参数 → 管理员添加 6 个用户 → 某用户签名 → 验签通过 → 管理员打开签名得到
`Dave`。这说明群签名同时提供了对外的匿名性和对管理员的不可否认性。

## 7. 结论

- 配对让“在指数上做运算”变得可验证，是环签名、群签名等隐私协议的基础；
- 环签名解决“匿名地证明我是群里一员”，钥匙标签 `I` 再解决“同一人只能算一次”；
- 可链接性不是额外的密码学假设，而是把签名者的私钥作用在公钥与消息的哈希上得到的确定性标签；
- 工程层面，PBC 的旧代码在新 Python 上需要小补丁才能跑通，源码级排查比换库更快。

## 附录：实验过程截图

实验过程中的终端截图（图 1–图 10）。

![过程截图 1](../docs/images/original/fig01.png)

![过程截图 2](../docs/images/original/fig02.png)

![过程截图 3](../docs/images/original/fig03.jpg)

![过程截图 4](../docs/images/original/fig04.jpg)

![过程截图 5](../docs/images/original/fig05.png)

![过程截图 6](../docs/images/original/fig06.png)

![过程截图 7](../docs/images/original/fig07.png)

![过程截图 8](../docs/images/original/fig08.jpg)

![过程截图 9](../docs/images/original/fig09.jpg)

![过程截图 10](../docs/images/original/fig10.png)
