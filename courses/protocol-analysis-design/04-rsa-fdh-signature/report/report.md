# 实验四：基于 OpenSSL 的 RSA-FDH 签名

> **简体中文** | [English](report.en.md)
>
> 本实验从命令行、C++、Python 到 Socket 网络交互，实现并验证 RSA 签名，并补上一个盲签名的投票 demo。
> 文中运行截图均来自实际运行输出，过程截图见附录。

## 1. 实验目的

1. 熟悉 OpenSSL 的 RSA 签名接口与命令行工具；
2. 用 C++ 调用 OpenSSL 实现签名、验签与篡改检测；
3. 理解“先哈希再签名”的必要性，以及填充（PKCS#1 v1.5 / PSS）的作用；
4. 用 Socket 模拟签名者与验证者的真实交互；
5. 用盲签名实现一个匿名投票 demo，理解签名在隐私场景中的用法。

## 2. 实验环境

- 操作系统：Windows 11；WSL Ubuntu
- 编译器：MSYS2 UCRT64 `g++`；WSL `g++`
- 密码库：OpenSSL 3.4.1（Windows）、OpenSSL 3.x（WSL）
- Python：3.12 + `pycryptodome`
- 脚本：PowerShell 5.1（`build.ps1` / `verify.ps1`）、Bash（Socket）

## 3. 原理

### 3.1 RSA 陷门置换

RSA 的核心是一个陷门置换：公钥 `(n, e)` 人人可用，私钥 `d` 只有签名者知道。

```text
签名：sigma = m^d mod n
验证：sigma^e mod n == m
```

任何人都能验证，但只有持有 `d` 的人能生成合法签名。

### 3.2 哈希与 FDH

直接对消息 `m` 做 `m^d mod n` 有两个问题：`m` 必须小于 `n`；而且 RSA 具有乘性，
`(m1·m2)^d = m1^d · m2^d`，攻击者可以把两个合法签名组合成第三个。

所以先做哈希：`h = H(m)`，再对 `h` 签名。**FDH（Full Domain Hash）**的思想是让哈希的输出覆盖整个
`Z_n`，使签名看起来像随机置换；实际标准（PKCS#1 v1.5、PSS）用固定的编码/填充来逼近这个目标。

### 3.3 为什么不能“直接对短消息签名”

OpenSSL 的 `pkeyutl -sign` 需要知道输入是“消息”还是“摘要”：

- 加了 `-pkeyopt digest:sha256`，输入被当作摘要，OpenSSL 负责补上 DigestInfo 和 PKCS#1 填充；
- 不加时，输入被当作原始数据，需要自己保证长度满足填充要求（`k - 11` 字节以内）。

把任意短数据直接丢进去，要么长度语义不对，要么得到的是“对原始字节的签名”而不是“对消息的签名”，
这两种都不是标准的 RSA-FDH。**长度检查和填充不是麻烦，而是签名语义的一部分。**

### 3.4 PKCS#1 v1.5 与 PSS

| 编码 | 特点 |
|---|---|
| PKCS#1 v1.5 | `00 01 FF...FF 00 DigestInfo(H(m))`，确定性，兼容性最好 |
| PSS | 带随机盐的编码，可证明安全（在随机预言机模型下） |

OpenSSL 的 `dgst -sign` 与 `pkeyutl -sign` 默认使用 v1.5；需要 PSS 时要显式指定
`-pkeyopt rsa_padding_mode:pss`。本实验用的是 v1.5。

## 4. 命令行流程

![命令行签名与验签](../docs/images/runs/run-01-cli.png)

```bash
openssl genrsa -out rsa_private.pem 2048
openssl rsa -in rsa_private.pem -pubout -out rsa_public.pem
openssl dgst -sha256 -binary -out flag_hash.bin flag.txt
openssl pkeyutl -sign   -in flag_hash.bin -out signature.bin -inkey rsa_private.pem -pkeyopt digest:sha256
openssl pkeyutl -verify -in flag_hash.bin -sigfile signature.bin -inkey rsa_public.pem -pubin -pkeyopt digest:sha256
```

最后一行输出 `Signature Verified Successfully`，签名长度为 256 字节（2048 位模数）。

## 5. C++ 实现

![C++ 运行结果](../docs/images/runs/run-02-cpp.png)

流程：生成 2048 位密钥 → 计算 SHA-256 → `EVP_DigestSign` → `EVP_DigestVerify` → 篡改检测。

一个需要说明的修正：原始代码先算了一次 `message_hash`，又把它交给 `EVP_DigestSign`（内部还会再哈希一次），
等价于对 `SHA256(SHA256(m))` 签名。这样虽然自洽，但和“对消息做 SHA-256 签名”的标准语义不一致。
本仓库的版本改为直接把消息交给 `EVP_DigestSign`，由 OpenSSL 做一次 SHA-256，签名语义与命令行一致。

关键接口：

```cpp
EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey);
EVP_DigestSign(ctx, sig, &siglen, message, msglen);
EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pkey);
EVP_DigestVerify(ctx, sig, siglen, message, msglen);
```

## 6. Python 实现

![Python 运行结果](../docs/images/runs/run-03-python.png)

Python 版本用 `pycryptodome` 生成素数并直接做教科书式 RSA：

```python
m = int(hashlib.sha256(message).hexdigest(), 16)
s = pow(m, d, n)
assert pow(s, e, n) == m
```

它的作用是展示数学本质；没有填充，**不能用于生产**。

## 7. Socket 签名与验签

![Socket 验签结果](../docs/images/runs/run-04-socket.png)

- 签名者（服务端）生成密钥对，把公钥发给验证者；
- 对固定消息签名，把 `(message, signature)` 一起发送；
- 验证者用公钥验签，并演示篡改后验签失败。

这一组代码不依赖 TLS，直接用 TCP 传输，便于观察“公钥分发 → 签名 → 验签”的完整链路。

## 8. 盲签名与匿名投票

盲签名让签名者在**不知道消息内容**的情况下对消息签名，用户解盲后得到有效签名。
RSA 盲签名的流程：

```text
用户：选盲化因子 r，计算 m' = m * r^e mod n，把 m' 交给签名者
签名者：s' = (m')^d mod n，返回 s'
用户：s = s' * r^{-1} mod n
验证：s^e mod n == m
```

![盲签名运行结果](../docs/images/runs/run-05-blind.png)

在匿名投票场景里，签名者（管理员）确认投票人资格后对盲化后的选票签名，但看不到选票内容；
投票人解盲后把 `(选票, 签名)` 投进票箱，任何人可验证签名有效而无法把选票与投票人对应。

需要强调：这是**教科书式 RSA**（无填充、无哈希到群的标准映射），只用于教学演示；
实际系统应使用标准化的盲签名方案。

## 9. 结论

- 数字签名的安全性来自“哈希 + 陷门置换 + 填充”三者配合，缺一不可；
- OpenSSL 把填充细节封装进 `EVP_DigestSign`，但理解 `digest:` 参数的含义仍然重要，
  否则很容易写出“对哈希的哈希签名”这类语义偏差；
- Socket 实验说明，签名本身只是一段数据，公钥分发、消息绑定、验签策略才决定系统是否可信；
- 盲签名展示了签名的另一种用法：认证与隐私可以同时成立。

## 附录：实验过程截图

实验过程中的终端截图（图 1–图 10）。

![过程截图 1](../docs/images/original/fig01.png)

![过程截图 2](../docs/images/original/fig02.png)

![过程截图 3](../docs/images/original/fig03.png)

![过程截图 4](../docs/images/original/fig04.png)

![过程截图 5](../docs/images/original/fig05.png)

![过程截图 6](../docs/images/original/fig06.jpg)

![过程截图 7](../docs/images/original/fig07.png)

![过程截图 8](../docs/images/original/fig08.png)

![过程截图 9](../docs/images/original/fig09.png)

![过程截图 10](../docs/images/original/fig10.png)
