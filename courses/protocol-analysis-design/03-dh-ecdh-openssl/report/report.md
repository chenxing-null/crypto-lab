# 实验三：基于 OpenSSL 的 DH / ECDH 密钥协商

> **简体中文** | [English](report.en.md)
>
> 本实验从命令行、C++、其他语言、Socket 网络编程到 TLS 会话，逐层实现并验证 DH / ECDH 密钥协商。
> 文中运行截图均来自实际运行输出，过程截图见附录。

## 1. 实验目的

1. 熟悉 OpenSSL 的 DH / ECDH 接口，理解密钥协商的每一步；
2. 用 C++ 调用 OpenSSL 实现 DH 与 ECDH，并验证双方得到相同的共享密钥；
3. 用 Rust 的 `p256` 库实现同一流程，比较不同语言的生态；
4. 把密钥协商放进真实的网络交互：Socket 编程与 TLS 1.3 会话；
5. 记录 Windows / Visual Studio 2022 下高版本 OpenSSL 的移植问题。

## 2. 实验环境

- 操作系统：Windows 11；WSL Ubuntu（Linux 侧实验）
- 编译器：MSYS2 UCRT64 `g++`（Windows）；WSL `g++`
- 密码库：OpenSSL 3.4.1（Windows）、OpenSSL 3.x（WSL）
- Rust：`cargo` + `p256` crate
- 脚本：PowerShell 5.1（`build.ps1` / `verify.ps1`）、Bash（Socket/TLS）

## 3. 原理

### 3.1 Diffie-Hellman

双方约定公开参数：大素数 `p` 和生成元 `g`。

```text
Alice 选私钥 a，发送 A = g^a mod p
Bob   选私钥 b，发送 B = g^b mod p
Alice 计算 K = B^a mod p
Bob   计算 K = A^b mod p
```

因为 `(g^b)^a = (g^a)^b = g^(ab)`，双方得到同一个 `K`。
攻击者只能看到 `p, g, A, B`，想求 `K` 需要解决**计算性 Diffie-Hellman 问题**。

### 3.2 ECDH

把乘法群换成椭圆曲线群：曲线 `prime256v1`（secp256r1）上的点 `G`，

```text
Alice: 私钥 a，公钥 A = a·G
Bob:   私钥 b，公钥 B = b·G
共享点:  a·B = b·A = (ab)·G
```

共享点的 x 坐标（或它的哈希）作为会话密钥。相同安全强度下，ECC 的密钥和运算量都远小于 RSA/DH，
这是 ECDH 在 TLS 中成为主流的直接原因。

### 3.3 安全假设

- DH 依赖有限域上的离散对数 / CDH；
- ECDH 依赖椭圆曲线群上的离散对数 / CDH；
- 两者都**不含认证**：攻击者可以替换公钥做中间人，这正是实验二讨论的问题；TLS 用证书补上认证。

## 4. 命令行演示

### 4.1 DH

```bash
openssl dhparam -out dhparams.pem 2048
openssl genpkey -paramfile dhparams.pem -out alice_priv.pem
openssl pkey -in alice_priv.pem -pubout -out alice_pub.pem
openssl pkeyutl -derive -inkey alice_priv.pem -peerkey bob_pub.pem -out alice_secret.bin
sha256sum alice_secret.bin bob_secret.bin
```

双方派生出的密钥文件 sha256 相同，说明协商成功。

### 4.2 ECDH

```bash
openssl ecparam -name prime256v1 -genkey -out alice_ec_priv.pem
openssl ec -in alice_ec_priv.pem -pubout -out alice_ec_pub.pem
openssl pkeyutl -derive -inkey alice_ec_priv.pem -peerkey bob_ec_pub.pem -out alice_ec_secret.bin
```

同样比较两个密钥文件的 sha256。

## 5. C++ 实现

### 5.1 DH.cpp

```cpp
// 1. 载入公开参数（DH_get_2048_256 或 PEM 文件）
// 2. 双方各生成 DH 密钥对
// 3. DH_compute_key 派生共享密钥
// 4. 比较两段密钥是否相同
```

运行结果：

![DH 运行结果](../docs/images/runs/run-01-dh.png)

双方共享密钥长度均为 256 字节，`Shared secrets match`。

### 5.2 ECDH.cpp

```cpp
// 1. EC_KEY_new_by_curve_name(NID_X9_62_prime256v1)
// 2. 生成密钥对，导出公钥点
// 3. ECDH_compute_key 计算共享密钥
// 4. 比较双方结果
```

![ECDH 运行结果](../docs/images/runs/run-02-ecdh.png)

### 5.3 OpenSSL 1.x 与 3.x 的接口差异

OpenSSL 3.0 把 `DH_*`、`EC_KEY_*` 标记为 deprecated，推荐使用 `EVP_PKEY_*`：

| 旧接口 | 新接口 |
|---|---|
| `DH_generate_key` | `EVP_PKEY_keygen` |
| `DH_compute_key` | `EVP_PKEY_derive` |
| `EC_KEY_new_by_curve_name` | `EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)` |
| `ECDH_compute_key` | `EVP_PKEY_derive` |

旧接口在 OpenSSL 3.x 仍可用，只是编译时会产生弃用警告；用 `-Wno-deprecated-declarations` 可以关闭。

## 6. 其他语言

Rust 的 `p256` 提供了完整的曲线运算：

```rust
let alice_secret = EphemeralSecret::random(&mut OsRng);
let bob_secret   = EphemeralSecret::random(&mut OsRng);
let alice_public = PublicKey::from(&alice_secret);
let bob_public   = PublicKey::from(&bob_secret);
let alice_shared = alice_secret.diffie_hellman(&bob_public);
let bob_shared   = bob_secret.diffie_hellman(&alice_public);
```

![Rust p256 运行结果](../docs/images/runs/run-03-rust.png)

课程实验还尝试了 Java 与 Go（截图见附录），仓库里保留可复现的 Rust 版本。

## 7. Windows / Visual Studio 2022 移植

在 Windows 上移植时遇到两个问题：

1. **库目录**：OpenSSL 3.x 的 `libssl.lib`、`libcrypto.lib` 在
   `OpenSSL-Win64\lib\VC\x64\MTd`（按编译模式分目录），不能只配置 `OpenSSL-Win64\lib`；
2. **接口弃用**：VS2022 默认警告级别把 deprecated 接口当错误，需要把 `DH_*`/`EC_KEY_*` 换成
   `EVP_PKEY_*`，或显式关闭该警告。

在 MSYS2 的 `g++` 下，同样的代码加上 `-Wno-deprecated-declarations` 即可编译运行；
本仓库的 Windows 侧验证就是用这种方式完成的。

## 8. Socket 编程实现 ECDH

![Socket ECDH 流程](../docs/images/dh-flow.png)

Alice 作为服务端监听 8080，Bob 作为客户端连接；双方各生成 ECDH 密钥对，交换公钥点，
各自计算共享密钥并打印。运行结果（Bob 侧）：

![Socket ECDH 运行结果](../docs/images/runs/run-04-socket.png)

Alice 与 Bob 打印的共享密钥相同（本机实测 `d1e036a4...`），说明网络传输没有破坏协商过程。

代码要点：

- 公钥点用 `EC_POINT_point2oct` 序列化成字节流传输；
- 服务端 `socket → bind → listen → accept`，客户端 `socket → connect`；
- 收发使用定长头部 + 数据体，避免 TCP 粘包。

## 9. TLS 1.3 会话

![TLS 1.3 会话流程](../docs/images/tls-flow.png)

步骤：

1. `generate_certs.sh` 用 `openssl ecparam` + `openssl req -x509` 为 Alice、Bob 生成自签证书；
2. 服务端 `SSL_CTX_new(TLS_server_method())`，加载证书和私钥；
3. 客户端连接后完成 TLS 握手，双方用 `SSL_read/SSL_write` 收发消息；
4. 消息由 TLS 记录层加密（AEAD），终端上看到的是明文。

实际握手参数：

![TLS 1.3 运行结果](../docs/images/runs/run-05-tls.png)

```text
协议版本: TLSv1.3
密码套件: TLS_AES_256_GCM_SHA384
密钥交换: ECDHE
身份验证: ECDSA
```

一个需要说明的细节：代码里 `SSL_CTX_set_cipher_list("ECDHE-ECDSA-AES128-GCM-SHA256")` 只影响
TLS 1.2 及以下；TLS 1.3 的套件由 `SSL_CTX_set_ciphersuites` 决定，所以实际协商的是
`TLS_AES_256_GCM_SHA384`。程序里打印的“AES-128-GCM”是应用层的设计标签，不是协商结果——
这两者要区分开。

## 10. 结论

- DH/ECDH 的数学核心只有一步：双方各自做一次指数/点乘，得到同一个共享值；
- OpenSSL 的旧接口仍可用，但新代码应使用 `EVP_PKEY_*`，否则在 Windows/VS2022 下会被弃用警告挡住；
- 密钥协商本身不提供认证，必须配合证书（TLS）或预共享公钥，否则就是实验二里的中间人场景；
- Socket 与 TLS 的实践说明：协议逻辑之外，序列化、连接管理、证书分发同样决定系统能否真正跑起来。

## 附录：实验过程截图

实验过程中的终端截图（图 1–图 24）。

![过程截图 1](../docs/images/original/fig01.png)

![过程截图 2](../docs/images/original/fig02.png)

![过程截图 3](../docs/images/original/fig03.png)

![过程截图 4](../docs/images/original/fig04.png)

![过程截图 5](../docs/images/original/fig05.png)

![过程截图 6](../docs/images/original/fig06.png)

![过程截图 7](../docs/images/original/fig07.png)

![过程截图 8](../docs/images/original/fig08.png)

![过程截图 9](../docs/images/original/fig09.png)

![过程截图 10](../docs/images/original/fig10.png)

![过程截图 11](../docs/images/original/fig11.png)

![过程截图 12](../docs/images/original/fig12.png)

![过程截图 13](../docs/images/original/fig13.png)

![过程截图 14](../docs/images/original/fig14.png)

![过程截图 15](../docs/images/original/fig15.png)

![过程截图 16](../docs/images/original/fig16.png)

![过程截图 17](../docs/images/original/fig17.png)

![过程截图 18](../docs/images/original/fig18.png)

![过程截图 19](../docs/images/original/fig19.png)

![过程截图 20](../docs/images/original/fig20.png)

![过程截图 21](../docs/images/original/fig21.png)

![过程截图 22](../docs/images/original/fig22.png)

![过程截图 23](../docs/images/original/fig23.png)

![过程截图 24](../docs/images/original/fig24.png)
