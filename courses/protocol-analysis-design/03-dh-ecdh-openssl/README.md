# 实验三：基于 OpenSSL 的 DH / ECDH 密钥协商

**简体中文** | [English](README.en.md)

![DH / ECDH 流程](docs/images/dh-flow.png)

## 目标

1. 用 OpenSSL 命令行走通 DH / ECDH 的密钥协商；
2. 用 C++ 调用 OpenSSL 实现 DH 与 ECDH，验证双方共享密钥一致；
3. 用 Rust 的 `p256` 实现同一流程；
4. 用 Socket 编程把 ECDH 放进真实网络交互；
5. 用 OpenSSL 的 TLS 1.3 完成带证书认证的加密会话。

## 子实验

| # | 子实验 | 代码位置 | 运行方式 |
|---|---|---|---|
| 1 | DH 命令行 | —（见报告） | `openssl dhparam/genpkey/pkeyutl` |
| 2 | DH（C++） | [`src/cpp/DH.cpp`](src/cpp/DH.cpp) | `build.ps1` → `build\DH.exe` |
| 3 | ECDH 命令行 | —（见报告） | `openssl ecparam/pkeyutl` |
| 4 | ECDH（C++） | [`src/cpp/ECDH.cpp`](src/cpp/ECDH.cpp) | `build.ps1` → `build\ECDH.exe` |
| 5 | Rust p256 | [`src/rust/`](src/rust) | `cargo build --release` |
| 6 | Socket ECDH | [`src/socket/`](src/socket) | WSL：`scripts/run_socket.sh` |
| 7 | TLS 1.3 聊天 | [`src/tls/`](src/tls) | WSL：`scripts/run_tls.sh` |

## 快速开始

Windows 侧（C++ / Rust）：

```powershell
.\build.ps1
.\verify.ps1
```

Socket 与 TLS 使用 POSIX 套接字，需要在 WSL/Linux 下运行：

```bash
bash scripts/run_socket.sh
bash scripts/run_tls.sh
```

`verify.ps1` 会自动调用 WSL 完成这两组验证。

## 验证结果

| 子实验 | 检查点 | 结果 |
|---|---|---|
| DH（C++） | 双方 256 字节共享密钥一致 | ✅ |
| ECDH（C++） | `prime256v1` 共享密钥一致 | ✅ |
| Rust p256 | Alice/Bob 共享密钥一致 | ✅ |
| Socket ECDH | 双方打印同一共享密钥，长度 32 字节 | ✅ |
| TLS 1.3 | 握手成功，TLSv1.3 / ECDHE / ECDSA，可收发加密消息 | ✅ |

## 依赖

- Windows：MSYS2 UCRT64 `g++` + OpenSSL 3.x（或 Visual Studio 2022）
- Rust：`cargo`（首次构建需要联网下载 `p256` 等 crates）
- WSL：`g++`、`libssl-dev`、`openssl`

## 目录说明

```
src/cpp/       DH.cpp、ECDH.cpp（纯 OpenSSL，跨平台）
src/rust/      Cargo 工程（p256）
src/socket/    Alice 服务端、Bob 客户端（POSIX）
src/tls/       TLS 1.3 聊天、证书生成脚本（POSIX）
scripts/       WSL 下的构建与运行脚本
build.ps1      Windows 侧构建
verify.ps1     编译并运行全部子实验
docs/images/   流程图、运行截图、original/ 过程截图
```

## 报告与截图

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 流程图 | [`docs/images/`](docs/images/) |
| 运行截图 | [`docs/images/runs/`](docs/images/runs/) |
| 过程截图（附录，图 1–24） | [`docs/images/original/`](docs/images/original/) |
