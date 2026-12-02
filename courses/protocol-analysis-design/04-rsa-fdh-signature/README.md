# 实验四：基于 OpenSSL 的 RSA-FDH 签名

**简体中文** | [English](README.en.md)

![RSA 签名流程](docs/images/rsa-flow.png)

## 目标

1. 用 OpenSSL 命令行走通 RSA 签名与验签；
2. 用 C++ 调用 OpenSSL 实现签名、验签和篡改检测；
3. 理解哈希、填充（PKCS#1 v1.5）与签名语义的关系；
4. 用 Socket 模拟签名者与验证者的网络交互；
5. 用盲签名实现匿名投票 demo。

## 子实验

| # | 子实验 | 代码 | 运行方式 |
|---|---|---|---|
| 1 | 命令行签名 / 验签 | —（见报告） | `openssl dgst` + `pkeyutl` |
| 2 | C++ 签名 / 验签 | [`src/rsa_sign.cpp`](src/rsa_sign.cpp) | `build.ps1` → `build\rsa_sign.exe` |
| 3 | Python 教科书式 RSA | [`src/rsa_sign.py`](src/rsa_sign.py) | `python src\rsa_sign.py` |
| 4 | Socket 签名 / 验签 | [`src/socket/`](src/socket) | WSL：`scripts/run_socket.sh` |
| 5 | 盲签名投票 | [`src/blind_signature.py`](src/blind_signature.py) | `python src\blind_signature.py` |

## 快速开始

Windows 侧：

```powershell
.\build.ps1
.\verify.ps1
```

Socket 示例使用 POSIX 套接字，需要 WSL/Linux：

```bash
bash scripts/run_socket.sh
```

## 验证结果

| 子实验 | 检查点 | 结果 |
|---|---|---|
| C++ 签名 | 签名验证成功；篡改后验签失败 | ✅ |
| Python | `Verify:Successfully!` | ✅ |
| Socket | 验证者收到消息与签名，验签成功并检测篡改 | ✅ |
| 盲签名 | 解盲后签名有效；篡改被检测 | ✅ |

## 依赖

- Windows：MSYS2 UCRT64 `g++` + OpenSSL 3.x（或 Visual Studio 2022）
- Python 3 + `pycryptodome`
- WSL：`g++`、`libssl-dev`

## 目录说明

```
src/rsa_sign.cpp        C++ 签名 / 验签 / 篡改检测
src/rsa_sign.py         教科书式 RSA 签名
src/blind_signature.py  盲签名投票 demo
src/socket/             Signer / Verifier（POSIX）
scripts/                WSL 下的构建运行脚本
build.ps1 / verify.ps1
docs/images/            流程图、运行截图、original/ 过程截图
```

## 报告与截图

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 流程图 | [`docs/images/`](docs/images/) |
| 运行截图 | [`docs/images/runs/`](docs/images/runs/) |
| 过程截图（附录，图 1–10） | [`docs/images/original/`](docs/images/original/) |
