# 密码协议分析与设计

**简体中文** | [English](README.en.md)

> 课程：密码协议分析与设计
> 返回：[crypto-lab](../../README.md)

本目录用于《密码协议分析与设计》课程的实验。课程实验分两类：**形式化验证**（01–02）与
**密码协议 / 原语的实现实践**（03 起）。两类实验的目录组织不同，见下文“目录规划”。

## 实验列表

| # | 实验 | 类型 | 主题 | 状态 |
|---|------|------|------|------|
| 01 | [Needham-Schroeder 公钥协议](01-needham-schroeder-proverif/README.md) | 形式化验证 | ProVerif 分析、中间人攻击、认证与机密性 | ✅ 完成 |
| 02 | [TLS 握手](02-tls-handshake-proverif/README.md) | 形式化验证 | 中间人攻击、双向认证、前向保密、RoR | ✅ 完成 |
| 03 | [DH / ECDH 密钥协商](03-dh-ecdh-openssl/README.md) | 实现 | OpenSSL C++、Rust、Socket、TLS 1.3 | ✅ 完成 |
| 04 | [RSA-FDH 签名](04-rsa-fdh-signature/README.md) | 实现 | OpenSSL C++、Python、Socket、盲签名 | ✅ 完成 |
| 05 | [PBC 可链接环签名](05-pbc-linkable-ring-signature/README.md) | 实现 | PBC C、pypbc、BBS04 群签名 | ✅ 完成 |
| 06 | [态势感知流量分析](06-traffic-analysis/README.md) | 分析 | scapy 探针、pandas 四视图、Nmap TLS 扫描 | ✅ 完成 |

## 环境准备

- **形式化验证（01–02）**：[ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/)，Windows 二进制包解压即可使用；
- **实现类（03 起）**：C++ 工具链与 OpenSSL 3.x（MSYS2 UCRT64 或 Visual Studio 2022），Rust 工具链按实验需要安装；
- PowerShell 5.1 及以上；
- 进入任一实验目录执行 `.\verify.ps1`，即可复跑该实验并核对预期结果。

## 目录规划

**形式化验证类**（01–02）：

```
01-xxx/
├─ src/            协议模型；复核 / 修复模型放在 src/fixed/
├─ report/         实验报告（中文 / English）
├─ docs/images/    协议流程图；原始实验截图放在 docs/images/original/
└─ verify.ps1      一键复跑与结果核对
```

**实现类**（03 起）：

```
03-xxx/
├─ src/            源码，按子实验或语言分目录（cpp/、rust/、socket/、tls/ 等）
├─ report/         实验报告（中文 / English）
├─ docs/images/    流程图、运行截图；原始实验截图放在 docs/images/original/
├─ data/           实验数据（可选）
├─ build.ps1       构建脚本（按需）
└─ verify.ps1      编译并核对运行结果
```

## 约定

- 每个实验提供双语 README 与报告；
- **形式化验证类**：说明协议、事件与查询；认证查询必须带事件可达性检查，
  区分“查询为真”和“真的验证到了”；
- **实现类**：说明依赖、构建与运行方式；`verify.ps1` 要能从源码编译并复现关键输出；
- 报告由原始 `.doc` / `.docx` 整理，原始截图保留作为过程记录；
- 所有结论以实际运行结果为准。
