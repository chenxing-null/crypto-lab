# 实验五：基于 PBC 的可链接环签名

**简体中文** | [English](README.en.md)

![可链接环签名](docs/images/linkable-ring.png)

## 目标

1. 从源码安装 PBC，熟悉配对与群元素运算；
2. 用 C 实现可链接环签名（LSAG 形式），验证匿名性与可链接性；
3. 用 pypbc 运行 BBS04 群签名 demo；
4. 记录 PBC / pypbc 在新环境下的兼容性问题与修复。

## 子实验

| # | 子实验 | 代码 | 运行方式 |
|---|---|---|---|
| 1 | 配对与双线性验证 | [`src/pairing/study.c`](src/pairing/study.c) | WSL：`scripts/run_pbc.sh` |
| 2 | 可链接环签名 | [`src/ring/lsag.c`](src/ring/lsag.c) | WSL：`scripts/run_pbc.sh` |
| 3 | BBS04 群签名 | [`src/python/group_signature.py`](src/python/group_signature.py)、[`src/pypbc/`](src/pypbc) | WSL：`scripts/run_pbc.sh` |

## 快速开始

需要 WSL/Linux，先安装 PBC：

```bash
# GMP 头文件 + flex/bison
sudo apt-get install -y libgmp-dev flex bison
# PBC 0.5.14
wget https://crypto.stanford.edu/pbc/files/pbc-0.5.14.tar.gz
tar xzf pbc-0.5.14.tar.gz && cd pbc-0.5.14
./configure --prefix=/usr/local && make -j4 && sudo make install && sudo ldconfig
```

然后运行：

```bash
bash scripts/run_pbc.sh
```

脚本会编译 C 示例、按需安装打好补丁的 pypbc（`src/pypbc/`），再跑群签名 demo。
Windows 侧执行 `.\verify.ps1` 会自动通过 WSL 完成全部检查。

## 验证结果

| 子实验 | 检查点 | 结果 |
|---|---|---|
| 配对 | `e(aP,bQ) = e(P,Q)^(ab)` 三行结果一致 | ✅ |
| 环签名 | 合法签名通过；错误消息失败 | ✅ |
| 可链接性 | 同人同消息 `I` 相同；换人/换消息 `I` 不同 | ✅ |
| BBS04 | 验签通过，管理员打开得到签名者 | ✅ |

## 依赖

- WSL：`gcc`、`libgmp-dev`、`flex`、`bison`、`libssl-dev`、PBC 0.5.14
- Python：`/usr/bin/python3.12`（pypbc 已打补丁支持）

## 目录说明

```
src/pairing/study.c             PBC 双线性配对验证
src/ring/lsag.c                 可链接环签名（LSAG）
src/python/group_signature.py   BBS04 群签名 demo
src/pypbc/                      pypbc 绑定源码（已打 Python 3.12 补丁）
scripts/run_pbc.sh              WSL 下的一键构建运行脚本
verify.ps1                      Windows 侧验证入口（调用 WSL）
docs/images/                    示意图、运行截图、original/ 过程截图
```

## 报告与截图

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 示意图 | [`docs/images/linkable-ring.png`](docs/images/linkable-ring.png) |
| 运行截图 | [`docs/images/runs/`](docs/images/runs/) |
| 过程截图（附录，图 1–10） | [`docs/images/original/`](docs/images/original/) |
