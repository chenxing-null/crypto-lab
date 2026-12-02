# 实验六：态势感知流量的密码协议安全性分析

**简体中文** | [English](README.en.md)

![分析流程](docs/images/traffic-pipeline.png)

## 目标

1. 用 Python 探针采集正常与攻击流量，提取 TCP/IP 特征；
2. 合并、打标并做四视图对比分析；
3. 结合 Nmap 扫描结果评估 TLS 服务配置；
4. 复现课程实验的流量分析流程（课程数据集未随报告下发，本仓库用本机抓包复现）。

## 子实验

| # | 子实验 | 代码 | 运行方式 |
|---|---|---|---|
| 1 | 流量采集（正常 / SYN 泛洪） | [`src/capture_traffic.py`](src/capture_traffic.py) | WSL：`scripts/capture.sh` |
| 2 | 合并与打标 | [`src/merge_dataset.py`](src/merge_dataset.py) | Windows：`python src\merge_dataset.py` |
| 3 | 四视图分析 | [`src/analyze_traffic.py`](src/analyze_traffic.py) | Windows：`python src\analyze_traffic.py` |
| 4 | TLS 扫描分析 | —（见报告第 6 节） | `nmap --script ssl-enum-ciphers` |

## 快速开始

WSL 侧抓包（需要 scapy 与 root）：

```bash
bash scripts/capture.sh
```

Windows 侧合并与分析：

```powershell
python src\merge_dataset.py
python src\analyze_traffic.py
```

或直接运行完整验证：

```powershell
.\verify.ps1
```

## 验证结果

| 检查点 | 结果 |
|---|---|
| 正常流量采集（约 1000 报文，HTTP） | ✅ |
| 攻击流量采集（万余报文，SYN 泛洪） | ✅ |
| 合并打标，`final_dataset.csv` 样本数正确 | ✅ |
| 攻击流量：0 载荷、SYN 为主、窗口固定 8192 | ✅ |
| 四视图图表生成 | ✅ |

## 依赖

- WSL：`scapy`（`/usr/bin/python3.12 -m pip install scapy`）、root 权限
- Windows：Python 3 + `pandas`、`matplotlib`、`seaborn`

## 目录说明

```
src/capture_traffic.py   流量探针（正常 HTTP + SYN 泛洪）
src/merge_dataset.py     合并、打标、计算 payload_ratio
src/analyze_traffic.py   四视图分析
scripts/capture.sh       WSL 抓包脚本
data/                    生成的 CSV（不纳入版本库）
docs/images/             流程图、四视图、运行截图、original/ 过程截图
```

## 报告与截图

| 内容 | 位置 |
|---|---|
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 分析流程图 | [`docs/images/traffic-pipeline.png`](docs/images/traffic-pipeline.png) |
| 四视图分析 | [`docs/images/security_analysis_report.png`](docs/images/security_analysis_report.png) |
| 运行截图 | [`docs/images/runs/`](docs/images/runs/) |
| 过程截图（附录，图 1–9） | [`docs/images/original/`](docs/images/original/) |
