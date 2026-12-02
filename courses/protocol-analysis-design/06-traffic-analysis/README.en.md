# Experiment 6: Traffic Analysis of a Situational-Awareness System

[简体中文](README.md) | **English**

![Pipeline](docs/images/traffic-pipeline.png)

## Goal

1. capture normal and attack traffic with a Python probe and extract TCP/IP features;
2. merge, label and compare them in four views;
3. assess TLS configuration with Nmap results;
4. reproduce the course pipeline locally (the course dataset was not distributed).

## Sub-experiments

| # | Sub-experiment | Code | How to run |
|---|---|---|---|
| 1 | Capture (normal / SYN flood) | [`src/capture_traffic.py`](src/capture_traffic.py) | WSL: `scripts/capture.sh` |
| 2 | Merge and label | [`src/merge_dataset.py`](src/merge_dataset.py) | Windows: `python src\merge_dataset.py` |
| 3 | Four-view analysis | [`src/analyze_traffic.py`](src/analyze_traffic.py) | Windows: `python src\analyze_traffic.py` |
| 4 | TLS scan analysis | — (see report §6) | `nmap --script ssl-enum-ciphers` |

## Quick start

Capture in WSL (needs scapy and root):

```bash
bash scripts/capture.sh
```

Merge and analyse on Windows:

```powershell
python src\merge_dataset.py
python src\analyze_traffic.py
```

Or run all checks:

```powershell
.\verify.ps1
```

## Results

| Check | Result |
|---|---|
| normal capture (~1000 HTTP packets) | ✅ |
| attack capture (10k+ SYN packets) | ✅ |
| merge and label; sample count consistent | ✅ |
| attack: zero payload, SYN-only, fixed window 8192 | ✅ |
| four-view chart generated | ✅ |

## Dependencies

- WSL: `scapy` (`/usr/bin/python3.12 -m pip install scapy`), root
- Windows: Python 3 + `pandas`, `matplotlib`, `seaborn`

## Layout

```
src/capture_traffic.py   probe (normal HTTP + SYN flood)
src/merge_dataset.py     merge, label, payload_ratio
src/analyze_traffic.py   four-view analysis
scripts/capture.sh       capture script for WSL
data/                    generated CSVs (not tracked)
docs/images/             pipeline diagram, four views, run screenshot, original/ process screenshots
```

## Report and screenshots

| Content | Location |
|---|---|
| Full report (English) | [`report/report.en.md`](report/report.en.md) |
| 完整报告（中文） | [`report/report.md`](report/report.md) |
| Pipeline diagram | [`docs/images/traffic-pipeline.png`](docs/images/traffic-pipeline.png) |
| Four-view analysis | [`docs/images/security_analysis_report.png`](docs/images/security_analysis_report.png) |
| Run screenshot | [`docs/images/runs/`](docs/images/runs/) |
| Process screenshots (appendix, figures 1–9) | [`docs/images/original/`](docs/images/original/) |
