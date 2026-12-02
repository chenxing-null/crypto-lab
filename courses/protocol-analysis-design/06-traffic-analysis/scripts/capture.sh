#!/bin/bash
# 在 WSL/Linux 下采集正常流量与 SYN 泛洪流量（需要 scapy 与 root）
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/.." || exit 1
PY=${PYTHON:-/usr/bin/python3.12}

"$PY" -c 'import scapy' 2>/dev/null || {
    echo "scapy 未安装：$PY -m pip install scapy --break-system-packages"
    exit 2
}

"$PY" src/capture_traffic.py normal || exit 1
"$PY" src/capture_traffic.py attack || exit 1
