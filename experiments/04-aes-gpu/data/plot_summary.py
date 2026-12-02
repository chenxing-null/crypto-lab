#!/usr/bin/env python3
"""Charts for experiment 4 (AES-128-ECB on GPU).

Reads  : ../data/data.xlsx
Writes : ../docs/images/overview.png
         ../docs/images/throughput.png

Requires: pip install -r requirements.txt (matplotlib, openpyxl, numpy)
"""
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import openpyxl

HERE = os.path.dirname(os.path.abspath(__file__))
XLSX = os.path.normpath(os.path.join(HERE, "..", "data", "data.xlsx"))
IMG = os.path.normpath(os.path.join(HERE, "..", "docs", "images"))

SIZES = [("1KB", 1 / 1024), ("1MB", 1.0), ("10MB", 10.0), ("100MB", 100.0), ("1GB", 1024.0)]
COLS = ["CPU", "T-CPU", "GPU-1", "GPU-2", "T-GPU-1", "T-GPU-2"]


def load():
    wb = openpyxl.load_workbook(XLSX, data_only=True)
    data = {}
    for label, _ in SIZES:
        ws = wb[label]
        rows = list(ws.iter_rows(values_only=True))
        header = rows[1]
        avg = next(r for r in rows if r[0] == "avg")
        data[label] = {header[j]: avg[j] for j in range(1, len(header)) if header[j]}
    return data


def main():
    data = load()

    # time vs size
    fig, ax = plt.subplots(figsize=(8, 4.6), dpi=150)
    for name in COLS:
        ys = [data[label][name] for label, _ in SIZES]
        xs = [mb for _, mb in SIZES]
        ax.plot(xs, ys, marker="o", label=name)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Input size (MB)")
    ax.set_ylabel("Encryption time (ms, log)")
    ax.set_title("AES-128-ECB encryption time")
    ax.grid(True, which="both", ls=":", alpha=0.4)
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(os.path.join(IMG, "overview.png"))
    print("saved:", os.path.join(IMG, "overview.png"))

    # throughput at 1 GB
    fig, ax = plt.subplots(figsize=(7.5, 4.2), dpi=150)
    vals = [1024.0 / (data["1GB"][n] / 1000.0) for n in COLS]
    bars = ax.bar(COLS, vals, color=plt.cm.viridis(np.linspace(0.15, 0.85, len(COLS))))
    ax.set_ylabel("Throughput (MB/s)")
    ax.set_title("1 GB input")
    ax.grid(True, axis="y", ls=":", alpha=0.4)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v * 1.02, f"{v:.0f}", ha="center", va="bottom", fontsize=8)
    ax.set_ylim(0, max(vals) * 1.15)
    fig.tight_layout()
    fig.savefig(os.path.join(IMG, "throughput.png"))
    print("saved:", os.path.join(IMG, "throughput.png"))


if __name__ == "__main__":
    main()
