#!/usr/bin/env python3
"""Charts for experiment 5 (SM4 with AES-NI / isomorphic S-box).

Reads  : ../data/data.xlsx, ../data/final_data.xlsx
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
DATA = os.path.normpath(os.path.join(HERE, "..", "data"))
IMG = os.path.normpath(os.path.join(HERE, "..", "docs", "images"))

SIZES = ["1KB", "1MB", "10MB", "100MB", "1GB"]
MB = [1 / 1024, 1.0, 10.0, 100.0, 1024.0]


def load_ref_aesni():
    wb = openpyxl.load_workbook(os.path.join(DATA, "data.xlsx"), data_only=True)
    out = {"ref": [], "aesni": []}
    for label in SIZES:
        ws = wb[label]
        rows = list(ws.iter_rows(values_only=True))
        header = rows[1]
        avg = next(r for r in rows if r[0] == "min")
        for j, name in enumerate(header):
            if name in out and avg[j] is not None:
                out[name].append(float(avg[j]))
    return out


def load_final():
    wb = openpyxl.load_workbook(os.path.join(DATA, "final_data.xlsx"), data_only=True)
    ws = wb["Sheet1"]
    rows = list(ws.iter_rows(values_only=True))
    avg = next(r for r in rows if r[0] == "min")
    return [float(x) / 1000.0 for x in avg[1:6]]   # us -> ms


def main():
    d = load_ref_aesni()
    final_ms = load_final()
    series = {
        "SM4 reference (table)": [m / (t / 1000.0) for m, t in zip(MB, d["ref"])],
        "AES-NI SM4 (4-block)": [m / (t / 1000.0) for m, t in zip(MB, d["aesni"])],
        "AES-NI SM4 (8-block)": [m / (t / 1000.0) for m, t in zip(MB, final_ms)],
    }

    fig, axes = plt.subplots(1, 2, figsize=(13, 4.6), dpi=150)

    ax = axes[0]
    for name, ys in series.items():
        ax.plot(MB, ys, marker="o", label=name)
    ax.set_xscale("log")
    ax.set_xlabel("Input size (MB)")
    ax.set_ylabel("Throughput (MB/s)")
    ax.set_title("SM4-ECB throughput")
    ax.grid(True, which="both", ls=":", alpha=0.4)
    ax.legend(fontsize=8)

    ax = axes[1]
    names = list(series.keys())
    vals = [series[n][-1] for n in names]
    bars = ax.bar(names, vals, color=plt.cm.viridis(np.linspace(0.2, 0.8, len(names))))
    ax.set_ylabel("Throughput (MB/s)")
    ax.set_title("1 GB input")
    ax.grid(True, axis="y", ls=":", alpha=0.4)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v * 1.01, f"{v:.0f}", ha="center", va="bottom", fontsize=8)
    ax.set_ylim(0, max(vals) * 1.2)
    ax.tick_params(axis="x", labelsize=8)

    fig.tight_layout()
    out = os.path.join(IMG, "overview.png")
    fig.savefig(out)
    print("saved:", out)

    # standalone throughput bar (1 GB)
    fig, ax = plt.subplots(figsize=(7.5, 4.0), dpi=150)
    vals = [series["SM4 reference (table)"][-1], series["AES-NI SM4 (8-block)"][-1]]
    bars = ax.bar(["table", "AES-NI + 8-block pipeline"], vals, color=["#6c757d", "#2E86AB"])
    ax.set_ylabel("MB/s")
    ax.set_title("SM4-ECB, 1 GB")
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v * 1.01, f"{v:.0f}", ha="center", va="bottom", fontsize=9)
    ax.set_ylim(0, max(vals) * 1.2)
    fig.tight_layout()
    out2 = os.path.join(IMG, "throughput.png")
    fig.savefig(out2)
    print("saved:", out2)


if __name__ == "__main__":
    main()
