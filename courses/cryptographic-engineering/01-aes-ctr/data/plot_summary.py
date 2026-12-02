#!/usr/bin/env python3
"""Generate the summary chart for experiment 1 (AES-128-CTR optimisation).

Reads  : ../data/data.xlsx
Writes : ../docs/images/overview.png

Requires: pip install -r requirements.txt (matplotlib, openpyxl)
Usage   : python plot_summary.py
"""
import os
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import openpyxl

HERE = os.path.dirname(os.path.abspath(__file__))
XLSX = os.path.normpath(os.path.join(HERE, "..", "data", "data.xlsx"))
OUT = os.path.normpath(os.path.join(HERE, "..", "docs", "images", "overview.png"))

SIZES = [("1KB", 1 / 1024), ("1MB", 1.0), ("10MB", 10.0),
         ("100MB", 100.0), ("1GB", 1024.0)]

# variants plotted as lines (MB/s vs input size)
SERIES = [
    ("AES",               "AES, no optimisation"),
    ("O3",                "AES + -O3"),
    ("O3 + OpenMP",       "AES + -O3 + OpenMP"),
    ("AESNI",             "AES-NI"),
    ("AESNI + O3",        "AES-NI + -O3"),
    ("AESNI + OpenMp + O3", "AES-NI + OpenMP + -O3"),
    ("openssl",           "OpenSSL (1 GB only)"),
    ("openssl + OpenMp",  "OpenSSL + OpenMP (1 GB only)"),
]


def load_throughput():
    """Return {variant: {size_label: MB/s}} averaged over the measured runs."""
    wb = openpyxl.load_workbook(XLSX, data_only=True)
    data = {}
    for label, mb in SIZES:
        ws = wb[label]
        header = list(next(ws.iter_rows(min_row=2, max_row=2, values_only=True)))
        rows = list(ws.iter_rows(min_row=3, values_only=True))
        for j, name in enumerate(header):
            if j == 0:
                continue
            values = [r[j] for r in rows if r[j] is not None]
            if not values:
                continue
            mean_ms = statistics.mean(values)
            mbps = (mb / (mean_ms / 1000.0)) if mean_ms > 0 else None
            data.setdefault(name, {})[label] = mbps
    return data


def main():
    data = load_throughput()

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13, 5.2), dpi=150)

    # ---- left: throughput vs input size (log-log) ----
    markers = ["o", "s", "^", "v", "D", "P", "X", "*"]
    for (key, legend), marker in zip(SERIES, markers):
        if key not in data:
            continue
        xs, ys = [], []
        for label, mb in SIZES:
            v = data[key].get(label)
            if v:
                xs.append(mb)
                ys.append(v)
        if len(xs) == 1:
            ax1.scatter(xs, ys, marker=marker, s=70, label=legend, zorder=5)
        else:
            ax1.plot(xs, ys, marker=marker, linewidth=1.5, markersize=5, label=legend)

    ax1.set_xscale("log")
    ax1.set_yscale("log")
    ax1.set_xlabel("Input size (MB)")
    ax1.set_ylabel("Throughput (MB/s, log scale)")
    ax1.set_title("AES-128-CTR throughput vs input size")
    ax1.grid(True, which="both", ls=":", alpha=0.4)
    ax1.legend(fontsize=7, loc="lower right")

    # ---- right: 1 GB throughput bar chart with speedup vs AES ----
    base = data.get("AES", {}).get("1GB")
    order = [k for k, _ in SERIES if k in data and "1GB" in data[k]]
    vals = [data[k]["1GB"] for k in order]
    labels = [k for k in order]
    bars = ax2.bar(range(len(vals)), vals, color=plt.cm.viridis(
        [i / max(1, len(vals) - 1) for i in range(len(vals))]))
    ax2.set_yscale("log")
    ax2.set_xticks(range(len(vals)))
    ax2.set_xticklabels(labels, rotation=35, ha="right", fontsize=7)
    ax2.set_ylabel("Throughput (MB/s, log scale)")
    ax2.set_title("1 GB input: throughput and speed-up vs plain AES")
    ax2.grid(True, axis="y", ls=":", alpha=0.4)

    if base:
        for b, v in zip(bars, vals):
            ax2.text(b.get_x() + b.get_width() / 2, v * 1.15,
                     f"{v / base:.0f}x", ha="center", va="bottom", fontsize=7)

    fig.tight_layout()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    fig.savefig(OUT)
    print("saved:", OUT)


if __name__ == "__main__":
    main()
