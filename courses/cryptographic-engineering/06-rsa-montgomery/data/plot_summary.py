#!/usr/bin/env python3
"""Experiment 6 chart: RSA decryption cost per method (data/results.csv)."""
import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
CSV = os.path.join(HERE, "results.csv")
OUT = os.path.normpath(os.path.join(HERE, "..", "docs", "images", "overview.png"))


def main():
    rows = list(csv.DictReader(open(CSV, encoding="utf-8-sig")))
    names = [r["method"] for r in rows]
    vals = [float(r["ms_per_op"]) for r in rows]

    fig, ax = plt.subplots(figsize=(8.5, 4.2), dpi=150)
    bars = ax.barh(names, vals, color=plt.cm.viridis([i / len(vals) for i in range(len(vals))]))
    ax.set_xlabel("time per operation (ms)")
    ax.set_title("RSA-2048 private-key operation")
    ax.invert_yaxis()
    for b, v in zip(bars, vals):
        ax.text(v + 0.05, b.get_y() + b.get_height() / 2, f"{v:.2f}", va="center", fontsize=8)
    ax.set_xlim(0, max(vals) * 1.18)
    fig.tight_layout()
    fig.savefig(OUT)
    print("saved:", OUT)


if __name__ == "__main__":
    main()
