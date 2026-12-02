#!/usr/bin/env python3
"""Experiment 7 charts: program-level and provider-level SHA-256 throughput."""
import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.normpath(os.path.join(HERE, "..", "docs", "images"))


def read(name):
    return list(csv.DictReader(open(os.path.join(HERE, name), encoding="utf-8-sig")))


def main():
    prog = read("program_results.csv")
    prov = read("provider_results.csv")

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.4), dpi=150)

    sizes = [float(r["size_mb"]) for r in prog]
    sw = [float(r["size_mb"]) / (float(r["sha256_ms"]) / 1000.0) for r in prog]
    ni = [float(r["size_mb"]) / (float(r["shani_ms"]) / 1000.0) for r in prog]
    ax1.plot(sizes, sw, "o-", label="SHA-256 (software)")
    ax1.plot(sizes, ni, "s-", label="SHA-256 (SHA-NI)")
    ax1.set_xscale("log")
    ax1.set_xlabel("input size (MB)")
    ax1.set_ylabel("throughput (MB/s)")
    ax1.set_title("Program-level throughput")
    ax1.grid(True, which="both", ls=":", alpha=0.4)
    ax1.legend(fontsize=8)

    names = [r["name"] for r in prov]
    vals = [float(r["mb_per_s"]) for r in prov]
    bars = ax2.bar(names, vals, color=["#6c757d", "#2E86AB", "#F18F01"])
    ax2.set_ylabel("MB/s")
    ax2.set_title("Provider benchmark (8 MB buffer)")
    for b, v in zip(bars, vals):
        ax2.text(b.get_x() + b.get_width() / 2, v * 1.01, f"{v:.0f}", ha="center", va="bottom", fontsize=8)
    ax2.set_ylim(0, max(vals) * 1.2)
    ax2.tick_params(axis="x", labelsize=8)

    fig.tight_layout()
    out = os.path.join(IMG, "overview.png")
    fig.savefig(out)
    print("saved:", out)


if __name__ == "__main__":
    main()
