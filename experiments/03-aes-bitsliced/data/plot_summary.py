#!/usr/bin/env python3
"""Charts for experiment 3 (bit-sliced AES-128-ECB).

Reads  : ../data/data.xlsx
Writes : ../docs/images/overview.png
         ../docs/images/bitslicing-layout.png

Requires: pip install -r requirements.txt (matplotlib, openpyxl)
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

SIZES = ["1KB", "1MB", "10MB", "100MB", "1GB"]
MB = [1 / 1024, 1.0, 10.0, 100.0, 1024.0]


def load():
    wb = openpyxl.load_workbook(XLSX, data_only=True)
    ws = wb["Sheet1"]
    row = list(ws.iter_rows(values_only=True))[2]
    return [float(x) for x in row[:5]]


def plot_overview(ms):
    mbps = [m / (t / 1000.0) for m, t in zip(MB, ms)]
    per_mb = [t / m for m, t in zip(MB, ms)]

    fig, axes = plt.subplots(1, 3, figsize=(15, 4.3), dpi=150)

    ax = axes[0]
    ax.plot(MB, ms, "o-", color="#2E86AB")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Input size (MB)")
    ax.set_ylabel("Encryption time (ms, log)")
    ax.set_title("Time scales linearly with size")
    ax.grid(True, which="both", ls=":", alpha=0.4)

    ax = axes[1]
    ax.bar(SIZES, mbps, color="#A23B72")
    ax.set_ylabel("Throughput (MB/s)")
    ax.set_title("Throughput is flat (~16 MB/s)")
    ax.grid(True, axis="y", ls=":", alpha=0.4)
    for i, v in enumerate(mbps):
        ax.text(i, v + 0.2, f"{v:.1f}", ha="center", va="bottom", fontsize=8)
    ax.set_ylim(0, max(mbps) * 1.25)

    ax = axes[2]
    ax.bar(SIZES, per_mb, color="#3F7C85")
    ax.set_ylabel("Time per MB (ms/MB)")
    ax.set_title("Per-MB cost is constant")
    ax.grid(True, axis="y", ls=":", alpha=0.4)
    for i, v in enumerate(per_mb):
        ax.text(i, v + 1, f"{v:.1f}", ha="center", va="bottom", fontsize=8)

    fig.tight_layout()
    out = os.path.join(IMG, "overview.png")
    fig.savefig(out)
    print("saved:", out)


def plot_layout():
    """Schematic: 64 blocks x 128 bits -> 128 slices x 64 bits."""
    rng = np.random.default_rng(7)
    blocks = rng.integers(0, 2, size=(64, 128))

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4.6), dpi=150)
    ax1.imshow(blocks, aspect="auto", cmap="Greys", interpolation="nearest")
    ax1.set_title("Byte view: 64 blocks x 128 bits\n(row = block, column = bit position)")
    ax1.set_xlabel("bit position inside block (0..127)")
    ax1.set_ylabel("block index (0..63)")
    ax1.set_yticks([0, 31, 63])

    slices = blocks.T
    ax2.imshow(slices, aspect="auto", cmap="Greys", interpolation="nearest")
    ax2.set_title("Bit-sliced view: 128 slices x 64 bits\n(row = bit plane, column = block lane)")
    ax2.set_xlabel("block lane inside one 64-bit word")
    ax2.set_ylabel("bit plane index (0..127)")
    ax2.set_yticks([])

    fig.tight_layout()
    out = os.path.join(IMG, "bitslicing-layout.png")
    fig.savefig(out)
    print("saved:", out)


def main():
    ms = load()
    plot_overview(ms)
    plot_layout()


if __name__ == "__main__":
    main()
