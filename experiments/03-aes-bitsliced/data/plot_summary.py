#!/usr/bin/env python3
"""Charts for experiment 3 (bit-sliced AES-128-ECB).

Reads  : ../data/data.xlsx
Writes : ../docs/images/overview.png
         ../docs/images/bitslicing-transpose.png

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


def draw_grid(ax, mat, xticks, yticks, xlabel, ylabel, title):
    ax.imshow(mat, cmap="Greys", vmin=0, vmax=1, aspect="auto")
    for (i, j), v in np.ndenumerate(mat):
        ax.text(j, i, str(int(v)), ha="center", va="center",
                color="white" if v else "black", fontsize=9)
    ax.set_xticks(range(len(xticks)))
    ax.set_xticklabels(xticks, fontsize=8)
    ax.set_yticks(range(len(yticks)))
    ax.set_yticklabels(yticks, fontsize=8)
    ax.set_xlabel(xlabel, fontsize=9)
    ax.set_ylabel(ylabel, fontsize=9)
    ax.set_title(title, fontsize=10)


def plot_layout():
    """Schematic: bit-slicing is a transpose of the (block, bit) matrix."""
    blocks = np.array([
        [0, 1, 1, 0, 1, 0, 1, 1],
        [1, 1, 0, 0, 1, 0, 0, 1],
        [0, 0, 1, 1, 0, 1, 1, 0],
        [1, 0, 1, 0, 0, 1, 0, 1],
    ])
    bits = [7, 6, 5, 4, 3, 2, 1, 0]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.4), dpi=150)

    draw_grid(ax1, blocks, bits, [f"block {i}" for i in range(4)],
              "bit position inside the 8-bit block", "block index",
              "Byte view: one row = one block")
    draw_grid(ax2, blocks.T, [f"lane {i}" for i in range(4)],
              [f"plane {p}" for p in bits],
              "block lane inside one 64-bit word", "bit plane index",
              "Bit-sliced view: one row = one plane")

    # highlight block 1 on the left and its column on the right
    ax1.add_patch(plt.Rectangle((-0.5, 0.5), 8, 1, facecolor="red", alpha=0.15,
                                edgecolor="red", lw=2))
    ax2.add_patch(plt.Rectangle((0.5, -0.5), 1, 8, facecolor="red", alpha=0.15,
                                edgecolor="red", lw=2))

    fig.subplots_adjust(wspace=0.3)
    fig.suptitle("Bit-slicing = transpose  (simplified: 4 blocks x 8 bits; "
                 "the implementation uses 64 blocks x 128 bits)", fontsize=10)
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    out = os.path.join(IMG, "bitslicing-transpose.png")
    fig.savefig(out)
    print("saved:", out)


def main():
    plot_overview(load())
    plot_layout()


if __name__ == "__main__":
    main()
