#!/usr/bin/env python3
"""Generate the summary charts for experiment 2 (DES-CBC / T-table / timing side channel).

Reads  : ../data/data.xlsx
Writes : ../docs/images/overview.png

Requires: pip install -r requirements.txt (matplotlib, openpyxl)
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

SIZES = [("1KB", 1 / 1024), ("1MB", 1.0), ("10MB", 10.0), ("100MB", 100.0), ("1G", 1024.0)]


def load_t_table():
    """Return {column: {size: MB/s}} for the T表法 sheet."""
    wb = openpyxl.load_workbook(XLSX, data_only=True)
    ws = wb["T表法"]
    rows = list(ws.iter_rows(values_only=True))
    header_size = rows[1]      # ('Size', '1KB', None, '1MB', ...)
    header_type = rows[2]      # (None, 'Table', 'T-Table', ...)
    mean_row = None
    for r in rows:
        if r[0] == "Mean":
            mean_row = r
            break

    data = {}
    label = None
    for j in range(1, len(header_size)):
        if header_size[j]:
            label = header_size[j]
        typ = header_type[j]
        if typ is None or mean_row[j] is None:
            continue
        if label not in dict(SIZES):
            continue
        mb = dict(SIZES)[label]
        mbps = mb / (mean_row[j] / 1000.0)
        data.setdefault(typ, {})[label] = mbps
    return data


def load_sidechannel():
    wb = openpyxl.load_workbook(XLSX, data_only=True)
    ws = wb["侧信道攻击"]
    rows = list(ws.iter_rows(values_only=True))
    msgs, t0, t1, diff = [], [], [], []
    for r in rows[2:]:
        if r[0] is None:
            continue
        msgs.append(r[0])
        t0.append(r[1])
        t1.append(r[2])
        diff.append(r[3])
    return msgs, t0, t1, diff


def main():
    tt = load_t_table()
    msgs, t0, t1, diff = load_sidechannel()

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(16, 4.8), dpi=150)

    # ---- panel 1: table vs T-table throughput ----
    for name, marker in (("Table", "o"), ("T-Table", "s")):
        if name not in tt:
            continue
        xs = [dict(SIZES)[k] for k in tt[name]]
        ys = [tt[name][k] for k in tt[name]]
        ax1.plot(xs, ys, marker=marker, label=name)
    ax1.set_xscale("log")
    ax1.set_yscale("log")
    ax1.set_xlabel("Input size (MB)")
    ax1.set_ylabel("Throughput (MB/s, log scale)")
    ax1.set_title("Lookup table vs T-table")
    ax1.grid(True, which="both", ls=":", alpha=0.4)
    ax1.legend()

    # ---- panel 2: 1 GB variants ----
    oneg = {}
    for name, series in tt.items():
        if "1G" in series:
            oneg[name] = series["1G"]
    names = list(oneg.keys())
    vals = [oneg[n] for n in names]
    bars = ax2.bar(range(len(vals)), vals, color=plt.cm.viridis(
        [i / max(1, len(vals) - 1) for i in range(len(vals))]))
    ax2.set_xticks(range(len(vals)))
    ax2.set_xticklabels(names, rotation=30, ha="right", fontsize=8)
    ax2.set_ylabel("Throughput (MB/s)")
    ax2.set_title("1 GB input")
    ax2.grid(True, axis="y", ls=":", alpha=0.4)
    for b, v in zip(bars, vals):
        ax2.text(b.get_x() + b.get_width() / 2, v * 1.02, f"{v:.0f}", ha="center", va="bottom", fontsize=7)

    # ---- panel 3: timing side channel ----
    x = range(len(msgs))
    ax3.bar([i - 0.2 for i in x], t0, width=0.4, label="key (0,0)")
    ax3.bar([i + 0.2 for i in x], t1, width=0.4, label="key (f,f)")
    ax3.set_xticks(list(x))
    ax3.set_xticklabels(msgs, rotation=45, ha="right", fontsize=7)
    ax3.set_ylabel("Encryption time (μs)")
    ax3.set_title("Timing side channel: same plaintext, two keys")
    ax3.legend(fontsize=8)
    ax3.grid(True, axis="y", ls=":", alpha=0.4)

    fig.tight_layout()
    fig.savefig(OUT)
    print("saved:", OUT)


if __name__ == "__main__":
    main()
