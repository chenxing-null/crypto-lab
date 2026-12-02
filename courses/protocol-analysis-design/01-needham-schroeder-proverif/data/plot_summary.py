"""Draw docs/images/overview.png from data/verify_results.csv.

Run:  python data/plot_summary.py
"""

import csv
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CSV = os.path.join(HERE, "verify_results.csv")
OUT = os.path.join(ROOT, "docs", "images", "overview.png")

SHORT = {
    "NS.pv": "NS (handout)",
    "NeedhamSchroederPK-var1.pv": "var1",
    "NeedhamSchroederPK-var2.pv": "var2",
    "NeedhamSchroederPK-var3.pv": "var3",
    "NeedhamSchroederPK-var4.pv": "var4",
    "NeedhamSchroederPK-var5.pv": "var5",
    "NSfix.pv": "NSfix (rewritten)",
    "NeedhamSchroederPK-var2fix.pv": "var2fix",
    "NeedhamSchroederPK-var3fix.pv": "var3fix (repaired)",
    "NeedhamSchroederPK-var4fix.pv": "var4fix",
    "NeedhamSchroederPK-var5fix.pv": "var5fix (repaired)",
}


def main():
    rows = []
    with open(CSV, encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            rows.append(row)

    attack = [r for r in rows if r["group"] == "attack"]
    fixed = [r for r in rows if r["group"] == "fixed"]

    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8), sharex=True)

    for ax, data, title, color in (
        (axes[0], attack, "Attack models: violated properties", "#d95f02"),
        (axes[1], fixed, "Fixed models: violated properties", "#1b9e77"),
    ):
        names = [SHORT.get(r["model"], r["model"]) for r in data]
        vals = [int(r["failed_expected"]) for r in data]
        y = range(len(data))
        bars = ax.barh(list(y), vals, color=color, alpha=0.85, height=0.62)
        ax.set_yticks(list(y))
        ax.set_yticklabels(names)
        ax.invert_yaxis()
        ax.set_xlim(0, 5)
        ax.set_title(title)
        ax.set_xlabel("number of violated queries")
        ax.grid(axis="x", linestyle=":", alpha=0.6)
        ax.set_axisbelow(True)
        for bar, v in zip(bars, vals):
            ax.text(
                bar.get_width() + 0.08,
                bar.get_y() + bar.get_height() / 2,
                str(v),
                va="center",
                fontsize=9,
            )

    axes[1].text(
        0.98,
        0.03,
        "0 violated; end events reachable (2/2)",
        transform=axes[1].transAxes,
        ha="right",
        va="bottom",
        fontsize=9,
        color="#1b9e77",
    )

    fig.suptitle(
        "ProVerif results: NS public-key protocol (ProVerif 2.05)", fontsize=12
    )
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    fig.savefig(OUT, dpi=160)
    print("written:", OUT)


if __name__ == "__main__":
    main()
