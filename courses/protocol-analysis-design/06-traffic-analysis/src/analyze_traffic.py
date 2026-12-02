"""四视图流量分析：载荷长度、TCP 标志位、到达间隔、窗口大小。

输入  data/final_dataset.csv
输出  docs/images/security_analysis_report.png
"""

import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(BASE, "data")
OUT = os.path.join(BASE, "docs", "images", "security_analysis_report.png")

sns.set(style="whitegrid")
plt.rcParams["axes.unicode_minus"] = False


def main():
    df = pd.read_csv(os.path.join(DATA, "final_dataset.csv"))
    df["kind"] = df["label"].map({0: "normal", 1: "attack"})

    fig, axes = plt.subplots(2, 2, figsize=(15, 10))

    # ① 载荷长度分布
    sns.histplot(data=df, x="tcp.len", hue="kind", bins=40, element="step",
                 stat="count", common_norm=False, ax=axes[0, 0])
    axes[0, 0].set_title("Distribution of TCP Payload Length (Normal vs Attack)")
    axes[0, 0].set_xlabel("TCP Payload Length (Bytes)")
    axes[0, 0].set_ylabel("Packet count (log scale)")
    axes[0, 0].set_yscale("log")

    # ② TCP 标志位统计
    flags = ["tcp.flags.syn", "tcp.flags.ack", "tcp.flags.push", "tcp.flags.reset"]
    flag_data = df.melt(id_vars=["kind"], value_vars=flags, var_name="Flag", value_name="Active")
    flag_data = flag_data[flag_data["Active"] == 1]
    sns.countplot(data=flag_data, x="Flag", hue="kind", ax=axes[0, 1])
    axes[0, 1].set_title("TCP Flags Count Analysis")
    axes[0, 1].tick_params(axis="x", rotation=20)
    axes[0, 1].set_yscale("log")

    # ③ 到达间隔（对数坐标）
    sns.boxplot(data=df, x="kind", y="tcp.time_delta", ax=axes[1, 0])
    axes[1, 0].set_yscale("log")
    axes[1, 0].set_title("Inter-arrival Time Analysis (Log Scale)")
    axes[1, 0].set_xlabel("traffic type")

    # ④ 窗口大小
    sns.violinplot(data=df, x="kind", y="tcp.window_size", ax=axes[1, 1], cut=0)
    axes[1, 1].set_title("TCP Window Size Distribution")
    axes[1, 1].set_xlabel("traffic type")

    fig.tight_layout()
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    fig.savefig(OUT, dpi=150)
    print(f"[-] 图表已生成：{OUT}")


if __name__ == "__main__":
    main()
