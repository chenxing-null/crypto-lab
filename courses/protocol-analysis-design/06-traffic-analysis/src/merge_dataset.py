"""把正常流量与攻击流量合并为分析数据集，并打印基本统计量。"""

import os

import pandas as pd

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(BASE, "data")


def main():
    normal = pd.read_csv(os.path.join(DATA, "normal.csv"))
    attack = pd.read_csv(os.path.join(DATA, "attack.csv"))

    normal["label"] = 0
    attack["label"] = 1

    df = pd.concat([normal, attack], ignore_index=True).fillna(0)
    df["payload_ratio"] = df["tcp.len"] / df["frame.len"]
    out = os.path.join(DATA, "final_dataset.csv")
    df.to_csv(out, index=False)

    print(f"正常流量样本数: {len(normal)}")
    print(f"攻击流量样本数: {len(attack)}")
    print(f"[-] 数据整合完成，已保存为 {out}，总样本数: {len(df)}")
    print("\n数据概览（按 label 分组均值）:")
    print(df.groupby("label").mean(numeric_only=True)[["tcp.len", "tcp.window_size", "tcp.time_delta"]])


if __name__ == "__main__":
    main()
