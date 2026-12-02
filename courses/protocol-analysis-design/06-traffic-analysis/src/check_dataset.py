"""检查合并后的数据集是否符合预期，并打印关键统计量（供 verify.ps1 解析）。"""

import os

import pandas as pd

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
path = os.path.join(BASE, "data", "final_dataset.csv")

df = pd.read_csv(path)
normal = df[df["label"] == 0]
attack = df[df["label"] == 1]

print(f"total={len(df)} normal={len(normal)} attack={len(attack)}")
print(f"attack_zero_payload={bool((attack['tcp.len'] == 0).all())}")
print(f"attack_window_unique={attack['tcp.window_size'].nunique()}")
print(f"median_delta_normal={normal['tcp.time_delta'].median():.6f}")
print(f"median_delta_attack={attack['tcp.time_delta'].median():.6f}")
