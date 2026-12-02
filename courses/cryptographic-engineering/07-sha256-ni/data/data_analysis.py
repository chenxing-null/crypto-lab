import matplotlib.pyplot as plt
import pandas as pd
import numpy as np
import seaborn as sns

sns.set_theme(style="whitegrid")

data_exp = {
    "Size_Label": ["1KB", "1KB", "1KB", "1KB", "1KB",
                   "1MB", "1MB", "1MB", "1MB", "1MB",
                   "10MB", "10MB", "10MB", "10MB", "10MB",
                   "100MB", "100MB", "100MB", "100MB", "100MB",
                   "1GB", "1GB", "1GB", "1GB", "1GB"],
    "Size_Bytes": [1024] * 5 + [1024**2] * 5 + [10 * 1024**2] * 5 + [100 * 1024**2] * 5 + [1024**3] * 5,
    "Software_Time": [
        0.000052, 0.000056, 0.000077, 0.000059, 0.000056,
        0.005751, 0.005710, 0.006049, 0.005687, 0.005739,
        0.057376, 0.057668, 0.058822, 0.059558, 0.057926,
        0.584774, 0.587537, 0.584595, 0.582553, 0.575797,
        6.068442, 5.955240, 5.980601, 5.967781, 6.072469
    ],
    "Hardware_Time": [
        0.000045, 0.000049, 0.000048, 0.000050, 0.000050,
        0.001297, 0.001370, 0.001307, 0.001350, 0.001315,
        0.013265, 0.012382, 0.012847, 0.012437, 0.012489,
        0.130040, 0.126365, 0.125617, 0.137501, 0.126684,
        1.380715, 1.303690, 1.311634, 1.396082, 1.307353
    ]
}

df_exp = pd.DataFrame(data_exp)

df_avg = df_exp.groupby(["Size_Label", "Size_Bytes"]).mean().reset_index()
df_avg = df_avg.sort_values("Size_Bytes")

df_avg["Software_Throughput"] = (df_avg["Size_Bytes"] / 1024 / 1024) / df_avg["Software_Time"]
df_avg["Hardware_Throughput"] = (df_avg["Size_Bytes"] / 1024 / 1024) / df_avg["Hardware_Time"]

df_avg["Speedup"] = df_avg["Software_Time"] / df_avg["Hardware_Time"]

data_openssl = {
    "Block_Size": [16, 64, 256, 1024, 8192, 16384],
    "Throughput_k": [64922.84, 221555.76, 567635.97, 921305.43, 1120763.05, 1138698.64]
}
df_openssl = pd.DataFrame(data_openssl)
df_openssl["Throughput_MB"] = df_openssl["Throughput_k"] / 1000

fig = plt.figure(figsize=(14, 10))
gs = fig.add_gridspec(2, 2)

color_sw = "#3498db" # Blue
color_hw = "#e74c3c" # Red
color_os = "#2ecc71" # Green

# 图表 1: 计算耗时对比 (对数坐标)
ax1 = fig.add_subplot(gs[0, 0])
x = np.arange(len(df_avg))
width = 0.35

rects1 = ax1.bar(x - width/2, df_avg["Software_Time"], width, label='Software (Standard)', color=color_sw, alpha=0.8)
rects2 = ax1.bar(x + width/2, df_avg["Hardware_Time"], width, label='Hardware (SHA-NI)', color=color_hw, alpha=0.8)

ax1.set_ylabel('Time (Seconds) - Log Scale')
ax1.set_title('Calculation Time Comparison (Lower is Better)')
ax1.set_xticks(x)
ax1.set_xticklabels(df_avg["Size_Label"])
ax1.legend()
ax1.set_yscale('log') # 关键：对数坐标
ax1.grid(True, which="both", ls="--", alpha=0.3)

# 图表 2: 硬件加速比趋势
ax2 = fig.add_subplot(gs[0, 1])
ax2.plot(df_avg["Size_Label"], df_avg["Speedup"], marker='o', linewidth=2, color="#8e44ad", label="Speedup Ratio")

# 添加数值标签
for i, txt in enumerate(df_avg["Speedup"]):
    ax2.annotate(f"{txt:.2f}x", (df_avg["Size_Label"].iloc[i], df_avg["Speedup"].iloc[i]), 
                 textcoords="offset points", xytext=(0,10), ha='center', fontsize=10, weight='bold')

ax2.set_ylabel('Speedup Factor (X times faster)')
ax2.set_title('SHA-NI Acceleration Ratio (Software Time / Hardware Time)')
ax2.set_ylim(0, 6)
ax2.fill_between(df_avg["Size_Label"], df_avg["Speedup"], color="#8e44ad", alpha=0.1)
ax2.grid(True, ls="--", alpha=0.5)

# 图表 3: 吞吐量对比 (MB/s) 包含 OpenSSL 基准
ax3 = fig.add_subplot(gs[1, :])

# 绘制实验数据的吞吐量
ax3.plot(df_avg["Size_Label"], df_avg["Software_Throughput"], marker='s', linestyle='--', color=color_sw, label='Exp: Software Throughput')
ax3.plot(df_avg["Size_Label"], df_avg["Hardware_Throughput"], marker='s', linestyle='-', linewidth=2.5, color=color_hw, label='Exp: SHA-NI Throughput')

# 绘制 OpenSSL 基准 (作为水平参考线，取最大块大小的吞吐量)
openssl_peak = df_openssl["Throughput_MB"].max()
ax3.axhline(y=openssl_peak, color=color_os, linestyle=':', linewidth=2, label=f'OpenSSL Benchmark Peak ({openssl_peak:.0f} MB/s)')

ax3.text(0, openssl_peak + 20, "OpenSSL Peak Performance", color=color_os, fontweight='bold')

for i, val in enumerate(df_avg["Hardware_Throughput"]):
    ax3.annotate(f"{val:.0f} MB/s", (i, val), xytext=(0, 5), textcoords="offset points", ha='center', color=color_hw, fontweight='bold')

ax3.set_ylabel('Throughput (MB/s)')
ax3.set_title('System Throughput Comparison (Higher is Better)')
ax3.legend(loc='center right')
ax3.grid(True, ls="-", alpha=0.3)

plt.tight_layout()
plt.show()