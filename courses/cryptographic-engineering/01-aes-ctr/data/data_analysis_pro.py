# -*- coding: utf-8 -*-
# @Author  : deepseek & crypto-lab
# @Time    : 2025/10/19 下午12:00
# @File    : data_analysis_pro.py
# @Software: PyCharm

import numpy as np
import matplotlib.pyplot as plt
import pandas as pd
from matplotlib.ticker import ScalarFormatter, FuncFormatter
import seaborn as sns

plt.rcParams['font.sans-serif'] = ['SimHei', 'Arial Unicode MS', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False
sns.set_style("whitegrid")
sns.set_palette("husl")

file_sizes = ['1K', '1MB', '10MB', '100MB', '1GB']
file_size_values = [0.001, 1, 10, 100, 1000]  # MB

configs = [
    'AES', 'O2', 'O3', 'OpenMP', 'O2+OpenMP', 'O3+OpenMP',
    'AESNI', 'AESNI+O2', 'AESNI+O3', 'AESNI+OpenMP', 
    'AESNI+OpenMP+O2', 'AESNI+OpenMP+O3'
]

data = {
    '1K': [0.8989, 0.1246, 0.0356, 1.6683, 1.4624, 1.3817, 0.0012, 0.0000, 0.0000, 1.4875, 1.7897, 1.6551],
    '1MB': [818.9218, 98.4154, 31.6460, 97.7264, 19.6254, 6.3100, 1.3950, 0.3874, 0.1054, 1.7676, 1.3288, 1.4704],
    '10MB': [8300.2340, 977.3190, 292.6100, 771.0404, 133.6880, 45.7040, 12.4192, 3.8684, 1.2792, 3.5940, 2.5180, 2.7906],
    '100MB': [86183.7000, 10195.3900, 3039.3540, 8574.2700, 1329.4280, 373.6774, 123.2954, 36.7198, 13.8354, 17.2960, 9.0344, 7.3720],
    '1GB': [871591.0000, 100343.4000, 29785.5400, 79893.5800, 13229.9500, 3590.5250, 1264.8940, 349.1119, 118.1179, 136.3343, 69.2306, 55.9624]
}

df = pd.DataFrame(data, index=configs)

df = df.replace(0, 1e-6) # 设置 0 为一个很小的值，避免引起对数计算问题

plt.figure(figsize=(14, 8))
basic_configs = ['AES', 'O2', 'O3', 'OpenMP', 'O2+OpenMP', 'O3+OpenMP']
colors = ['#1f77b4', '#ff7f0e', '#2ca02c', '#d62728', '#9467bd', '#8c564b']

for i, config in enumerate(basic_configs):
    plt.plot(file_sizes, df.loc[config], marker='o', linewidth=3, markersize=10, 
             label=config, color=colors[i])

plt.yscale('log')
plt.title('OpenMp Optimization Methods Performance Comparison', 
          fontsize=16, fontweight='bold', pad=20)
plt.xlabel('File Size', fontsize=14)
plt.ylabel('Encryption Time (ms, log scale)', fontsize=14)
plt.legend(bbox_to_anchor=(1.05, 1), loc='upper left', fontsize=12)
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.show()

plt.figure(figsize=(14, 8))
aesni_configs = ['AESNI', 'AESNI+O2', 'AESNI+O3', 'AESNI+OpenMP', 'AESNI+OpenMP+O2', 'AESNI+OpenMP+O3']
colors = ['#e377c2', '#7f7f7f', '#bcbd22', '#17becf', '#9edae5', '#ff9896']

for i, config in enumerate(aesni_configs):
    plt.plot(file_sizes, df.loc[config], marker='s', linewidth=3, markersize=10, 
             label=config, color=colors[i])

plt.yscale('log')
plt.title('AESNI Hardware Acceleration Performance Comparison', 
          fontsize=16, fontweight='bold', pad=20)
plt.xlabel('File Size', fontsize=14)
plt.ylabel('Encryption Time (ms, log scale)', fontsize=14)
plt.legend(bbox_to_anchor=(1.05, 1), loc='upper left', fontsize=12)
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.show()

plt.figure(figsize=(14, 8))
best_configs = ['AES', 'O3', 'O3+OpenMP', 'AESNI+O3', 'AESNI+OpenMP+O3']
colors = ['#1f77b4', '#2ca02c', '#d62728', '#ff7f0e', '#9467bd']
markers = ['o', 's', '^', 'D', 'v']

for i, config in enumerate(best_configs):
    plt.plot(file_sizes, df.loc[config], marker=markers[i], linewidth=3, 
             markersize=12, label=config, color=colors[i])

plt.yscale('log')
plt.title('Key Optimization Configurations Performance Comparison', 
          fontsize=16, fontweight='bold', pad=20)
plt.xlabel('File Size', fontsize=14)
plt.ylabel('Encryption Time (ms, log scale)', fontsize=14)
plt.legend(fontsize=12)
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.show()

plt.figure(figsize=(16, 8))
small_file_data = df['1K']
x_pos = np.arange(len(configs))

colors = plt.cm.viridis(np.linspace(0, 1, len(configs)))
bars = plt.bar(x_pos, small_file_data, color=colors, alpha=0.8, edgecolor='black', linewidth=0.5)

plt.title('1K Small File Encryption Time Detailed Analysis\n(AES-128-CTR)', 
          fontsize=16, fontweight='bold', pad=20)
plt.xlabel('Optimization Configuration', fontsize=14)
plt.ylabel('Encryption Time (ms)', fontsize=14)
plt.xticks(x_pos, configs, rotation=45, ha='right', fontsize=10)
plt.grid(True, alpha=0.3, axis='y')

for bar, value in zip(bars, small_file_data):
    height = bar.get_height()
    plt.text(bar.get_x() + bar.get_width()/2., height + 0.02,
             f'{value:.3f}', ha='center', va='bottom', fontsize=9, rotation=0)

plt.tight_layout()
plt.show()

plt.figure(figsize=(12, 10))

base_performance = df.loc['AES']
speedup_df = base_performance / df

selected_configs = ['O2', 'O3', 'OpenMP', 'O3+OpenMP', 'AESNI', 'AESNI+O3', 'AESNI+OpenMP+O3']
speedup_selected = speedup_df.loc[selected_configs]

im = plt.imshow(speedup_selected.values, cmap='YlOrRd', aspect='auto')
plt.title('Speedup Ratio Heatmap  (Relative to Baseline AES)', 
          fontsize=16, fontweight='bold', pad=20)
plt.xlabel('File Size', fontsize=14)
plt.ylabel('Optimization Configuration', fontsize=14)
plt.xticks(range(len(file_sizes)), file_sizes, fontsize=12)
plt.yticks(range(len(selected_configs)), selected_configs, fontsize=12)

for i in range(len(selected_configs)):
    for j in range(len(file_sizes)):
        plt.text(j, i, f'{speedup_selected.iloc[i, j]:.0f}x',
                ha="center", va="center", color="black", fontsize=11, fontweight='bold')

plt.colorbar(im, label='Speedup Ratio (times)')
plt.tight_layout()
plt.show()

plt.figure(figsize=(16, 8))

comparison_pairs = [
    ('AES', 'OpenMP'),
    ('O2', 'O2+OpenMP'), 
    ('O3', 'O3+OpenMP'),
    ('AESNI', 'AESNI+OpenMP'),
    ('AESNI+O2', 'AESNI+OpenMP+O2'),
    ('AESNI+O3', 'AESNI+OpenMP+O3')
]

x = np.arange(len(comparison_pairs))
width = 0.35

no_openmp_times = [df.loc[pair[0], '1K'] for pair in comparison_pairs]
with_openmp_times = [df.loc[pair[1], '1K'] for pair in comparison_pairs]

bars1 = plt.bar(x - width/2, no_openmp_times, width, label='Without OpenMP', 
                alpha=0.8, color='skyblue', edgecolor='navy')
bars2 = plt.bar(x + width/2, with_openmp_times, width, label='With OpenMP', 
                alpha=0.8, color='lightcoral', edgecolor='darkred')

plt.title('OpenMP Parallelization Overhead Analysis on 1K Small Files', 
          fontsize=16, fontweight='bold', pad=20)
plt.xlabel('Configuration Comparison', fontsize=14)
plt.ylabel('Encryption Time (ms)', fontsize=14)
plt.xticks(x, [f'{pair[0]}\nvs\n{pair[1]}' for pair in comparison_pairs], fontsize=10)
plt.legend(fontsize=12)
plt.grid(True, alpha=0.3, axis='y')

for i, (no_omp, with_omp) in enumerate(zip(no_openmp_times, with_openmp_times)):
    overhead = (with_omp - no_omp) / no_omp * 100
    color = 'red' if overhead > 0 else 'green'
    plt.text(i, max(no_omp, with_omp) + 0.05, f'+{overhead:.0f}%', 
            ha='center', va='bottom', fontsize=11, fontweight='bold', color=color)

plt.tight_layout()
plt.show()

plt.figure(figsize=(14, 8))

file_size_numeric = np.array(file_size_values)
selected_for_linear = ['AES', 'O3', 'AESNI+O3', 'AESNI+OpenMP+O3']
colors = ['#1f77b4', '#2ca02c', '#ff7f0e', '#d62728']
markers = ['o', 's', '^', 'D']

for i, config in enumerate(selected_for_linear):
    times = df.loc[config].values
    plt.loglog(file_size_numeric, times, marker=markers[i], linewidth=3, 
               markersize=12, label=config, color=colors[i])
    coeffs = np.polyfit(np.log10(file_size_numeric[1:]), np.log10(times[1:]), 1)
    slope = coeffs[0]
    
    plt.annotate(f'slope={slope:.3f}', 
                xy=(file_size_numeric[2], times[2]),
                xytext=(10, 10), textcoords='offset points',
                fontsize=10, fontweight='bold',
                bbox=dict(boxstyle="round,pad=0.3", facecolor=colors[i], alpha=0.1))

plt.xlabel('File Size (MB)', fontsize=14)
plt.ylabel('Encryption Time (ms)', fontsize=14)
plt.title('Encryption Time vs File Size Linear Relationship\n(Log-Log Scale)', 
          fontsize=16, fontweight='bold', pad=20)
plt.legend(fontsize=12)
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.show()

plt.figure(figsize=(14, 8))

optimization_levels = {
    'No Optimization': ['AES'],
    'Compiler Optimization': ['O2', 'O3'],
    'Parallel Optimization': ['OpenMP', 'O2+OpenMP', 'O3+OpenMP'],
    'Hardware Acceleration': ['AESNI', 'AESNI+O2', 'AESNI+O3'],
    'Hybrid Optimization': ['AESNI+OpenMP', 'AESNI+OpenMP+O2', 'AESNI+OpenMP+O3']
}

colors = ['#1f77b4', '#ff7f0e', '#2ca02c', '#d62728', '#9467bd']

for i, (level, configs_in_level) in enumerate(optimization_levels.items()):
    avg_times = []
    for size in file_sizes:
        avg_time = df.loc[configs_in_level, size].mean()
        avg_times.append(avg_time)
    
    plt.plot(file_sizes, avg_times, marker='o', linewidth=3, 
             markersize=10, label=level, color=colors[i])

plt.yscale('log')
plt.xlabel('File Size', fontsize=14)
plt.ylabel('Average Encryption Time (ms, log scale)', fontsize=14)
plt.title('Performance Comparison by Optimization Level', 
          fontsize=16, fontweight='bold', pad=20)
plt.legend(fontsize=12)
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.show()