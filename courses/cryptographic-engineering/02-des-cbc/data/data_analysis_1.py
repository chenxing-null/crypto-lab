# -*- coding: utf-8 -*-
# @Author  : chatgpt-o5
# @Time    : 2025/10/15 上午10:02
# @File    : data_analysis_1.py.py
# @Software: PyCharm

import matplotlib.pyplot as plt
import numpy as np

plt.rcParams['font.sans-serif'] = ['SimHei', 'Arial Unicode MS', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

# 从实验数据中提取平均值
data_sizes = ['1KB', '1MB', '10MB', '100MB', '1G']

# Table方法在不同数据大小下的平均时间
table_means = [0.3336, 283.4682, 2829.766, 28084.24, 290496]

# T-Table方法在不同数据大小下的平均时间
t_table_means = [0.0382, 16.6922, 155.544, 1541.588, 16266.42]

# 1G数据下的其他方法
t_table_pro_1g = 14795.4
final_1g = 9978.382
openssl_1g = 11376.7292

# ========== 第一张图：所有数据大小的Table vs T-Table对比 ==========
fig1, ax1 = plt.subplots(figsize=(14, 8))

x = np.arange(len(data_sizes))
width = 0.35

bars1 = ax1.bar(x - width/2, table_means, width, label='Table方法', 
                color='#1f77b4', alpha=0.8, edgecolor='black', linewidth=0.8)
bars2 = ax1.bar(x + width/2, t_table_means, width, label='T-Table方法', 
                color='#ff7f0e', alpha=0.8, edgecolor='black', linewidth=0.8)

ax1.set_yscale('log')
ax1.set_xlabel('数据大小', fontsize=13, fontweight='bold', labelpad=15)
ax1.set_ylabel('CPU时间 (ms) - 对数坐标', fontsize=13, fontweight='bold', labelpad=15)
ax1.set_title('DES-CBC加密: Table vs T-Table 性能对比分析', 
             fontsize=16, fontweight='bold', pad=20)
ax1.set_xticks(x)
ax1.set_xticklabels(data_sizes, fontsize=12)
ax1.legend(fontsize=12, framealpha=0.9, shadow=True)
ax1.grid(True, axis='y', alpha=0.4, linestyle='--', linewidth=0.8)
ax1.set_axisbelow(True)

# 在条形上添加数值标签
for bars in [bars1, bars2]:
    for bar in bars:
        height = bar.get_height()
        if height < 1:
            label = f'{height:.3f}'
        elif height < 1000:
            label = f'{height:.1f}'
        else:
            label = f'{height:.0f}'
        ax1.text(bar.get_x() + bar.get_width()/2., height * 1.05,
                label, ha='center', va='bottom', fontsize=10, fontweight='bold',
                bbox=dict(boxstyle='round,pad=0.2', facecolor='white', alpha=0.8))

# 添加性能提升倍数标注
for i, (table_time, ttable_time) in enumerate(zip(table_means, t_table_means)):
    speedup = table_time / ttable_time
    ax1.text(i, max(table_time, ttable_time) * 0.5, f'{speedup:.1f}x', 
             ha='center', va='center', fontsize=11, fontweight='bold',
             bbox=dict(boxstyle='round,pad=0.3', facecolor='lightgreen', alpha=0.9))

plt.tight_layout()
plt.show()

# ========== 第二张图：1G数据下的详细方法对比 ==========
fig2, ax2 = plt.subplots(figsize=(12, 9))  # 增加高度以容纳标题和总结

methods_1g = ['Table', 'T-Table', 'T-Table-pro', 'Final', 'OpenSSL']
times_1g = [table_means[-1], t_table_means[-1], t_table_pro_1g, final_1g, openssl_1g]

colors_1g = ['#1f77b4', '#ff7f0e', '#2ca02c', '#d62728', '#9467bd']
bars_1g = ax2.bar(methods_1g, times_1g, color=colors_1g, alpha=0.8, 
                  edgecolor='black', linewidth=0.8, width=0.7)

ax2.set_yscale('log')
ax2.set_xlabel('加密方法', fontsize=13, fontweight='bold', labelpad=15)
ax2.set_ylabel('CPU时间 (ms) - 对数坐标', fontsize=13, fontweight='bold', labelpad=15)
ax2.set_title('1G数据: DES-CBC不同加密方法性能对比', 
             fontsize=16, fontweight='bold', pad=20)
ax2.tick_params(axis='x', rotation=45, labelsize=12)
ax2.grid(True, axis='y', alpha=0.4, linestyle='--', linewidth=0.8)
ax2.set_axisbelow(True)

# 在条形上添加数值标签
base_time = times_1g[0]  # Table方法的时间
for i, (bar, value, method) in enumerate(zip(bars_1g, times_1g, methods_1g)):
    height = bar.get_height()
    ax2.text(bar.get_x() + bar.get_width()/2., height * 1.05,
             f'{value:.0f}', ha='center', va='bottom', fontsize=11, fontweight='bold',
             bbox=dict(boxstyle='round,pad=0.2', facecolor='white', alpha=0.8))
    
    # 计算相对于Table方法的性能提升
    if i > 0:
        speedup = base_time / value
        # 调整性能提升标签的位置，避免重叠
        ax2.text(bar.get_x() + bar.get_width()/2., height * 0.3,
                 f'{speedup:.1f}x', ha='center', va='center', 
                 fontsize=10, fontweight='bold',
                 bbox=dict(boxstyle='round,pad=0.3', facecolor='lightyellow', alpha=0.9))

# 添加图例说明性能提升
from matplotlib.patches import Patch
legend_elements = [
    Patch(facecolor='#1f77b4', alpha=0.8, label='Table (基准)'),
    Patch(facecolor='#ff7f0e', alpha=0.8, label='T-Table'),
    Patch(facecolor='#2ca02c', alpha=0.8, label='T-Table-pro'),
    Patch(facecolor='#d62728', alpha=0.8, label='Final (最优)'),
    Patch(facecolor='#9467bd', alpha=0.8, label='OpenSSL')
]
# 将图例放在右上角
ax2.legend(handles=legend_elements, loc='upper right', fontsize=11,
          framealpha=0.9, shadow=True)

# 添加总结信息 - 放在标题正下方，左对齐
best_method_idx = times_1g.index(min(times_1g))
best_improvement = base_time / times_1g[best_method_idx]
summary_text = f'性能总结 (1G数据):\n• 最优方法: {methods_1g[best_method_idx]}\n• 相比Table提升: {best_improvement:.1f}倍\n• 相比OpenSSL快: {openssl_1g/times_1g[best_method_idx]:.1f}倍\n• T-Table-pro相比T-Table: {t_table_means[-1]/t_table_pro_1g:.1f}倍'

# 将文本框放在标题正下方，左对齐显示
ax2.text(0.5, 0.95, summary_text, transform=ax2.transAxes, fontsize=11,
         fontweight='bold', verticalalignment='top', horizontalalignment='left',
         bbox=dict(boxstyle='round,pad=0.5', facecolor='lightgray', alpha=0.8))

plt.tight_layout()
plt.show()

# ========== 第三张图：性能提升趋势分析 ==========
fig3, ax3 = plt.subplots(figsize=(10, 7))

# 计算性能提升倍数
speedup_ratios = [table_means[i] / t_table_means[i] for i in range(len(data_sizes))]

# 创建趋势线
line = ax3.plot(data_sizes, speedup_ratios, 'o-', linewidth=3, markersize=10, 
         color='#e377c2', markerfacecolor='white', markeredgewidth=2, 
         markeredgecolor='#e377c2')

ax3.set_xlabel('数据大小', fontsize=12, fontweight='bold')
ax3.set_ylabel('性能提升倍数 (Table/T-Table)', fontsize=12, fontweight='bold')
ax3.set_title('T-Table方法性能提升趋势分析', fontsize=14, fontweight='bold')
ax3.grid(True, alpha=0.4, linestyle='--')
ax3.set_facecolor('#f8f9fa')

# 在数据点上添加数值标签 - 调整位置避免重叠
for i, (size, ratio) in enumerate(zip(data_sizes, speedup_ratios)):
    # 根据数据点位置调整标签位置
    if i == 0:  # 第一个点
        xytext = (0, 15)
    elif i == len(speedup_ratios)-1:  # 最后一个点
        xytext = (0, -20)
    else:  # 中间点
        xytext = (0, 12)
        
    ax3.annotate(f'{ratio:.1f}x', (i, ratio), textcoords="offset points", 
                 xytext=xytext, ha='center', fontsize=10, fontweight='bold',
                 bbox=dict(boxstyle='round,pad=0.3', facecolor='lightblue', alpha=0.8))

# 添加趋势分析 - 放在右下角，左对齐
trend_text = f'趋势分析:\n• 小数据(1KB): {speedup_ratios[0]:.1f}倍提升\n• 大数据(1G): {speedup_ratios[-1]:.1f}倍提升\n• 平均提升: {np.mean(speedup_ratios):.1f}倍\n• 数据规模越大，T-Table优势越明显'

# 将文本框放在右下角，左对齐
ax3.text(0.75, 0.05, trend_text, transform=ax3.transAxes, fontsize=10,
         fontweight='bold', verticalalignment='bottom', horizontalalignment='left',
         bbox=dict(boxstyle='round,pad=0.4', facecolor='lightgreen', alpha=0.8))

plt.tight_layout()
plt.show()