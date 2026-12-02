import matplotlib.pyplot as plt
import numpy as np

plt.rcParams['font.sans-serif'] = ['SimHei', 'Arial Unicode MS', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

labels = [
    # 标准AES组
    'AES', 'O2', 'O3', 'OpenMP', 'O2 + OpenMP', 'O3 + OpenMP',
    # AESNI加速组
    'AESNI', 'AESNI + O2', 'AESNI + O3', 'AESNI + OpenMP', 'AESNI + OpenMP + O2', 'AESNI + OpenMP + O3',
    # OpenSSL组
    'OpenSSL', 'OpenSSL + OpenMP'
]

values = [
    871591.0000, 100343.4000, 29785.5400, 79893.5800, 13229.9500, 3590.5250,  # 标准AES
    1264.8940, 349.1119, 118.1179, 136.3343, 69.2306, 55.9624,                  # AESNI加速
    131.1299, 67.0985                                                          # OpenSSL
]

fig, ax = plt.subplots(figsize=(20, 10))

colors = [
    '#87CEEB', '#4682B4', '#1E90FF', '#0000CD', '#00008B', '#000080',  # 标准AES
    '#FFE4B5', '#FFA500', '#FF8C00', '#FF6347', '#DC143C', '#B22222',  # AESNI加速
    '#98FB98', '#32CD32'                                               # OpenSSL
]

bars = ax.bar(
    labels, values,
    color=colors, alpha=0.8,
    edgecolor='black', linewidth=0.5,
    width=0.6
)

ax.set_yscale('log')

ax.set_title(
    '第一次实验数据 - 1G文本内容AES-CTR加密CPU时间对比(ms)',
    fontsize=18, fontweight='bold', pad=30
)

ax.set_xlabel('加密配置', fontsize=14, fontweight='bold', labelpad=15)
ax.set_ylabel('CPU时间 (ms)', fontsize=14, fontweight='bold', labelpad=20)

plt.setp(
    ax.get_xticklabels(),
    rotation=45, ha='right', rotation_mode='anchor',
    fontsize=11, fontweight='medium'
)

for bar, value in zip(bars, values):
    height = bar.get_height()
    label = f'{value:.1e}' if value > 10000 else f'{value:.1f}'
    ax.text(
        bar.get_x() + bar.get_width()/2., height * 1.05,
        label, ha='center', va='bottom', fontsize=9, fontweight='bold'
    )

ax.grid(True, axis='y', alpha=0.3, linestyle='--', linewidth=0.8)
ax.set_axisbelow(True)

from matplotlib.patches import Patch
legend_elements = [
    Patch(facecolor='#4682B4', alpha=0.8, label='标准AES（6项）'),
    Patch(facecolor='#FF8C00', alpha=0.8, label='AESNI加速（6项）'),
    Patch(facecolor='#32CD32', alpha=0.8, label='OpenSSL（2项）')
]
ax.legend(
    handles=legend_elements,
    loc='upper right',
    fontsize=11,
    framealpha=0.9, shadow=True,
    bbox_to_anchor=(0.98, 0.98),
    handlelength=1.5,
    borderaxespad=0.5
)

best_config_idx = values.index(min(values))
performance_improvement = values[0] / values[best_config_idx]
ax.text(
    0.98, 0.82,
    f'性能提升对比\n基础配置（AES）: {values[0]:.1e} ms\n最优配置（{labels[best_config_idx]}）: {values[best_config_idx]:.1f} ms\n提升倍数: {performance_improvement:.1f}x',
    transform=ax.transAxes,
    fontsize=10.5, fontweight='bold',
    verticalalignment='top', horizontalalignment='right',
    bbox=dict(boxstyle='round,pad=0.35', facecolor='wheat', alpha=0.9),
    wrap=True
)

plt.tight_layout(pad=2.0)

plt.show()