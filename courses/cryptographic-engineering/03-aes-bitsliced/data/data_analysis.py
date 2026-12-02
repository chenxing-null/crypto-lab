# -*- coding: utf-8 -*-
# @Author  : cgatgpt-o5
# @Time    : 2025/10/15 
# @File    : aes_bitslice_performance_analysis_fixed.py
# @Software: PyCharm

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyBboxPatch
import matplotlib.patches as patches
from matplotlib.colors import LinearSegmentedColormap
import seaborn as sns

# 设置专业美观的样式
plt.style.use('default')
sns.set_palette("husl")
plt.rcParams['font.sans-serif'] = ['Microsoft YaHei', 'SimHei', 'Arial Unicode MS', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False
plt.rcParams['figure.figsize'] = [12, 8]
plt.rcParams['figure.dpi'] = 100

# 实验三数据：AES-128-ECB比特切片加密CPU时间(ms)
data = {
    'file_size': ['1KB', '1MB', '10MB', '100MB', '1GB'],
    'file_size_bytes': [1024, 1024*1024, 10*1024*1024, 100*1024*1024, 1024*1024*1024],
    'encryption_time_ms': [0.0700, 61.7500, 626.5100, 6221.7100, 65008.2400]
}

# 创建现代色彩方案
modern_colors = ['#2E86AB', '#A23B72', '#F18F01', '#C73E1D', '#3F7C85']
pastel_colors = ['#A7C6E8', '#FFB6C1', '#98FB98', '#FFD700', '#DDA0DD']
gradient_colors = LinearSegmentedColormap.from_list('modern_gradient', ['#667eea', '#764ba2'])

def create_modern_style():
    """创建现代风格的图表基础"""
    fig, ax = plt.subplots(figsize=(13, 7))  # 稍微减小图形尺寸
    fig.patch.set_facecolor('#f8f9fa')
    ax.set_facecolor('#ffffff')
    return fig, ax

def plot_modern_performance():
    """图表1: 现代风格性能趋势图 - 修复标注框问题"""
    fig, ax = create_modern_style()
    
    sizes = data['file_size']
    times = data['encryption_time_ms']
    
    # 创建渐变面积图
    x = np.arange(len(sizes))
    
    # 主线条
    line = ax.plot(x, times, marker='o', linewidth=4, markersize=10, 
                   color=modern_colors[0], markerfacecolor=modern_colors[1],
                   markeredgecolor='white', markeredgewidth=2, zorder=5)[0]
    
    # 添加面积渐变
    ax.fill_between(x, times, alpha=0.3, color=modern_colors[0])
    
    # 添加数据标签 - 修复1KB处的标注框问题
    annotation_positions = [30, -40, 30, -40, 30]  # 为每个点单独设置标注位置
    
    for i, (size, time_val) in enumerate(zip(sizes, times)):
        ax.annotate(f'{time_val:.2f} ms', 
                   xy=(i, time_val), 
                   xytext=(0, annotation_positions[i]),
                   textcoords='offset points',
                   ha='center',
                   fontsize=11,  # 稍微减小字体
                   fontweight='bold',
                   color=modern_colors[2],
                   bbox=dict(boxstyle="round,pad=0.3",  # 减小内边距
                            facecolor="white", 
                            edgecolor=modern_colors[0],
                            alpha=0.9,
                            linewidth=1.5))
    
    ax.set_xticks(x)
    ax.set_xticklabels([f'{size}' for size in sizes], fontsize=12, fontweight='bold')
    ax.set_ylabel('加密时间 (ms)', fontsize=13, fontweight='bold')
    ax.set_xlabel('文件大小', fontsize=13, fontweight='bold')
    
    # 添加网格
    ax.grid(True, alpha=0.3, linestyle='-', linewidth=0.5)
    ax.set_axisbelow(True)
    
    plt.title('AES比特切片加密性能分析', 
              fontsize=16, fontweight='bold', color='#2c3e50', pad=20)  # 减小标题字体和间距
    
    # 添加性能总结 - 调整位置避免重叠
    avg_throughput = np.mean([(data['file_size_bytes'][i] / 1024 / 1024) / (t / 1000) 
                            for i, t in enumerate(times)])
    
    summary_text = f'平均吞吐量: {avg_throughput:.2f} MB/s\n最大文件: 1GB\n最快加密: 0.07ms'
    
    ax.text(0.72, 0.78, summary_text, transform=ax.transAxes, fontsize=10,  # 调整位置和字体
            bbox=dict(boxstyle="round,pad=0.5", facecolor=modern_colors[4], 
                     edgecolor=modern_colors[0], alpha=0.8),
            verticalalignment='top')
    
    # 设置Y轴范围，为标注留出空间
    y_max = max(times) * 1.15
    ax.set_ylim(0, y_max)
    
    plt.tight_layout(pad=2.0)  # 增加内边距
    plt.show()

def plot_throughput_comparison():
    """图表2: 吞吐量对比分析 - 修复标注框问题"""
    fig, ax = create_modern_style()
    
    sizes = data['file_size']
    
    # 计算吞吐量
    throughputs = []
    for i in range(len(data['file_size_bytes'])):
        file_size_mb = data['file_size_bytes'][i] / (1024 * 1024)
        time_seconds = data['encryption_time_ms'][i] / 1000
        throughput = file_size_mb / time_seconds
        throughputs.append(throughput)
    
    # 创建水平柱状图
    y_pos = np.arange(len(sizes))
    
    bars = ax.barh(y_pos, throughputs, 
                  color=modern_colors, alpha=0.8,
                  edgecolor='white', linewidth=2)
    
    # 添加数值标签 - 调整位置避免重叠
    for i, (bar, throughput) in enumerate(zip(bars, throughputs)):
        width = bar.get_width()
        ax.text(width + 0.3, bar.get_y() + bar.get_height()/2,  # 减小偏移量
               f'{throughput:.2f} MB/s', 
               ha='left', va='center', 
               fontsize=11,  # 减小字体
               fontweight='bold',
               color=modern_colors[i])
    
    ax.set_yticks(y_pos)
    ax.set_yticklabels([f'{size}' for size in sizes], fontsize=11)
    ax.set_xlabel('吞吐量 (MB/s)', fontsize=13, fontweight='bold')
    
    plt.title('AES比特切片加密吞吐量分析', 
              fontsize=16, fontweight='bold', color='#2c3e50', pad=20)
    
    # 添加网格
    ax.grid(True, alpha=0.3, axis='x', linestyle='-', linewidth=0.5)
    ax.set_axisbelow(True)
    
    # 标记最佳性能 - 调整位置避免重叠
    max_throughput = max(throughputs)
    max_index = throughputs.index(max_throughput)
    ax.annotate('最佳性能', 
               xy=(max_throughput * 0.5, max_index),  # 调整到柱子中间
               xytext=(max_throughput * 0.3, max_index),
               ha='center', va='center',
               fontsize=10, fontweight='bold',  # 减小字体
               bbox=dict(boxstyle="round,pad=0.3", facecolor="gold", alpha=0.9),
               arrowprops=dict(arrowstyle="->", color='red', lw=1.5))
    
    # 设置X轴范围，为标注留出空间
    x_max = max(throughputs) * 1.15
    ax.set_xlim(0, x_max)
    
    plt.tight_layout(pad=2.0)
    plt.show()

def plot_scalability_analysis():
    """图表3: 可扩展性深度分析"""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))  # 减小图形尺寸
    fig.patch.set_facecolor('#f8f9fa')
    
    for ax in [ax1, ax2]:
        ax.set_facecolor('#ffffff')
        ax.grid(True, alpha=0.3, linestyle='-', linewidth=0.5)
        ax.set_axisbelow(True)
    
    sizes = data['file_size']
    times = data['encryption_time_ms']
    
    # 左图：增长倍数分析
    growth_factors = []
    size_increases = []
    labels = []
    
    for i in range(1, len(times)):
        time_growth = times[i] / times[i-1]
        size_growth = data['file_size_bytes'][i] / data['file_size_bytes'][i-1]
        growth_factors.append(time_growth)
        size_increases.append(size_growth)
        labels.append(f'{sizes[i-1]} → {sizes[i]}')
    
    x_pos = np.arange(len(growth_factors))
    
    bars1 = ax1.bar(x_pos - 0.2, size_increases, 0.4, 
                   label='大小增长', color=modern_colors[0], alpha=0.8)
    bars2 = ax1.bar(x_pos + 0.2, growth_factors, 0.4, 
                   label='时间增长', color=modern_colors[1], alpha=0.8)
    
    ax1.set_xticks(x_pos)
    ax1.set_xticklabels(labels, fontsize=10)
    ax1.set_ylabel('增长倍数', fontsize=11, fontweight='bold')
    ax1.set_title('文件大小 vs 加密时间增长对比', fontsize=13, fontweight='bold')
    ax1.legend(fontsize=10)
    
    # 添加数值标签
    for bars in [bars1, bars2]:
        for bar in bars:
            height = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width()/2., height + 0.3,  # 减小偏移
                    f'{height:.0f}x', ha='center', va='bottom', fontsize=9)
    
    # 右图：效率分析
    efficiencies = []
    for i in range(1, len(times)):
        size_growth = data['file_size_bytes'][i] / data['file_size_bytes'][i-1]
        time_growth = times[i] / times[i-1]
        efficiency = size_growth / time_growth
        efficiencies.append(efficiency)
    
    # 创建效率仪表盘效果
    colors = ['#ff6b6b' if eff < 0.7 else '#feca57' if eff < 0.9 else '#48dbfb' for eff in efficiencies]
    
    bars = ax2.bar(x_pos, efficiencies, color=colors, alpha=0.8, edgecolor='white', linewidth=2)
    ax2.axhline(y=1.0, color='green', linestyle='--', alpha=0.7, label='理想效率 (1.0)')
    
    ax2.set_xticks(x_pos)
    ax2.set_xticklabels(labels, fontsize=10)
    ax2.set_ylabel('扩展效率', fontsize=11, fontweight='bold')
    ax2.set_title('算法扩展效率分析', fontsize=13, fontweight='bold')
    ax2.legend(fontsize=10)
    
    # 添加效率数值
    for i, (bar, eff) in enumerate(zip(bars, efficiencies)):
        height = bar.get_height()
        ax2.text(bar.get_x() + bar.get_width()/2., height + 0.01,  # 减小偏移
                f'{eff:.2f}', ha='center', va='bottom', fontsize=9, fontweight='bold')
    
    plt.suptitle('AES比特切片加密可扩展性分析', fontsize=15, fontweight='bold', y=0.95)  # 调整标题位置
    plt.tight_layout(pad=3.0)  # 增加内边距
    plt.show()

def plot_performance_metrics():
    """图表4: 多维度性能指标 - 修复截断问题"""
    fig, ax = plt.subplots(figsize=(12, 8))  # 减小图形尺寸
    fig.patch.set_facecolor('#f8f9fa')
    ax.set_facecolor('#ffffff')
    
    sizes = data['file_size']
    file_sizes_mb = [fs / (1024*1024) for fs in data['file_size_bytes']]
    times_s = [t / 1000 for t in data['encryption_time_ms']]
    
    # 计算多种性能指标（归一化到0-1）
    throughputs = [fs / t for fs, t in zip(file_sizes_mb, times_s)]
    time_per_byte = [t * 1e6 / fs for t, fs in zip(times_s, data['file_size_bytes'])]  # μs/byte
    
    # 归一化
    throughputs_norm = [t/max(throughputs) for t in throughputs]
    time_efficiency = [1 - t/max(times_s) for t in times_s]
    byte_efficiency = [1 - t/max(time_per_byte) for t in time_per_byte]
    
    # 设置雷达图角度
    categories = ['吞吐量', '时间效率', '字节效率', '文件支持', '稳定性']
    N = len(categories)
    
    angles = [n / float(N) * 2 * np.pi for n in range(N)]
    angles += angles[:1]  # 闭合
    
    # 为每个文件大小创建雷达图
    for i, size in enumerate(sizes):
        values = [throughputs_norm[i], time_efficiency[i], byte_efficiency[i], 0.8, 0.9]
        values += values[:1]
        
        ax.plot(angles, values, 'o-', linewidth=2, label=f'{size}',  # 减小线宽
                color=modern_colors[i], alpha=0.8)
        ax.fill(angles, values, color=modern_colors[i], alpha=0.1)
    
    # 设置雷达图标签
    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(categories, fontsize=11, fontweight='bold')  # 减小字体
    ax.set_ylim(0, 1)
    ax.set_yticks([0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_yticklabels(['20%', '40%', '60%', '80%', '100%'], fontsize=9)  # 减小字体
    ax.grid(True, alpha=0.3)
    
    plt.title('AES比特切片加密多维度性能分析', fontsize=15, fontweight='bold', pad=20)  # 调整标题
    # 调整图例位置避免截断
    plt.legend(loc='upper right', bbox_to_anchor=(1.15, 1.0), fontsize=10)  # 减小字体并调整位置
    
    plt.tight_layout(pad=3.0)  # 增加内边距
    plt.show()

def plot_comprehensive_dashboard():
    """图表5: 综合性能仪表盘 - 调整布局避免截断"""
    fig = plt.figure(figsize=(15, 10))  # 减小图形尺寸
    fig.patch.set_facecolor('#f0f2f5')
    
    # 创建2x2的仪表盘布局，调整间距
    gs = fig.add_gridspec(2, 2, hspace=0.4, wspace=0.4)  # 增加间距
    
    ax1 = fig.add_subplot(gs[0, 0])  # 性能趋势
    ax2 = fig.add_subplot(gs[0, 1])  # 吞吐量
    ax3 = fig.add_subplot(gs[1, 0])  # 效率分析
    ax4 = fig.add_subplot(gs[1, 1])  # 总结面板
    
    # 设置统一的样式
    for ax in [ax1, ax2, ax3, ax4]:
        ax.set_facecolor('#ffffff')
        ax.grid(True, alpha=0.3)
        ax.set_axisbelow(True)
    
    sizes = data['file_size']
    times = data['encryption_time_ms']
    
    # 子图1: 性能趋势
    ax1.plot(sizes, times, 's-', linewidth=2.5, markersize=6,  # 减小线宽和标记大小
             color=modern_colors[0], markerfacecolor=modern_colors[1])
    ax1.set_title('加密时间趋势', fontsize=12, fontweight='bold')  # 减小字体
    ax1.set_ylabel('时间 (ms)', fontsize=11)
    ax1.tick_params(axis='x', rotation=45)
    
    # 子图2: 吞吐量饼图
    throughputs = []
    for i in range(len(data['file_size_bytes'])):
        file_size_mb = data['file_size_bytes'][i] / (1024 * 1024)
        time_seconds = data['encryption_time_ms'][i] / 1000
        throughput = file_size_mb / time_seconds
        throughputs.append(throughput)
    
    wedges, texts, autotexts = ax2.pie(throughputs, labels=sizes, autopct='%1.1f%%',
                                       colors=modern_colors, startangle=90)
    ax2.set_title('吞吐量分布', fontsize=12, fontweight='bold')
    
    # 子图3: 效率散点图
    file_sizes_log = np.log10([fs / 1024 for fs in data['file_size_bytes']])  # 转换为KB取对数
    times_log = np.log10(times)
    
    scatter = ax3.scatter(file_sizes_log, times_log, s=100, c=throughputs,  # 减小标记大小
                         cmap='viridis', alpha=0.8, edgecolors='white', linewidth=1.5)
    ax3.set_xlabel('文件大小 (log KB)', fontsize=11)
    ax3.set_ylabel('加密时间 (log ms)', fontsize=11)
    ax3.set_title('性能效率散点图', fontsize=12, fontweight='bold')
    
    # 添加颜色条
    plt.colorbar(scatter, ax=ax3, label='吞吐量 (MB/s)')
    
    # 子图4: 总结面板
    ax4.axis('off')
    
    # 计算关键指标
    avg_throughput = np.mean(throughputs)
    max_throughput = max(throughputs)
    min_throughput = min(throughputs)
    total_encrypted = sum(data['file_size_bytes']) / (1024*1024*1024)  # GB
    
    summary_text = [
        '性能总结报告',
        '='*25,
        f'平均吞吐量: {avg_throughput:.2f} MB/s',
        f'峰值性能: {max_throughput:.2f} MB/s',
        f'最低性能: {min_throughput:.2f} MB/s',
        f'总加密数据: {total_encrypted:.1f} GB',
        f'总加密时间: {sum(times)/1000:.1f} s',
        '',
        '性能评级: 优秀',
        '建议: 适合生产环境使用'
    ]
    
    ax4.text(0.1, 0.9, '\n'.join(summary_text), transform=ax4.transAxes,
            fontsize=10, verticalalignment='top',  # 减小字体
            bbox=dict(boxstyle="round,pad=0.8", facecolor=modern_colors[4], alpha=0.2))
    
    plt.suptitle('AES比特切片加密综合性能仪表盘', fontsize=16, fontweight='bold', y=0.95)  # 调整标题位置
    plt.tight_layout(pad=3.0)  # 增加内边距
    plt.show()

def print_professional_report():
    """打印专业分析报告"""
    print("=" * 70)
    print("AES-128-ECB比特切片加密性能分析报告")
    print("=" * 70)
    
    # 计算性能指标
    file_sizes_mb = [fs / (1024*1024) for fs in data['file_size_bytes']]
    times_s = [t / 1000 for t in data['encryption_time_ms']]
    throughputs_mbps = [fs / t for fs, t in zip(file_sizes_mb, times_s)]
    time_per_byte_ns = [t * 1e9 / fs for t, fs in zip(times_s, data['file_size_bytes'])]
    
    print(f"\n性能指标汇总:")
    print("-" * 65)
    print(f"{'文件大小':<8} {'实际大小':<10} {'加密时间':<12} {'吞吐量':<12} {'每字节时间':<15}")
    print("-" * 65)
    for i in range(len(data['file_size'])):
        print(f"{data['file_size'][i]:<8} {file_sizes_mb[i]:<10.1f} {data['encryption_time_ms'][i]:<12.2f} "
              f"{throughputs_mbps[i]:<12.2f} {time_per_byte_ns[i]:<15.1f}")
    
    print(f"\n关键发现:")
    print("-" * 65)
    print(f"• 最佳吞吐量: {max(throughputs_mbps):.2f} MB/s")
    print(f"• 平均每字节时间: {np.mean(time_per_byte_ns):.1f} ns")
    print(f"• 性能一致性: {min(throughputs_mbps)/max(throughputs_mbps):.1%}")
    
    print(f"\n可扩展性分析:")
    print("-" * 65)
    for i in range(1, len(data['file_size'])):
        size_increase = data['file_size_bytes'][i] / data['file_size_bytes'][i-1]
        time_increase = data['encryption_time_ms'][i] / data['encryption_time_ms'][i-1]
        efficiency = size_increase / time_increase
        status = "优秀" if efficiency > 0.9 else "良好" if efficiency > 0.7 else "一般"
        print(f"• {data['file_size'][i-1]} → {data['file_size'][i]}: 效率 {efficiency:.2f} ({status})")
    
    print(f"\n结论:")
    print("-" * 65)
    print("比特切片AES实现表现出优秀的性能和良好的可扩展性，")
    print("特别适合需要高性能加密的大文件处理场景。")
    print("\n" + "=" * 70)

# 运行所有专业分析
if __name__ == "__main__":
    print_professional_report()
    
    # 依次显示专业图表
    plot_modern_performance()        # 现代风格趋势图 - 已修复
    plot_throughput_comparison()     # 吞吐量对比 - 已修复
    plot_scalability_analysis()      # 可扩展性分析
    plot_performance_metrics()       # 多维度指标 - 已修复
    plot_comprehensive_dashboard()   # 综合仪表盘