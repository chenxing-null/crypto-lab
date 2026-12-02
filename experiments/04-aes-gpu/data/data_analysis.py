# -*- coding: utf-8 -*-
# @Author : AI Assistant
# @Time : 2025/10/15
# @File : aes_performance_analysis_optimized.py
# @Software: PyCharm

import matplotlib.pyplot as plt
import numpy as np

# 修复字体问题
plt.rcParams['font.sans-serif'] = ['DejaVu Sans', 'Arial Unicode MS', 'SimHei']
plt.rcParams['axes.unicode_minus'] = True
plt.rcParams['font.family'] = 'sans-serif'
plt.rcParams['font.size'] = 10  # 设置默认字体大小

# 实验数据 - 从Excel中提取的平均值
data_sizes = ['1KB', '1MB', '10MB', '100MB', '1GB']

# CPU方法
cpu_means = [0.0104, 9.447, 90.4082, 920.1212, 9253.4628]

# T-CPU方法
t_cpu_means = [0.544, 3.2178, 25.0248, 234.5332, 2471.8374]

# GPU方法
gpu1_means = [0.604672, 1.4493376, 10.1670784, 94.8395532, 871.2746]
gpu2_means = [0.6880512, 1.4958656, 10.2911184, 94.3423688, 863.1064]

# T-GPU方法
t_gpu1_means = [0.5916672, 2.3328544, 18.0116544, 174.4371528, 1627.4236]
t_gpu2_means = [0.0579968, 0.1763968, 1.0724736, 10.0142654, 98.9742]

def plot_overall_comparison():
    """图1: 所有方法在不同数据大小下的总体性能对比"""
    fig, ax = plt.subplots(figsize=(14, 8))  # 减小图形尺寸
    
    x = np.arange(len(data_sizes))
    width = 0.15
    
    # 创建条形图
    bars1 = ax.bar(x - width*2, cpu_means, width, label='CPU', 
                   color='#1f77b4', alpha=0.8, edgecolor='black')
    bars2 = ax.bar(x - width, t_cpu_means, width, label='T-CPU', 
                   color='#ff7f0e', alpha=0.8, edgecolor='black')
    bars3 = ax.bar(x, gpu1_means, width, label='GPU-1', 
                   color='#2ca02c', alpha=0.8, edgecolor='black')
    bars4 = ax.bar(x + width, gpu2_means, width, label='GPU-2', 
                   color='#d62728', alpha=0.8, edgecolor='black')
    bars5 = ax.bar(x + width*2, t_gpu2_means, width, label='T-GPU-2', 
                   color='#9467bd', alpha=0.8, edgecolor='black')
    
    ax.set_yscale('log')
    ax.set_xlabel('Data Size', fontsize=12, fontweight='bold', labelpad=10)
    ax.set_ylabel('Time (ms) - Log Scale', fontsize=12, fontweight='bold', labelpad=10)
    ax.set_title('AES-ECB: Performance Comparison', 
                fontsize=14, fontweight='bold', pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(data_sizes, fontsize=10)
    ax.legend(fontsize=10, framealpha=0.9, loc='upper left')
    ax.grid(True, axis='y', alpha=0.3, linestyle='--', linewidth=0.5)
    ax.set_axisbelow(True)
    
    # 只在关键位置添加数值标签，避免拥挤
    for bars in [bars1, bars5]:  # 只显示CPU和最佳GPU方法的数值
        for i, bar in enumerate(bars):
            if i >= 1:  # 跳过1KB数据
                height = bar.get_height()
                if height < 1:
                    label = f'{height:.3f}'
                elif height < 100:
                    label = f'{height:.1f}'
                else:
                    label = f'{height:.0f}'
                ax.text(bar.get_x() + bar.get_width()/2., height * 1.05,
                       label, ha='center', va='bottom', fontsize=8,
                       bbox=dict(boxstyle='round,pad=0.1', facecolor='white', alpha=0.8))
    
    plt.tight_layout()
    plt.show()

def plot_cpu_vs_gpu():
    """图2: CPU与GPU方法对比"""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))  # 减小图形尺寸
    
    # 左图: CPU方法对比
    x = np.arange(len(data_sizes))
    width = 0.35
    
    bars1 = ax1.bar(x - width/2, cpu_means, width, label='CPU-Lookup', 
                   color='#1f77b4', alpha=0.8, edgecolor='black')
    bars2 = ax1.bar(x + width/2, t_cpu_means, width, label='CPU-T-Table', 
                   color='#ff7f0e', alpha=0.8, edgecolor='black')
    
    ax1.set_yscale('log')
    ax1.set_xlabel('Data Size', fontsize=10, fontweight='bold')
    ax1.set_ylabel('Time (ms) - Log Scale', fontsize=10, fontweight='bold')
    ax1.set_title('CPU: Lookup vs T-Table', fontsize=12, fontweight='bold')
    ax1.set_xticks(x)
    ax1.set_xticklabels(data_sizes, fontsize=9)
    ax1.legend(fontsize=9)
    ax1.grid(True, axis='y', alpha=0.3, linestyle='--')
    
    # 添加性能提升标注
    for i, (cpu, t_cpu) in enumerate(zip(cpu_means, t_cpu_means)):
        if i > 0:  # 跳过1KB数据（太小）
            speedup = cpu / t_cpu
            ax1.text(i, max(cpu, t_cpu) * 0.3, f'{speedup:.1f}x', 
                    ha='center', va='center', fontsize=8, fontweight='bold',
                    bbox=dict(boxstyle='round,pad=0.2', facecolor='lightgreen', alpha=0.9))
    
    # 右图: GPU方法对比
    bars3 = ax2.bar(x - width/2, gpu1_means, width, label='GPU-1 (1D Table)', 
                   color='#2ca02c', alpha=0.8, edgecolor='black')
    bars4 = ax2.bar(x + width/2, t_gpu2_means, width, label='T-GPU-2 (2D Grid)', 
                   color='#9467bd', alpha=0.8, edgecolor='black')
    
    ax2.set_yscale('log')
    ax2.set_xlabel('Data Size', fontsize=10, fontweight='bold')
    ax2.set_ylabel('Time (ms) - Log Scale', fontsize=10, fontweight='bold')
    ax2.set_title('GPU: 1D Table vs 2D Grid T-Table', fontsize=12, fontweight='bold')
    ax2.set_xticks(x)
    ax2.set_xticklabels(data_sizes, fontsize=9)
    ax2.legend(fontsize=9)
    ax2.grid(True, axis='y', alpha=0.3, linestyle='--')
    
    # 添加性能提升标注
    for i, (gpu1, t_gpu2) in enumerate(zip(gpu1_means, t_gpu2_means)):
        if i > 0:  # 跳过1KB数据
            speedup = gpu1 / t_gpu2
            ax2.text(i, max(gpu1, t_gpu2) * 0.3, f'{speedup:.1f}x', 
                    ha='center', va='center', fontsize=8, fontweight='bold',
                    bbox=dict(boxstyle='round,pad=0.2', facecolor='lightgreen', alpha=0.9))
    
    plt.tight_layout()
    plt.show()

def plot_1gb_detailed_comparison():
    """图3: 1GB数据下的详细方法对比"""
    fig, ax = plt.subplots(figsize=(12, 7))  # 减小图形尺寸
    
    methods_1gb = ['CPU\nLookup', 'CPU\nT-Table', 'GPU-1\n1D Table', 'GPU-2\n1D Table', 
                  'T-GPU-1\nConst', 'T-GPU-2\nShared']
    times_1gb = [cpu_means[-1], t_cpu_means[-1], gpu1_means[-1], 
                gpu2_means[-1], t_gpu1_means[-1], t_gpu2_means[-1]]
    
    colors = ['#1f77b4', '#ff7f0e', '#2ca02c', '#d62728', '#8c564b', '#9467bd']
    bars = ax.bar(methods_1gb, times_1gb, color=colors, alpha=0.8, 
                  edgecolor='black', linewidth=0.8, width=0.6)
    
    ax.set_yscale('log')
    ax.set_xlabel('Implementation Method', fontsize=11, fontweight='bold', labelpad=10)
    ax.set_ylabel('Time (ms) - Log Scale', fontsize=11, fontweight='bold', labelpad=10)
    ax.set_title('1GB Data: Performance Comparison', 
                fontsize=13, fontweight='bold', pad=15)
    ax.tick_params(axis='x', rotation=45, labelsize=9)
    ax.grid(True, axis='y', alpha=0.3, linestyle='--', linewidth=0.5)
    ax.set_axisbelow(True)
    
    # 添加数值标签
    base_time = times_1gb[0]  # CPU查表法作为基准
    for i, (bar, value, method) in enumerate(zip(bars, times_1gb, methods_1gb)):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width()/2., height * 1.05,
                f'{value:.0f}', ha='center', va='bottom', fontsize=8, fontweight='bold',
                bbox=dict(boxstyle='round,pad=0.1', facecolor='white', alpha=0.8))
        
        # 计算相对于基准的性能提升
        if i > 0:
            speedup = base_time / value
            ax.text(bar.get_x() + bar.get_width()/2., height * 0.3,
                    f'{speedup:.1f}x', ha='center', va='center', 
                    fontsize=7, fontweight='bold',
                    bbox=dict(boxstyle='round,pad=0.2', facecolor='lightyellow', alpha=0.9))
    
    # 添加总结信息
    best_method_idx = times_1gb.index(min(times_1gb))
    best_improvement = base_time / times_1gb[best_method_idx]
    summary_text = f'Best: {methods_1gb[best_method_idx]}\nImprovement: {best_improvement:.1f}x'
    
    ax.text(0.02, 0.98, summary_text, transform=ax.transAxes, fontsize=10,
            fontweight='bold', verticalalignment='top', horizontalalignment='left',
            bbox=dict(boxstyle='round,pad=0.3', facecolor='lightgray', alpha=0.8))
    
    plt.tight_layout()
    plt.show()

def plot_speedup_trends():
    """图4: 性能提升趋势分析"""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))  # 减小图形尺寸
    
    # 左图: CPU T表法性能提升趋势
    cpu_speedup = [cpu_means[i] / t_cpu_means[i] for i in range(len(data_sizes))]
    
    line1 = ax1.plot(data_sizes, cpu_speedup, 's-', linewidth=2, markersize=8, 
                     color='#ff7f0e', markerfacecolor='white', markeredgewidth=2, 
                     markeredgecolor='#ff7f0e')
    
    ax1.set_xlabel('Data Size', fontsize=10, fontweight='bold')
    ax1.set_ylabel('Speedup Ratio', fontsize=10, fontweight='bold')
    ax1.set_title('CPU T-Table Speedup', fontsize=12, fontweight='bold')
    ax1.grid(True, alpha=0.3, linestyle='--')
    ax1.set_facecolor('#f8f9fa')
    
    # 在数据点上添加数值标签
    for i, (size, ratio) in enumerate(zip(data_sizes, cpu_speedup)):
        ax1.annotate(f'{ratio:.1f}x', (i, ratio), textcoords="offset points", 
                     xytext=(0, 8), ha='center', fontsize=8, fontweight='bold',
                     bbox=dict(boxstyle='round,pad=0.2', facecolor='lightblue', alpha=0.8))
    
    # 右图: GPU最佳方法性能提升趋势
    gpu_speedup = [cpu_means[i] / t_gpu2_means[i] for i in range(len(data_sizes))]
    
    line2 = ax2.plot(data_sizes, gpu_speedup, 'o-', linewidth=2, markersize=8, 
                     color='#9467bd', markerfacecolor='white', markeredgewidth=2, 
                     markeredgecolor='#9467bd')
    
    ax2.set_xlabel('Data Size', fontsize=10, fontweight='bold')
    ax2.set_ylabel('Speedup Ratio', fontsize=10, fontweight='bold')
    ax2.set_title('GPU Best Method Speedup', fontsize=12, fontweight='bold')
    ax2.grid(True, alpha=0.3, linestyle='--')
    ax2.set_facecolor('#f8f9fa')
    
    # 在数据点上添加数值标签
    for i, (size, ratio) in enumerate(zip(data_sizes, gpu_speedup)):
        ax2.annotate(f'{ratio:.1f}x', (i, ratio), textcoords="offset points", 
                     xytext=(0, 8), ha='center', fontsize=8, fontweight='bold',
                     bbox=dict(boxstyle='round,pad=0.2', facecolor='lightgreen', alpha=0.8))
    
    # 添加趋势分析
    trend_text1 = f'Avg: {np.mean(cpu_speedup):.1f}x\nMax: {max(cpu_speedup):.1f}x'
    trend_text2 = f'Avg: {np.mean(gpu_speedup):.1f}x\nMax: {max(gpu_speedup):.1f}x'
    
    ax1.text(0.05, 0.95, trend_text1, transform=ax1.transAxes, fontsize=9,
             fontweight='bold', verticalalignment='top', horizontalalignment='left',
             bbox=dict(boxstyle='round,pad=0.3', facecolor='lightyellow', alpha=0.8))
    
    ax2.text(0.05, 0.95, trend_text2, transform=ax2.transAxes, fontsize=9,
             fontweight='bold', verticalalignment='top', horizontalalignment='left',
             bbox=dict(boxstyle='round,pad=0.3', facecolor='lightyellow', alpha=0.8))
    
    plt.tight_layout()
    plt.show()

def plot_gpu_implementations_comparison():
    """图5: GPU不同实现方法详细对比"""
    fig, ax = plt.subplots(figsize=(12, 6))  # 减小图形尺寸
    
    x = np.arange(len(data_sizes))
    width = 0.2
    
    bars1 = ax.bar(x - width*1.5, gpu1_means, width, label='GPU-1\n1D Lookup', 
                   color='#2ca02c', alpha=0.8, edgecolor='black')
    bars2 = ax.bar(x - width*0.5, gpu2_means, width, label='GPU-2\n1D Lookup', 
                   color='#d62728', alpha=0.8, edgecolor='black')
    bars3 = ax.bar(x + width*0.5, t_gpu1_means, width, label='T-GPU-1\nConst', 
                   color='#8c564b', alpha=0.8, edgecolor='black')
    bars4 = ax.bar(x + width*1.5, t_gpu2_means, width, label='T-GPU-2\nShared', 
                   color='#9467bd', alpha=0.8, edgecolor='black')
    
    ax.set_yscale('log')
    ax.set_xlabel('Data Size', fontsize=11, fontweight='bold', labelpad=10)
    ax.set_ylabel('Time (ms) - Log Scale', fontsize=11, fontweight='bold', labelpad=10)
    ax.set_title('GPU Implementation Methods', 
                fontsize=13, fontweight='bold', pad=15)
    ax.set_xticks(x)
    ax.set_xticklabels(data_sizes, fontsize=10)
    ax.legend(fontsize=9, framealpha=0.9)
    ax.grid(True, axis='y', alpha=0.3, linestyle='--', linewidth=0.5)
    ax.set_axisbelow(True)
    
    # 添加最佳方法标注
    for i in range(len(data_sizes)):
        times = [gpu1_means[i], gpu2_means[i], t_gpu1_means[i], t_gpu2_means[i]]
        best_time = min(times)
        
        if i >= 1:  # 从1MB开始标注
            ax.text(i, best_time * 0.5, 'BEST', ha='center', va='center', 
                   fontsize=8, fontweight='bold', color='red',
                   bbox=dict(boxstyle='round,pad=0.2', facecolor='yellow', alpha=0.9))
    
    plt.tight_layout()
    plt.show()

def plot_performance_heatmap():
    """图6: 性能热力图 - 显示所有方法在所有数据大小下的性能"""
    fig, ax = plt.subplots(figsize=(10, 6))  # 减小图形尺寸
    
    # 准备数据
    methods = ['CPU', 'T-CPU', 'GPU-1', 'GPU-2', 'T-GPU-1', 'T-GPU-2']
    all_times = [cpu_means, t_cpu_means, gpu1_means, gpu2_means, t_gpu1_means, t_gpu2_means]
    
    # 创建性能矩阵（取对数以便更好显示）
    performance_matrix = np.log10(np.array(all_times))
    
    im = ax.imshow(performance_matrix, cmap='viridis_r', aspect='auto')
    
    # 设置坐标轴
    ax.set_xticks(np.arange(len(data_sizes)))
    ax.set_yticks(np.arange(len(methods)))
    ax.set_xticklabels(data_sizes, fontsize=9)
    ax.set_yticklabels(methods, fontsize=9)
    
    # 只在关键位置添加数值标签
    for i in range(len(methods)):
        for j in range(len(data_sizes)):
            if j >= 1:  # 跳过1KB列
                time_val = all_times[i][j]
                if time_val < 1:
                    text = f'{time_val:.3f}'
                elif time_val < 100:
                    text = f'{time_val:.1f}'
                else:
                    text = f'{time_val:.0f}'
                ax.text(j, i, text, ha="center", va="center", color="white", 
                       fontweight='bold', fontsize=7)
    
    ax.set_xlabel('Data Size', fontsize=10, fontweight='bold')
    ax.set_ylabel('Method', fontsize=10, fontweight='bold')
    ax.set_title('Performance Heatmap (Log Scale)', 
                fontsize=12, fontweight='bold', pad=15)
    
    # 添加颜色条
    cbar = plt.colorbar(im, ax=ax, shrink=0.8)
    cbar.set_label('Log10(Time in ms)', fontsize=9, fontweight='bold')
    
    plt.tight_layout()
    plt.show()

def print_analysis_summary():
    """打印详细分析报告"""
    print("=" * 70)
    print("AES-ECB PERFORMANCE ANALYSIS REPORT")
    print("=" * 70)
    
    print("\nPERFORMANCE (1GB DATA):")
    print(f"  - CPU Lookup: {cpu_means[-1]:.0f} ms")
    print(f"  - CPU T-Table: {t_cpu_means[-1]:.0f} ms (Improvement: {cpu_means[-1]/t_cpu_means[-1]:.1f}x)")
    print(f"  - GPU Best: {t_gpu2_means[-1]:.0f} ms (Improvement: {cpu_means[-1]/t_gpu2_means[-1]:.1f}x)")
    
    print("\nKEY FINDINGS:")
    print(f"  - T-Table avg improvement: {np.mean([cpu_means[i]/t_cpu_means[i] for i in range(1,5)]):.1f}x")
    print(f"  - GPU vs CPU max improvement: {cpu_means[-1]/t_gpu2_means[-1]:.1f}x")
    print(f"  - Optimal: GPU Shared Memory T-Table")
    
    print("\nRECOMMENDATIONS:")
    print("  - Large data: GPU Shared Memory T-Table")
    print("  - Small data: CPU T-Table")
    print("  - Memory: Constant for read-only, Shared for thread collaboration")
    
    print("\n" + "=" * 70)

# 运行所有图表和分析
if __name__ == "__main__":
    print_analysis_summary()
    
    # 依次显示所有图表
    plot_overall_comparison()
    plot_cpu_vs_gpu()
    plot_1gb_detailed_comparison()
    plot_speedup_trends()
    plot_gpu_implementations_comparison()
    plot_performance_heatmap()