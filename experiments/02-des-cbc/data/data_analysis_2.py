# -*- coding: utf-8 -*-
# @Author  : cgatgpt-o5
# @Time    : 2025/10/15 上午13:26
# @File    : data_analysis_2.py
# @Software: PyCharm

import matplotlib.pyplot as plt
import numpy as np

# 设置中文字体和样式
plt.rcParams['font.sans-serif'] = ['SimHei', 'Arial Unicode MS', 'DejaVu Sans']
plt.rcParams['axes.unicode_minus'] = False

# 实验数据
data = {
    'message_times': {
        'message': ['message1', 'message2', 'message3', 'message4', 'message5', 
                   'message6', 'message7', 'message8', 'message9', 'message10'],
        'key_00': [21, 21, 30, 10, 11, 20, 18, 14, 14, 26],
        'key_ff': [32, 27, 18, 14, 11, 13, 24, 13, 14, 26],
        'difference': [11, 6, 12, 4, 0, 7, 6, 1, 0, 0]
    },
    'byte_pattern_times': {
        'pattern': ['/x00', '/x11', '/x22', '/x33', '/x44', '/x55', '/x66', '/x77',
                   '/x88', '/x99', '/xaa', '/xbb', '/xcc', '/xdd', '/xee', '/xff'],
        'time': [30, 27, 49, 44, 32, 42, 27, 33, 27, 32, 43, 27, 43, 38, 30, 41]
    }
}

def plot_key_comparison():
    """图表1: 不同密钥对相同明文的加密时间对比"""
    plt.figure(figsize=(12, 6))
    
    messages = data['message_times']['message']
    key_00 = data['message_times']['key_00']
    key_ff = data['message_times']['key_ff']
    
    x = np.arange(len(messages))
    width = 0.35
    
    bars1 = plt.bar(x - width/2, key_00, width, label='Key=0x00...', alpha=0.8, color='skyblue')
    bars2 = plt.bar(x + width/2, key_ff, width, label='Key=0xFFFF...', alpha=0.8, color='lightcoral')
    
    plt.xlabel('测试消息')
    plt.ylabel('加密时间 (μs)')
    plt.title('DES侧信道分析: 不同密钥对相同明文的加密时间对比')
    plt.xticks(x, [f'M{i+1}' for i in range(len(messages))])
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    # 添加数值标签
    for bar in bars1:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{height}', ha='center', va='bottom', fontsize=9)
    
    for bar in bars2:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{height}', ha='center', va='bottom', fontsize=9)
    
    plt.tight_layout()
    plt.show()

def plot_time_differences():
    """图表2: 密钥差异导致的时间差异"""
    plt.figure(figsize=(12, 6))
    
    messages = data['message_times']['message']
    differences = data['message_times']['difference']
    
    # 根据差异大小设置颜色
    colors = ['red' if diff > 8 else 'orange' if diff > 4 else 'green' for diff in differences]
    
    bars = plt.bar(messages, differences, color=colors, alpha=0.7, edgecolor='black')
    plt.xlabel('测试消息')
    plt.ylabel('时间差异 (μs)')
    plt.title('DES侧信道分析: 不同密钥加密时间差异\n|Key=0x00... - Key=0xFFFF...|')
    plt.xticks(rotation=45)
    plt.grid(True, alpha=0.3)
    
    # 添加数值标签
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{height}μs', ha='center', va='bottom', fontweight='bold')
    
    # 添加阈值线
    plt.axhline(y=5, color='red', linestyle='--', alpha=0.7, label='显著差异阈值 (5μs)')
    plt.legend()
    
    plt.tight_layout()
    plt.show()

def plot_byte_pattern_times():
    """图表3: 不同字节模式的加密时间"""
    plt.figure(figsize=(14, 6))
    
    patterns = data['byte_pattern_times']['pattern']
    times = data['byte_pattern_times']['time']
    
    # 使用颜色渐变表示时间长短
    colors = plt.cm.plasma((np.array(times) - min(times)) / (max(times) - min(times)))
    
    bars = plt.bar(patterns, times, color=colors, alpha=0.8, edgecolor='black')
    plt.xlabel('字节模式')
    plt.ylabel('加密时间 (μs)')
    plt.title('DES侧信道分析: 相同密钥对不同字节模式明文的加密时间\n(Key=0x0123..., IV=0x0123...)')
    plt.xticks(rotation=45)
    plt.grid(True, alpha=0.3)
    
    # 添加数值标签
    for bar in bars:
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{height}', ha='center', va='bottom', fontsize=9)
    
    # 添加平均线
    avg_time = np.mean(times)
    plt.axhline(y=avg_time, color='blue', linestyle='--', alpha=0.7, 
                label=f'平均时间: {avg_time:.1f}μs')
    plt.legend()
    
    plt.tight_layout()
    plt.show()

def plot_sorted_byte_patterns():
    """图表4: 按时间排序的字节模式"""
    plt.figure(figsize=(12, 6))
    
    patterns = data['byte_pattern_times']['pattern']
    times = data['byte_pattern_times']['time']
    
    # 按时间排序
    sorted_indices = np.argsort(times)
    sorted_patterns = [patterns[i] for i in sorted_indices]
    sorted_times = [times[i] for i in sorted_indices]
    
    bars = plt.bar(range(len(sorted_times)), sorted_times, 
                  color=plt.cm.viridis(np.linspace(0, 1, len(sorted_times))),
                  alpha=0.8, edgecolor='black')
    
    plt.xlabel('字节模式 (按加密时间排序)')
    plt.ylabel('加密时间 (μs)')
    plt.title('DES侧信道分析: 字节模式加密时间排序分布')
    plt.xticks(range(len(sorted_times)), sorted_patterns, rotation=45)
    plt.grid(True, alpha=0.3)
    
    # 添加数值标签
    for i, (pattern, time_val) in enumerate(zip(sorted_patterns, sorted_times)):
        plt.text(i, time_val + 1, f'{time_val}', ha='center', va='bottom', fontsize=9)
    
    plt.tight_layout()
    plt.show()

def plot_statistical_analysis():
    """图表5: 统计分析"""
    plt.figure(figsize=(10, 6))
    
    # 准备统计数据
    differences = data['message_times']['difference']
    byte_times = data['byte_pattern_times']['time']
    
    stats_categories = [
        '密钥差异\n平均值', '密钥差异\n最大值', '密钥差异\n标准差',
        '字节时间\n平均值', '字节时间\n范围', '字节时间\n标准差'
    ]
    
    stats_values = [
        np.mean(differences), np.max(differences), np.std(differences),
        np.mean(byte_times), np.max(byte_times) - np.min(byte_times), np.std(byte_times)
    ]
    
    colors = ['lightblue', 'lightcoral', 'lightgreen', 'lightblue', 'lightcoral', 'lightgreen']
    
    bars = plt.bar(stats_categories, stats_values, color=colors, alpha=0.7, edgecolor='black')
    plt.ylabel('数值 (μs)')
    plt.title('DES侧信道计时攻击统计分析')
    plt.grid(True, alpha=0.3)
    
    # 添加数值标签
    for bar, value in zip(bars, stats_values):
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height,
                f'{value:.1f}μs', ha='center', va='bottom', fontweight='bold')
    
    plt.tight_layout()
    plt.show()

def plot_combined_trends():
    """图表6: 组合趋势分析"""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))
    
    # 左图: 密钥时间趋势
    messages = data['message_times']['message']
    key_00 = data['message_times']['key_00']
    key_ff = data['message_times']['key_ff']
    
    x = np.arange(len(messages))
    ax1.plot(x, key_00, 'o-', label='Key=0x00...', linewidth=2, markersize=8, color='blue')
    ax1.plot(x, key_ff, 's-', label='Key=0xFFFF...', linewidth=2, markersize=8, color='red')
    ax1.set_xlabel('测试消息')
    ax1.set_ylabel('加密时间 (μs)')
    ax1.set_title('不同密钥加密时间趋势')
    ax1.set_xticks(x)
    ax1.set_xticklabels([f'M{i+1}' for i in range(len(messages))])
    ax1.legend()
    ax1.grid(True, alpha=0.3)
    
    # 右图: 时间差异分布
    differences = data['message_times']['difference']
    ax2.hist(differences, bins=6, alpha=0.7, color='purple', edgecolor='black')
    ax2.set_xlabel('时间差异 (μs)')
    ax2.set_ylabel('频次')
    ax2.set_title('密钥引起的时间差异分布')
    ax2.axvline(np.mean(differences), color='red', linestyle='--', 
                label=f'平均: {np.mean(differences):.1f}μs')
    ax2.legend()
    ax2.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.show()

def print_detailed_analysis():
    """打印详细分析报告"""
    print("=" * 70)
    print("DES侧信道计时攻击实验 - 详细分析报告")
    print("=" * 70)
    
    differences = data['message_times']['difference']
    byte_times = data['byte_pattern_times']['time']
    
    print("\n🔑 密钥影响分析:")
    print(f"   • 显著差异消息 (>5μs): {sum(1 for d in differences if d > 5)}/10")
    print(f"   • 最大差异: {np.max(differences)}μs (消息3)")
    print(f"   • 零差异消息: {sum(1 for d in differences if d == 0)}/10")
    
    print("\n📊 明文模式分析:")
    fast_patterns = [data['byte_pattern_times']['pattern'][i] for i, t in enumerate(byte_times) if t == min(byte_times)]
    slow_patterns = [data['byte_pattern_times']['pattern'][i] for i, t in enumerate(byte_times) if t == max(byte_times)]
    print(f"   • 最快模式: {', '.join(fast_patterns)} ({min(byte_times)}μs)")
    print(f"   • 最慢模式: {', '.join(slow_patterns)} ({max(byte_times)}μs)")
    print(f"   • 时间波动范围: {max(byte_times) - min(byte_times)}μs")
    
    print("\n🎯 侧信道攻击评估:")
    if np.max(differences) > 10:
        risk_level = "🔴 高风险"
        recommendation = "存在明显的计时侧信道，建议加强防护"
    elif np.max(differences) > 5:
        risk_level = "🟡 中等风险"
        recommendation = "存在可测量的计时差异，需要关注"
    else:
        risk_level = "🟢 低风险"
        recommendation = "计时差异较小，但仍需注意"
    
    print(f"   • 风险等级: {risk_level}")
    print(f"   • 建议措施: {recommendation}")
    print("\n" + "=" * 70)

# 运行所有图表
if __name__ == "__main__":
    print_detailed_analysis()
    
    # 依次显示所有图表
    plot_key_comparison()
    plot_time_differences()
    plot_byte_pattern_times()
    plot_sorted_byte_patterns()
    plot_statistical_analysis()
    plot_combined_trends()