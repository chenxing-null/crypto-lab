import pandas as pd
import matplotlib.pyplot as plt
import numpy as np
import os

# ---------------------------------------------------------
# 1. 自动定位与配置
# ---------------------------------------------------------
try:
    script_dir = os.path.dirname(os.path.abspath(__file__))
except NameError:
    script_dir = os.getcwd()

print(f"Working Directory: {script_dir}")

# 定义文件映射
files_info = [
    {'filename': '1KB..csv',   'label': '1KB',   'size_mb': 1/1024},  
    {'filename': '1MB.csv',    'label': '1MB',   'size_mb': 1},
    {'filename': '10MB.csv',   'label': '10MB',  'size_mb': 10},
    {'filename': '100MB.csv',  'label': '100MB', 'size_mb': 100},
    {'filename': '1GB.csv',    'label': '1GB',   'size_mb': 1024},
]

# ---------------------------------------------------------
# 2. 数据读取与计算
# ---------------------------------------------------------
data_summary = []

for item in files_info:
    # 自动查找文件（容错处理：尝试原名，尝试去掉多余的点，尝试加上前缀）
    candidates = [
        item['filename'],
        item['filename'].replace('..', '.'),
        'data.xlsx - ' + item['filename'].replace('..', '.')
    ]
    
    file_path = None
    for cand in candidates:
        path = os.path.join(script_dir, cand)
        if os.path.exists(path):
            file_path = path
            break
            
    if not file_path:
        print(f"Warning: File not found for {item['label']}")
        continue

    try:
        # 使用 gbk 编码读取中文 CSV
        df = pd.read_csv(file_path, header=1, encoding='gbk')
        
        # 清洗数据
        df_runs = df[pd.to_numeric(df['编号'], errors='coerce').notnull()]
        
        if df_runs.empty: continue
            
        ref_times = df_runs['ref'].astype(float)
        aesni_times = df_runs['aesni'].astype(float)
        
        # 计算核心指标
        ref_mean = ref_times.mean()
        ref_std = ref_times.std()
        aesni_mean = aesni_times.mean()
        aesni_std = aesni_times.std()
        
        speedup = ref_mean / aesni_mean
        ref_throughput = item['size_mb'] / (ref_mean / 1000)
        aesni_throughput = item['size_mb'] / (aesni_mean / 1000)
        
        data_summary.append({
            'label': item['label'],
            'ref_mean': ref_mean,
            'ref_std': ref_std,
            'aesni_mean': aesni_mean,
            'aesni_std': aesni_std,
            'speedup': speedup,
            'ref_tpt': ref_throughput,
            'aesni_tpt': aesni_throughput
        })
    except Exception as e:
        print(f"Error reading {item['label']}: {e}")

if not data_summary:
    print("No data loaded.")
    exit()

df_sum = pd.DataFrame(data_summary)
print("\nData Summary:")
print(df_sum[['label', 'speedup', 'ref_tpt', 'aesni_tpt']].round(2))

# ---------------------------------------------------------
# 3. 专业绘图 (English Version)
# ---------------------------------------------------------
# 使用通用字体，避免乱码
plt.rcParams['font.sans-serif'] = ['Arial', 'DejaVu Sans', 'sans-serif']
plt.style.use('seaborn-v0_8-whitegrid')

# 创建画布
fig = plt.figure(figsize=(16, 11))
plt.suptitle('SM4 Algorithm Optimization: Reference vs AES-NI', fontsize=20, weight='bold', y=0.96)

# --- 子图 1: Execution Time (Log Scale) ---
ax1 = plt.subplot(2, 2, 1)
x = np.arange(len(df_sum))
width = 0.35

ax1.bar(x - width/2, df_sum['ref_mean'], width, label='Reference (Ref)', yerr=df_sum['ref_std'], capsize=4, color='#e74c3c', alpha=0.9)
ax1.bar(x + width/2, df_sum['aesni_mean'], width, label='AES-NI Optimized', yerr=df_sum['aesni_std'], capsize=4, color='#2ecc71', alpha=0.9)

ax1.set_ylabel('Execution Time (ms) [Log Scale]', fontsize=12)
ax1.set_title('Average Execution Time', fontsize=14, weight='bold')
ax1.set_xticks(x)
ax1.set_xticklabels(df_sum['label'], fontsize=11)
ax1.set_yscale('log')
ax1.legend(loc='upper left', frameon=True)
ax1.grid(True, which="both", ls="-", alpha=0.2)

# --- 子图 2: Throughput ---
ax2 = plt.subplot(2, 2, 2)
rects1 = ax2.bar(x - width/2, df_sum['ref_tpt'], width, label='Reference', color='#3498db', alpha=0.9)
rects2 = ax2.bar(x + width/2, df_sum['aesni_tpt'], width, label='AES-NI Optimized', color='#9b59b6', alpha=0.9)

ax2.set_ylabel('Throughput (MB/s)', fontsize=12)
ax2.set_title('Encryption Throughput', fontsize=14, weight='bold')
ax2.set_xticks(x)
ax2.set_xticklabels(df_sum['label'], fontsize=11)
ax2.legend(loc='upper left', frameon=True)
ax2.grid(axis='y', alpha=0.3)

# 标注数值
for rect in rects1 + rects2:
    height = rect.get_height()
    ax2.annotate(f'{height:.0f}', (rect.get_x() + rect.get_width()/2, height),
                 xytext=(0, 3), textcoords="offset points", ha='center', fontsize=9)

# --- 子图 3: Speedup Factor ---
ax3 = plt.subplot(2, 1, 2)
ax3.plot(df_sum['label'], df_sum['speedup'], marker='o', linestyle='-', linewidth=3, color='#f39c12', markersize=9, label='Speedup Factor')
ax3.fill_between(df_sum['label'], 0, df_sum['speedup'], color='#f39c12', alpha=0.15)

ax3.set_ylabel('Speedup Factor (Ref Time / AES-NI Time)', fontsize=12)
ax3.set_title('Performance Speedup', fontsize=14, weight='bold')
ax3.set_ylim(0, 3.0) # 这里的上限设为3.0，让图形更好看
ax3.grid(True, alpha=0.5)

# 标注加速比
for i, txt in enumerate(df_sum['speedup']):
    ax3.annotate(f'{txt:.2f}x', (i, txt), xytext=(0, 10), textcoords='offset points', 
                 ha='center', fontsize=14, weight='bold', color='#d35400')

# 保存与显示
plt.tight_layout(rect=[0, 0.03, 1, 0.95])
output_file = os.path.join(script_dir, 'sm4_final_report.png')
plt.savefig(output_file, dpi=300)
print(f"\n✅ Graph saved to: {output_file}")
plt.show()