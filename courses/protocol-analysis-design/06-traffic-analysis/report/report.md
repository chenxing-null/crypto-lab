# 实验六：态势感知流量的密码协议安全性分析

> **简体中文** | [English](report.en.md)
>
> 本实验用 Python 探针采集正常与攻击流量，提取 TCP/IP 特征并做四视图对比，
> 再结合 Nmap 对 TLS 服务的扫描结果分析密码协议配置的安全性。
> 文中运行截图与图表均来自实际运行，过程截图见附录。

## 1. 实验目的

1. 用 Wireshark / Nmap 等工具分析态势感知系统中的密码协议安全性；
2. 用 Python 编写流量探针，提取 `frame / ip / tcp` 特征并落盘为 CSV；
3. 对比正常流量与攻击流量的统计特征，理解 DDoS 的行为模式；
4. 通过 TLS 扫描结果评估协议版本、套件、前向保密等配置风险。

## 2. 实验环境

- 操作系统：Windows 11 + WSL Ubuntu 24.04
- 抓包：`scapy`（WSL，`/usr/bin/python3.12`），环回接口 `loopback0` / `lo`
- 分析：Windows Python 3.12（`pandas`、`matplotlib`、`seaborn`）
- 扫描：`nmap` + `ssl-enum-ciphers` 脚本、`openssl s_client`
- 脚本：Bash（`scripts/capture.sh`）、PowerShell（`verify.ps1`）

## 3. 数据与方法

### 3.1 流量探针

`src/capture_traffic.py` 做两件事：

1. **正常流量**：启动一个本地 HTTP 服务，用 40 次请求产生 Web 访问流量，
   抓包线程记录每个报文的 `frame.len`、`ip.*`、`tcp.*` 字段；
2. **攻击流量**：用原始套接字循环发送手工构造的 SYN 报文（固定源端口、固定窗口 8192），
   模拟参数硬编码的泛洪工具，抓包并写入 `data/attack.csv`。

字段与课程实验一致（`frame.encap_type`、`ip.ttl`、`tcp.flags.*`、`tcp.window_size`、
`tcp.time_delta`、`label` 等），`tcp.time_delta` 按五元组分别计算。

### 3.2 合并与打标

`src/merge_dataset.py` 把两份 CSV 合并：正常流量 `label=0`，攻击流量 `label=1`，
补上 `payload_ratio = tcp.len / frame.len`，输出 `data/final_dataset.csv`。

### 3.3 四视图分析

`src/analyze_traffic.py` 读取合并后的数据，画四张图：

1. TCP 载荷长度分布（正常 vs 攻击）；
2. TCP 标志位计数（SYN / ACK / PUSH / RESET）；
3. 到达时间间隔（对数坐标）；
4. TCP 窗口大小分布。

![分析流程](../docs/images/traffic-pipeline.png)

![采集到分析的运行过程](../docs/images/runs/run-01-pipeline.png)

## 4. 原始数据分析（课程下发的攻击数据集）

课程下发的 `dataset_attack.csv` 规模在七十万条量级，配合自采的 50 条正常流量，
得到如下结论（原始截图见附录 图 3、图 4）：

| 观察 | 结论 |
|---|---|
| 攻击流量载荷长度集中在 0 字节 | 只发头部、不发数据，典型泛洪特征 |
| ACK 标志位占比接近 60 万 | ACK Flood：伪造 ACK 消耗服务器连接表/CPU |
| 到达间隔被压缩在毫秒级以下 | 自动化脚本/僵尸网络的高并发节奏 |
| 窗口大小集中为少数固定值 | 攻击工具硬编码窗口，不遵循滑动窗口协商 |

正常样本只有 50 条，被攻击流量的数量级淹没，图中蓝色几乎不可见——这也是原报告
“颜色没有区分开”的直接原因：样本比例失衡，而不是绘图参数错误。

## 5. 本地复现

由于课程数据集没有随报告下发，本仓库用 `capture_traffic.py` 在本机复现了同一套流程：
正常 Web 流量 1092 个报文，SYN 泛洪 15613 个报文，合并后共 16705 条样本。

![四视图分析](../docs/images/security_analysis_report.png)

本机复现的统计结果：

| 指标 | 正常流量 | 攻击流量 |
|---|---|---|
| 样本数 | 1092 | 15613 |
| `tcp.len` 均值 | 601.4 | 0.0 |
| 0 载荷报文占比 | 70.5% | 100% |
| SYN 占比 | 14.7% | 100% |
| 窗口大小取值个数 | 7 | 1（固定 8192） |
| `tcp.time_delta` 中位数 | 100 µs | 3 µs |

四个视图与原始数据的结论一致：攻击流量是**零载荷、单一标志位、固定窗口、微秒级间隔**
的机器流量；正常流量则有数据包、ACK/PUSH 混合、窗口随拥塞变化、间隔更接近人的操作节奏。

与原始数据的差异也要说明：原始数据集以 ACK Flood 为主，本机复现的是 SYN 泛洪，
所以标志位图上“最高的是 SYN 而不是 ACK”。方法一致，结论随攻击类型而变，
这正是流量分析要看多个维度而不是单一特征的原因。

## 6. 密码协议扫描与配置分析

### 6.1 本地 TLS 服务

用 Nmap 扫本机时，80/443/8080/8443 全部为 `closed`（本地没有监听服务），
打开实验三的 TLS 服务后 8443 变为 `open`，但被识别为 `tcpwrapped`：端口开放，
常规探测被访问控制“包裹”，拿不到服务指纹。改用 `openssl s_client` 才看到完整握手参数：

```text
协议版本: TLSv1.3
密码套件: TLS_AES_128_GCM_SHA256
密钥交换: X25519MLKEM768（X25519 + ML-KEM 混合）
证书: 2048 位 RSA 自签名
```

由于证书目录没有随程序准备，握手在证书校验阶段失败；但 ClientHello/ServerHello
已经足以判断：协议版本、套件与混合密钥交换都是较新的选择。

### 6.2 百度 HTTPS 扫描

对 `www.baidu.com` 使用 `nmap --script ssl-enum-ciphers`，总体评级为 **C**（最低档）：

- **协议**：仍支持 SSLv3、TLSv1.0、TLSv1.1；
- **套件**：包含 RC4、CBC 模式套件，以及大量 `TLS_RSA_*`（无前向保密）；
- **优先级**：`cipher preference: server`，但没有把支持 FS 的 ECDHE 套件排在前面，
  存在降级到 RSA 套件的空间；
- **TLS 1.3**：未启用。

如果服务器的 RSA 私钥未来泄露，所有历史 `TLS_RSA_*` 会话都可被解密；
在“先存后解”的量子威胁下，这类配置的风险会随时间放大。改进方向是启用 TLS 1.3、
优先 ECDHE + AEAD 套件，并逐步引入 ML-KEM 等后量子密钥交换。

## 7. 结论

- 流量分析的有效性来自**多维特征**：单看包长或单看标志位都可能误判，四个维度合起来才像“指纹”；
- 正常与攻击流量的差异是统计性的，不是某个字段的绝对取值，因此需要分布图而不是单点阈值；
- 协议扫描要区分“端口开放”与“服务可识别”：`tcpwrapped` 说明有访问控制，但不等于安全；
- 大型站点仍可能保留过时协议与弱套件，协议版本、套件优先级、前向保密需要逐项核对。

## 附录：实验过程截图

实验过程中的截图（图 1–图 9）。

![过程截图 1](../docs/images/original/fig01.png)

![过程截图 2](../docs/images/original/fig02.png)

![过程截图 3](../docs/images/original/fig03.png)

![过程截图 4](../docs/images/original/fig04.png)

![过程截图 5](../docs/images/original/fig05.png)

![过程截图 6](../docs/images/original/fig06.png)

![过程截图 7](../docs/images/original/fig07.png)

![过程截图 8](../docs/images/original/fig08.png)

![过程截图 9](../docs/images/original/fig09.jpg)
