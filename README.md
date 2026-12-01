# crypto-lab

《密码工程》课程实验与学习笔记。

> 状态：仓库初始化中，目录结构与内容会随整理逐步补充。

## 计划结构

```
crypto-lab/
├─ experiments/          # 课程实验
│  ├─ 01-aes-ctr/        # AES-128-CTR：OpenMP / AES-NI 优化
│  ├─ 02-des-cbc/        # DES-CBC：T 表法与计时侧信道
│  ├─ 03-aes-bit-sliced/ # AES-ECB：比特切片实现
│  ├─ 04-aes-gpu/        # AES-ECB：CUDA 实现
│  ├─ 05-sm4-aesni/      # SM4：基于 AES-NI 的加速
│  ├─ 06-rsa-montgomery/ # RSA-2048：蒙哥马利算法
│  └─ 07-sha256-shani/   # SHA-256：SHA-NI 加速
├─ notes/                # 课程笔记与阅读记录
└─ tools/                # 通用脚本（构建、测试、画图）
```

## 环境

- Windows 11
- MSYS2 UCRT64：gcc、OpenSSL 3.4.1
- Visual Studio 2022 / CUDA 12.6（部分实验）
- Python 3.12（绘图）

## 说明

本仓库为个人学习记录，代码为课程作业的个人实现，不含课程课件与教材。
