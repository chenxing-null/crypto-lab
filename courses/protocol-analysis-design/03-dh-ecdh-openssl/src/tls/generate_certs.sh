#!/bin/bash
# File: generate_certs.sh

echo "生成TLS证书和密钥..."

# 生成Alice的私钥和证书
echo "生成Alice的证书..."
openssl ecparam -name prime256v1 -genkey -noout -out alice.key
openssl req -new -x509 -sha256 -key alice.key -out alice.crt -days 365 -subj "/CN=Alice" -addext "subjectAltName=DNS:localhost"

# 生成Bob的私钥和证书  
echo "生成Bob的证书..."
openssl ecparam -name prime256v1 -genkey -noout -out bob.key
openssl req -new -x509 -sha256 -key bob.key -out bob.crt -days 365 -subj "/CN=Bob" -addext "subjectAltName=DNS:localhost"

# 创建证书目录
mkdir -p certs
mv alice.key alice.crt bob.key bob.crt certs/

echo "证书生成完成！"
echo "证书保存在: certs/"