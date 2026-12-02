#!/bin/bash
# generate_certs.sh

echo "--- Generating PKI for Secure Chat ---"

# 1. 生成根 CA (信任锚点)
# 任何人只要信任这个 CA，就能信任持有该 CA 签发证书的 Alice 和 Bob
openssl genrsa -out ca-key.pem 2048
openssl req -new -x509 -days 3650 -key ca-key.pem -out ca-cert.pem \
    -subj "/C=CN/ST=Beijing/L=Beijing/O=SecureChat Root/CN=Root CA"

# 2. 生成 Alice (Server) 的证书
openssl genrsa -out server-key.pem 2048
openssl req -new -key server-key.pem -out server-req.pem \
    -subj "/C=CN/ST=Beijing/L=Beijing/O=SecureChat Server/CN=localhost"
# 签发 Server 证书 (CA 签名)
openssl x509 -req -days 365 -in server-req.pem -CA ca-cert.pem -CAkey ca-key.pem \
    -CAcreateserial -out server-cert.pem

# 3. 生成 Bob (Client) 的证书
openssl genrsa -out client-key.pem 2048
openssl req -new -key client-key.pem -out client-req.pem \
    -subj "/C=CN/ST=Beijing/L=Beijing/O=SecureChat Client/CN=Bob"
# 签发 Client 证书 (CA 签名)
openssl x509 -req -days 365 -in client-req.pem -CA ca-cert.pem -CAkey ca-key.pem \
    -CAcreateserial -out client-cert.pem

# 清理请求文件
rm -f *.srl *-req.pem

echo "--- Certificate Generation Complete ---"
echo "Root CA: ca-cert.pem"
echo "Server : server-cert.pem / server-key.pem"
echo "Client : client-cert.pem / client-key.pem"