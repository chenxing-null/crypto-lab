#!/bin/bash
# 在 WSL/Linux 下编译并运行 Socket 版 RSA 签名 / 验签演示
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../src/socket" || exit 1

g++ -O2 Signer.cpp   -o /tmp/rsa_signer   -lssl -lcrypto 2>/dev/null || { echo "BUILD_FAIL signer"; exit 2; }
g++ -O2 Verifier.cpp -o /tmp/rsa_verifier -lssl -lcrypto 2>/dev/null || { echo "BUILD_FAIL verifier"; exit 2; }

rm -f /tmp/rsa_signer.log /tmp/rsa_verifier.log
( timeout 15 /tmp/rsa_signer > /tmp/rsa_signer.log 2>&1 ) &
sleep 1
timeout 15 /tmp/rsa_verifier > /tmp/rsa_verifier.log 2>&1
wait

echo "=== SIGNER ==="
sed -r 's/\x1b\[[0-9;]*m//g' /tmp/rsa_signer.log
echo "=== VERIFIER ==="
sed -r 's/\x1b\[[0-9;]*m//g' /tmp/rsa_verifier.log
