#!/bin/bash
# 在 WSL/Linux 下：生成自签证书、编译并运行 TLS 1.3 聊天演示
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../src/tls" || exit 1

rm -rf certs
bash generate_certs.sh > /tmp/tls_certs.log 2>&1 || { echo "CERT_FAIL"; exit 2; }

g++ -O2 Alice.cpp -o /tmp/tls_alice -lssl -lcrypto -pthread 2>/dev/null || { echo "BUILD_FAIL alice"; exit 2; }
g++ -O2 Bob.cpp   -o /tmp/tls_bob   -lssl -lcrypto -pthread 2>/dev/null || { echo "BUILD_FAIL bob"; exit 2; }

rm -f /tmp/tls_alice.log /tmp/tls_bob.log
( (printf 'hello from Alice\n'; sleep 1; printf 'second message from Alice\n'; sleep 1) | timeout 8 /tmp/tls_alice > /tmp/tls_alice.log 2>&1 ) &
sleep 1
( printf 'hello from Bob\n'; sleep 1; printf 'quit\n' ) | timeout 8 /tmp/tls_bob > /tmp/tls_bob.log 2>&1
wait

echo "=== ALICE ==="
sed -r 's/\x1b\[[0-9;]*m//g' /tmp/tls_alice.log
echo "=== BOB ==="
sed -r 's/\x1b\[[0-9;]*m//g' /tmp/tls_bob.log
