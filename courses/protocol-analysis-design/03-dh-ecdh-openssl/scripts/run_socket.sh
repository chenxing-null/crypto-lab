#!/bin/bash
# 在 WSL/Linux 下编译并运行 Socket 版 ECDH 演示（Alice 服务端 + Bob 客户端）
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../src/socket" || exit 1

g++ -O2 Alice.cpp -o /tmp/ecdh_alice -lssl -lcrypto 2>/dev/null || { echo "BUILD_FAIL alice"; exit 2; }
g++ -O2 Bob.cpp   -o /tmp/ecdh_bob   -lssl -lcrypto 2>/dev/null || { echo "BUILD_FAIL bob"; exit 2; }

rm -f /tmp/ecdh_alice.log /tmp/ecdh_bob.log
( timeout 10 /tmp/ecdh_alice > /tmp/ecdh_alice.log 2>&1 ) &
sleep 1
timeout 10 /tmp/ecdh_bob > /tmp/ecdh_bob.log 2>&1
wait

echo "=== ALICE ==="
sed -r 's/\x1b\[[0-9;]*m//g' /tmp/ecdh_alice.log
echo "=== BOB ==="
sed -r 's/\x1b\[[0-9;]*m//g' /tmp/ecdh_bob.log
