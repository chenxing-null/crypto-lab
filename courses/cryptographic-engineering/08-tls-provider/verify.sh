#!/bin/bash
# 验证实验八：GCM 向量、SHA-256 向量、TLS 1.3 端到端（自研 AES-GCM + SHA-256）
set -e
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
fail=0
export OPENSSL_MODULES=$here

echo "=== 1) GCM 正确性/性能 ==="
./gcm_test | tail -6 || fail=1

echo "=== 2) SHA-256 向量 ==="
out=$(./sha_mini | grep "^abc =")
echo "$out"
echo "$out" | grep -q "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || fail=1

echo "=== 3) TLS 1.3 端到端 ==="
pkill -x alice 2>/dev/null || true
pkill -x bob 2>/dev/null || true
sleep 0.5
rm -rf client_upload client_archive server_storage
mkdir -p client_upload client_archive server_storage
printf 'tls-provider end-to-end\n' > client_upload/t1.txt
export OPENSSL_MODULES=$here
nohup ./alice > alice.log 2>&1 &
sleep 1
timeout 8 ./bob > bob.log 2>&1 || true
sleep 0.5
pkill -x alice 2>/dev/null || true
pkill -x bob 2>/dev/null || true

grep -q "AES-128-GCM <- custom_gcm" alice.log || fail=1
grep -q "SHA-256 verified" alice.log || fail=1
cmp -s client_upload/t1.txt server_storage/t1.txt 2>/dev/null || cmp -s client_archive/t1.txt server_storage/t1.txt || fail=1

if [ $fail -eq 0 ]; then
    echo "verification: ALL PASSED"
else
    echo "verification: FAILED"
    exit 1
fi
