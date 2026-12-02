#!/bin/bash
cd ~/tls08/new
pkill -x alice_new 2>/dev/null
pkill -x bob_new 2>/dev/null
sleep 1
rm -rf server_storage/* client_archive/*
mkdir -p client_upload server_storage client_archive
printf 'both-providers tls test\n' > client_upload/t1.txt
export OPENSSL_MODULES=$PWD
nohup ./alice_new > alice.log 2>&1 &
sleep 1
timeout 6 ./bob_new > bob.log 2>&1
sleep 1
pkill -x alice_new 2>/dev/null
pkill -x bob_new 2>/dev/null
echo "=== alice ==="
grep -E "provider|TLS Ready|Saved|Failed" alice.log | head -8
echo "=== bob ==="
grep -E "provider|Handshake|Moved|Failed" bob.log | head -8
echo "=== storage ==="
ls -l server_storage
