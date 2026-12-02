#!/bin/bash
cd ~/tls08/new
export OPENSSL_MODULES=$PWD
head -c 67108864 /dev/urandom > /tmp/big.bin

run() {
  mode="$1"; label="$2"
  pkill -x alice_new 2>/dev/null; pkill -x bob_new 2>/dev/null; sleep 0.5
  rm -rf server_storage client_archive client_upload
  mkdir -p server_storage client_archive client_upload
  cp /tmp/big.bin client_upload/big.bin
  if [ "$mode" = "default" ]; then
    NO_CUSTOM=1 nohup ./alice_new > alice.log 2>&1 &
  else
    nohup ./alice_new > alice.log 2>&1 &
  fi
  sleep 0.8
  if [ "$mode" = "default" ]; then
    NO_CUSTOM=1 timeout 120 ./bob_new > bob.log 2>&1
  else
    timeout 120 ./bob_new > bob.log 2>&1
  fi
  pkill -x alice_new 2>/dev/null; pkill -x bob_new 2>/dev/null
  printf '%s: ' "$label"
  grep -E 'THROUGHPUT|handshake=' bob.log | tr '\n' ' ' ; echo
}

run custom "custom"
run default "openssl"
