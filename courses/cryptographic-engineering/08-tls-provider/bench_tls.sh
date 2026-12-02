#!/bin/bash
here=$(cd "$(dirname "$0")" && pwd)
W=/tmp/tlsbench
rm -rf $W; mkdir -p $W
cp "$here"/alice "$here"/bob "$here"/*.pem "$here"/*.so $W/ 2>/dev/null
cp "$here"/*.pem $W/ 2>/dev/null
cd $W
export OPENSSL_MODULES=$W
head -c 33554432 /dev/urandom > /tmp/big.bin

run() {
  mode="$1"; label="$2"
  pkill -x alice 2>/dev/null; pkill -x bob 2>/dev/null; sleep 0.5
  rm -rf server_storage client_archive client_upload
  mkdir -p server_storage client_archive client_upload
  cp /tmp/big.bin client_upload/big.bin
  if [ "$mode" = "default" ]; then
    NO_CUSTOM=1 nohup ./alice > alice.log 2>&1 &
  else
    nohup ./alice > alice.log 2>&1 &
  fi
  sleep 0.8
  if [ "$mode" = "default" ]; then
    NO_CUSTOM=1 timeout 120 ./bob > bob.log 2>&1
  else
    timeout 120 ./bob > bob.log 2>&1
  fi
  pkill -x alice 2>/dev/null; pkill -x bob 2>/dev/null
  printf '%s: ' "$label"
  grep -E 'THROUGHPUT|handshake=' bob.log | tr '\n' ' '; echo
}

run custom "custom"
run default "openssl"
