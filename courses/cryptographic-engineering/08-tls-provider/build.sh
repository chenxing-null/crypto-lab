#!/bin/bash
# 构建实验八：自研 Provider + TLS 客户端/服务端 + 测试
set -e
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

FLAGS="-O3 -std=c++17 -maes -msha -mpclmul -mssse3"
LIBS="-lssl -lcrypto -pthread"

g++ $FLAGS -Isrc/optimized -o gcm_test tests/gcm_test.cpp $LIBS
g++ $FLAGS -Isrc/optimized -o sha_mini tests/sha_mini.cpp $LIBS
gcc -O3 -msha -mssse3 -fPIC -shared -o sha_prov.so src/optimized/shani.c -lssl -lcrypto
g++ $FLAGS -o alice src/optimized/alice_new.cpp $LIBS
g++ $FLAGS -o bob   src/optimized/bob_new.cpp   $LIBS

if [ ! -f server-cert.pem ]; then
    bash src/original/generate_certs.sh >/dev/null
fi

echo "build finished: alice bob gcm_test sha_mini"
