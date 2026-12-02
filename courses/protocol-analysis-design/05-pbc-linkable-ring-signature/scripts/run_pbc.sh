#!/bin/bash
# 在 WSL/Linux 下：编译并运行 PBC 配对演示、可链接环签名、BBS04 群签名
set -u
here=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-/usr/bin/python3.12}
INC=/usr/local/include
LIB=/usr/local/lib

echo "=== PAIRING ==="
gcc "$here/../src/pairing/study.c" -o /tmp/pbc_study -I"$INC" -L"$LIB" -lpbc -lgmp 2>/dev/null || { echo "BUILD_FAIL pairing"; exit 2; }
/tmp/pbc_study

echo "=== LSAG ==="
gcc "$here/../src/ring/lsag.c" -o /tmp/pbc_lsag -I"$INC" -L"$LIB" -lpbc -lgmp -lcrypto 2>/dev/null || { echo "BUILD_FAIL lsag"; exit 2; }
/tmp/pbc_lsag

echo "=== BBS04 ==="
if ! "$PY" -c 'import pypbc' 2>/dev/null; then
    (cd "$here/../src/pypbc" && "$PY" -m pip install . --break-system-packages --quiet) || { echo "PYPBC_INSTALL_FAIL"; exit 2; }
fi
cd "$here/../src/python" && "$PY" group_signature.py
