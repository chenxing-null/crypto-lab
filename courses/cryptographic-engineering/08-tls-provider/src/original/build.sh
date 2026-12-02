#!/bin/bash
# build.sh

mkdir -p client_upload client_archive server_storage

# echo "Alice"
g++ -std=c++17 -maes -msse4.1 -fopenmp -I/usr/local/openssl-3.5.3/include -o alice Alice.cpp -L/usr/local/openssl-3.5.3/lib64 -lssl -lcrypto -Wl,-rpath,/usr/local/openssl-3.5.3/lib64 -pthread

# echo "Bob"
g++ -std=c++17 -maes -msse4.1 -fopenmp -I/usr/local/openssl-3.5.3/include -o bob Bob.cpp -L/usr/local/openssl-3.5.3/lib64 -lssl -lcrypto -Wl,-rpath,/usr/local/openssl-3.5.3/lib64 -pthread

echo "Build Complete."