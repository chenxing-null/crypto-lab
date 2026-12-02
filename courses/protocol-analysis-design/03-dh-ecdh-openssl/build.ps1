# 实验三构建脚本（Windows 侧）：编译 C++ 与 Rust 示例
# 用法：
#   .\build.ps1
#   .\build.ps1 -Gpp 'D:\develop\msys2\ucrt64\bin\g++.exe'
param(
    [string]$Gpp = 'g++'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Join-Path $here 'build'
New-Item -ItemType Directory -Force -Path $build | Out-Null

Write-Host ("g++: " + $Gpp)
Push-Location $here
try {
    & $Gpp -O3 'src\cpp\DH.cpp'   -o 'build\DH.exe'   -lssl -lcrypto -Wno-deprecated-declarations
    if ($LASTEXITCODE -ne 0) { throw 'DH.cpp 编译失败' }
    & $Gpp -O3 'src\cpp\ECDH.cpp' -o 'build\ECDH.exe' -lssl -lcrypto -Wno-deprecated-declarations
    if ($LASTEXITCODE -ne 0) { throw 'ECDH.cpp 编译失败' }
}
finally { Pop-Location }
Write-Host '[ OK ] C++ 示例编译完成 -> build\DH.exe, build\ECDH.exe'

Push-Location (Join-Path $here 'src\rust')
try {
    & cargo build --release
    if ($LASTEXITCODE -ne 0) {
        Write-Host '[WARN] Rust 构建失败：首次构建需要联网下载 crates（p256、rand_core 等）'
    }
    else {
        Write-Host '[ OK ] Rust 示例编译完成 -> src\rust\target\release\ecdh.exe'
    }
}
finally {
    Pop-Location
}

Write-Host ''
Write-Host 'Socket / TLS 示例依赖 POSIX 套接字，请在 WSL 或 Linux 下用 scripts\run_socket.sh、scripts\run_tls.sh 构建运行。'
