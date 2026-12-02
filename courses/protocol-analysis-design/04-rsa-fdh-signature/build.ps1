# 实验四构建脚本（Windows 侧）：编译 RSA 签名 C++ 示例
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
    & $Gpp -O2 'src\rsa_sign.cpp' -o 'build\rsa_sign.exe' -lssl -lcrypto -Wno-deprecated-declarations
    if ($LASTEXITCODE -ne 0) { throw 'rsa_sign.cpp 编译失败' }
    Write-Host '[ OK ] C++ 示例编译完成 -> build\rsa_sign.exe'
}
finally { Pop-Location }

Write-Host ''
Write-Host 'Socket 签名/验签使用 POSIX 套接字，请在 WSL 或 Linux 下用 scripts\run_socket.sh 构建运行。'
