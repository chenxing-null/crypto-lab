# 构建实验三的比特切片 AES-128-ECB
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    & g++ -O3 -std=c++17 -o aes_bitsliced.exe src/main.cpp
    if ($LASTEXITCODE -ne 0) { throw 'build failed' }
    Get-Item aes_bitsliced.exe | Select-Object Name, Length
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
