# 构建实验三 provider（比特切片 AES-128-ECB）与测试工具
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    $inc = @("-I$OpenSSL\include", "-I../src")
    $lnk = @("-L$OpenSSL\lib", "-lcrypto")

    Write-Host 'g++ prov_aes_bit.cpp -> aes_bit.dll'
    & g++ -O3 -std=c++17 -shared -o aes_bit.dll prov_aes_bit.cpp @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: prov_aes_bit.cpp' }

    & gcc -O2 -o selftest.exe selftest.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: selftest.c' }
    & gcc -O2 -o aes_tool.exe aes_tool.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: aes_tool.c' }
    & gcc -O2 -o bench_aes.exe bench_aes.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: bench_aes.c' }

    Get-ChildItem *.dll | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
