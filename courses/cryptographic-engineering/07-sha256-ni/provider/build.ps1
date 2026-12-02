# 构建实验七 SHA-256 provider 与测试工具
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    $inc = @("-I$OpenSSL\include", "-I../src/sha256", "-I../src/shani")
    $lnk = @("-L$OpenSSL\lib", "-lcrypto")

    & g++ -O3 -std=c++17 -shared -o sha_sw_prov.dll prov_sw.cpp @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: prov_sw.cpp' }
    & g++ -O3 -std=c++17 -msha -mssse3 -shared -o sha_ni_prov.dll prov_ni.cpp @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: prov_ni.cpp' }

    & gcc -O2 -o selftest.exe selftest.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: selftest.c' }
    & gcc -O2 -o digest_tool.exe digest_tool.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: digest_tool.c' }
    & gcc -O2 -o bench_sha.exe bench_sha.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: bench_sha.c' }

    Get-ChildItem *.dll | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
