# 构建实验六：优化实现 + Provider + 验证工具
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    Write-Host 'g++ src\rsa_mont.cpp'
    & g++ -O3 -std=c++17 -pthread -o rsa_mont.exe src\rsa_mont.cpp
    if ($LASTEXITCODE -ne 0) { throw 'build failed: rsa_mont.cpp' }

    Push-Location provider
    Write-Host 'g++ prov (modexp_prov.dll)'
    & g++ -O3 -std=c++17 -pthread -shared -o modexp_prov.dll modexp_prov.cpp -I..\src -I"$OpenSSL\include" -L"$OpenSSL\lib" -lcrypto
    if ($LASTEXITCODE -ne 0) { throw 'build failed: modexp_prov.cpp' }
    & gcc -O2 -o modexp_check.exe modexp_check.c -I..\src -I"$OpenSSL\include" -L"$OpenSSL\lib" -lcrypto
    if ($LASTEXITCODE -ne 0) { throw 'build failed: modexp_check.c' }
    Pop-Location

    Write-Host 'gcc bench\openssl_rsa.c'
    & gcc -O2 -o bench\openssl_rsa.exe bench\openssl_rsa.c -I"$OpenSSL\include" -L"$OpenSSL\lib" -lcrypto
    if ($LASTEXITCODE -ne 0) { throw 'build failed: openssl_rsa.c' }

    Get-ChildItem rsa_mont.exe, provider\modexp_prov.dll, provider\modexp_check.exe, bench\openssl_rsa.exe |
        Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
