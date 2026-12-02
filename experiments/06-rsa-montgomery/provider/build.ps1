# 构建实验六的模幂 Provider 与检查程序
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    & g++ -O3 -std=c++17 -pthread -shared -o modexp_prov.dll modexp_prov.cpp -I..\src -I"$OpenSSL\include" -L"$OpenSSL\lib" -lcrypto
    if ($LASTEXITCODE -ne 0) { throw 'build failed: modexp_prov.cpp' }
    & gcc -O2 -o modexp_check.exe modexp_check.c -I..\src -I"$OpenSSL\include" -L"$OpenSSL\lib" -lcrypto
    if ($LASTEXITCODE -ne 0) { throw 'build failed: modexp_check.c' }
    Get-ChildItem *.dll, *.exe | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
