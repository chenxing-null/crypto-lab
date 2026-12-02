# 构建实验四的 CPU provider 与测试工具
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    $inc = @("-I$OpenSSL\include", "-I../src/cpu")
    $lnk = @("-L$OpenSSL\lib", "-lcrypto")

    & g++ -O3 -std=c++14 -shared -o aes_cpu_prov.dll prov_cpu.cpp @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: prov_cpu.cpp' }
    & g++ -O3 -std=c++14 -shared -o aes_tcpu_prov.dll prov_tcpu.cpp @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: prov_tcpu.cpp' }

    & gcc -O2 -o selftest.exe selftest.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: selftest.c' }
    & gcc -O2 -o aes_tool.exe aes_tool.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: aes_tool.c' }
    & gcc -O2 -o bench_cpu.exe bench_cpu.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: bench_cpu.c' }

    Get-ChildItem *.dll | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
