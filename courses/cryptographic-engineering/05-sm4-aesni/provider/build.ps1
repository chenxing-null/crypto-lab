# 构建实验五的 SM4 Provider 与测试工具
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    $inc = @("-I$OpenSSL\include", "-I../src")
    $lnk = @("-L$OpenSSL\lib", "-lcrypto")
    $sse = @('-maes', '-mssse3')

    $targets = @(
        @{ Dll = 'sm4_ref_prov.dll';   Src = 'prov_ref.cpp' },
        @{ Dll = 'sm4_aesni_prov.dll'; Src = 'prov_aesni.cpp' },
        @{ Dll = 'sm4_final_prov.dll'; Src = 'prov_final.cpp' }
    )
    foreach ($t in $targets) {
        Write-Host ("g++ {0} -> {1}" -f $t.Src, $t.Dll)
        & g++ -O3 -std=c++17 @sse -shared -o $t.Dll $t.Src @inc @lnk
        if ($LASTEXITCODE -ne 0) { throw "build failed: $($t.Src)" }
    }

    & gcc -O2 -o selftest.exe selftest.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: selftest.c' }
    & gcc -O2 -o aes_tool.exe aes_tool.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: aes_tool.c' }
    & gcc -O2 -o bench_sm4.exe bench_sm4.c @inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: bench_sm4.c' }

    Get-ChildItem *.dll | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
