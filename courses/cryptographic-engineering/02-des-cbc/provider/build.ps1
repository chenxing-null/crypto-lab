# 构建实验二 provider（4 个 DES-CBC 变体 DLL）与测试工具
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    $inc = "-I$OpenSSL\include"
    $lnk = @("-L$OpenSSL\lib", "-lcrypto")

    $targets = @(
        @{ Out = 'des_sw.dll';    Src = 'prov_sw.cpp' },
        @{ Out = 'des_t.dll';     Src = 'prov_t.cpp' },
        @{ Out = 'des_tpro.dll';  Src = 'prov_tpro.cpp' },
        @{ Out = 'des_final.dll'; Src = 'prov_final.cpp' }
    )

    foreach ($t in $targets) {
        Write-Host ("g++ {0} -> {1}" -f $t.Src, $t.Out)
        $gargs = @('-O3', '-shared', '-o', $t.Out, $t.Src, $inc) + $lnk
        & g++ @gargs
        if ($LASTEXITCODE -ne 0) { throw "build failed: $($t.Src)" }
    }

    Write-Host 'gcc selftest.c / des_tool.c'
    & gcc -O2 -o selftest.exe selftest.c $inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: selftest.c' }
    & gcc -O2 -o des_tool.exe des_tool.c $inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: des_tool.c' }
    & gcc -O2 -o bench_des.exe bench_des.c $inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: bench_des.c' }

    # legacy provider 也在系统模块目录；复制过来，使单个 OPENSSL_MODULES 能同时看到两者
    $legacy = Join-Path $OpenSSL 'lib\ossl-modules\legacy.dll'
    if (Test-Path $legacy) {
        Copy-Item $legacy $here -Force
        Write-Host 'copied legacy.dll for local testing'
    }

    Get-ChildItem *.dll | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
