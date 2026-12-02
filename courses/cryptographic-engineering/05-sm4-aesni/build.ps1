# 构建实验五的三个 SM4 程序
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    $sse = @('-maes', '-mssse3')
    $targets = @(
        @{ Out = 'src\sm4_test.exe';       Src = 'src\sm4.cpp' },
        @{ Out = 'src\aesni-sm4_test.exe'; Src = 'src\aesni-sm4.cpp' },
        @{ Out = 'src\finalfinal_test.exe'; Src = 'src\finalfinal.cpp' }
    )
    foreach ($t in $targets) {
        Write-Host ("g++ {0}" -f $t.Src)
        & g++ -O3 -std=c++17 @sse -o $t.Out $t.Src
        if ($LASTEXITCODE -ne 0) { throw "build failed: $($t.Src)" }
    }
    Get-ChildItem src\*.exe | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
