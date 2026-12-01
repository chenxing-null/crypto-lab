# 构建实验一 provider（4 个变体 DLL）与两个测试工具
#
# 注意：目录名含中文，直接把绝对路径作为命令行参数传给 g++/ld 会被 ANSI 转换破坏，
#       因此这里先切到本目录，再用相对路径调用（源文件名、输出名均为 ASCII）。
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    $inc = "-I$OpenSSL\include"
    $lnk = @("-L$OpenSSL\lib", "-lcrypto")

    $targets = @(
        @{ Out = 'aesctr_sw.dll';    Src = 'prov_sw.cpp';    Flags = @() },
        @{ Out = 'aesctr_ni.dll';    Src = 'prov_ni.cpp';    Flags = @('-maes', '-mpclmul', '-msse4.1') },
        @{ Out = 'aesctr_omp.dll';   Src = 'prov_omp.cpp';   Flags = @('-fopenmp') },
        @{ Out = 'aesctr_niomp.dll'; Src = 'prov_niomp.cpp'; Flags = @('-maes', '-mpclmul', '-msse4.1', '-fopenmp') }
    )

    foreach ($t in $targets) {
        Write-Host ("g++ {0} -> {1}" -f $t.Src, $t.Out)
        $gargs = @('-O3', '-shared', '-o', $t.Out, $t.Src, $inc) + $lnk + $t.Flags
        & g++ @gargs
        if ($LASTEXITCODE -ne 0) { throw "build failed: $($t.Src)" }
    }

    Write-Host 'gcc selftest.c / ctr_tool.c'
    & gcc -O2 -o selftest.exe selftest.c $inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: selftest.c' }
    & gcc -O2 -o ctr_tool.exe ctr_tool.c $inc @lnk
    if ($LASTEXITCODE -ne 0) { throw 'build failed: ctr_tool.c' }

    Get-ChildItem *.dll | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
