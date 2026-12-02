# 运行实验四 CPU provider 的同构吞吐基准
param([double]$Seconds = 2)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:OPENSSL_MODULES = $here
Push-Location $here
try {
    # T-CPU 实现内部会打印进度，这里只保留结果行
    & .\bench_cpu.exe $Seconds 2>&1 |
        Where-Object { $_ -match '^(AES-128-ECB\S*)\s+\d+\s+[\d.]+$' }
}
finally {
    Pop-Location
}
