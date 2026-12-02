# 运行实验五 SM4 provider 的同构吞吐基准
param([double]$Seconds = 2)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:OPENSSL_MODULES = $here
Push-Location $here
try {
    & .\bench_sm4.exe $Seconds
}
finally {
    Pop-Location
}
