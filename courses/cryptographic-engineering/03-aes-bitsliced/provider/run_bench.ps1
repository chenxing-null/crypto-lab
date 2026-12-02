# 运行实验三 provider 的同构吞吐基准（自研比特切片 vs OpenSSL 默认实现）
param([double]$Seconds = 2)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:OPENSSL_MODULES = $here
Push-Location $here
try {
    & .\bench_aes.exe $Seconds
}
finally {
    Pop-Location
}
