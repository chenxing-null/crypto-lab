# 运行实验二的同构吞吐基准（4 个自研变体 + legacy DES-CBC）
param([double]$Seconds = 2)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:OPENSSL_MODULES = $here
Push-Location $here
try {
    & .\bench_des.exe $Seconds
}
finally {
    Pop-Location
}
