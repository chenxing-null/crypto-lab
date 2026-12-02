# 实验六验证：优化实现自检 + Provider 与 OpenSSL BN 比对
param([string]$OpenSSL = 'D:\develop\msys2\ucrt64')

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    Write-Host '=== 1) rsa_mont: baseline / CRT / CRT+并行 ==='
    & .\rsa_mont.exe
    if ($LASTEXITCODE -ne 0) { throw 'rsa_mont self-check failed' }
}
finally { Pop-Location }

Push-Location (Join-Path $here 'provider')
try {
    Write-Host ''
    Write-Host '=== 2) Provider: 与 OpenSSL BN_mod_exp 比对 ==='
    $env:OPENSSL_MODULES = (Get-Location).Path
    & .\modexp_check.exe
    if ($LASTEXITCODE -ne 0) { throw 'provider check failed' }
}
finally { Pop-Location }

Write-Host ''
Write-Host '验证完成'
