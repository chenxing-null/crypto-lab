# 构建实验七：两个 SHA-256 程序 + Provider
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"

Push-Location $here
try {
    & gcc -O3 -o sha256_sw.exe src\sha256\main.c src\sha256\sha256.c
    if ($LASTEXITCODE -ne 0) { throw 'build failed: sha256 sw' }
    & gcc -O3 -msha -mssse3 -o sha256_ni.exe src\shani\main.c src\shani\sha256.c
    if ($LASTEXITCODE -ne 0) { throw 'build failed: sha256 ni' }

    Push-Location provider
    & .\build.ps1
    Pop-Location

    Write-Host 'build finished'
}
finally {
    Pop-Location
}
