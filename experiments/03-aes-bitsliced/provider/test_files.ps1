# 文件级正确性验证（实验三 provider）
param([string]$OpenSSL = 'D:\develop\msys2\ucrt64')

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"
$env:OPENSSL_MODULES = $here

$key = '000102030405060708090a0b0c0d0e0f'
$sizes = @(1024, 100000, 1048576, 3145735)
$fail = 0

Push-Location $here
try {
    New-Item -ItemType Directory -Force -Path 'tmp' | Out-Null

    foreach ($size in $sizes) {
        $pf = "tmp\plain_$size.bin"
        if (-not (Test-Path $pf)) { & openssl rand -out $pf $size }

        & openssl enc -aes-128-ecb -K $key -provider default -in $pf -out "tmp\ref_$size.bin"
        $refHash = (Get-FileHash "tmp\ref_$size.bin" -Algorithm MD5).Hash

        & .\aes_tool.exe AES-128-ECB-BIT $pf 'tmp\out.bin' $key | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Host ("[FAIL] size={0} 加密调用失败" -f $size)
            $fail++; continue
        }
        if ((Get-FileHash 'tmp\out.bin' -Algorithm MD5).Hash -ne $refHash) {
            Write-Host ("[FAIL] size={0} 密文与 OpenSSL 不一致" -f $size)
            $fail++; continue
        }

        & openssl enc -d -aes-128-ecb -K $key -provider default -in 'tmp\out.bin' -out 'tmp\dec.bin'
        if ((Get-FileHash 'tmp\dec.bin' -Algorithm MD5).Hash -ne (Get-FileHash $pf -Algorithm MD5).Hash) {
            Write-Host ("[FAIL] size={0} 解密未能还原" -f $size)
            $fail++; continue
        }
        Write-Host ("[ OK ] size={0,-8} 密文一致，且可正确解密" -f $size)
    }
}
finally {
    Pop-Location
}

Write-Host ''
if ($fail -eq 0) { Write-Host '文件级验证：全部通过'; exit 0 }
else { Write-Host ("文件级验证：失败 {0} 项" -f $fail); exit 1 }
