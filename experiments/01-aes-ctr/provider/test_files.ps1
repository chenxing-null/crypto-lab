# 文件级正确性验证：
#   对每个变体，用 ctr_tool.exe 加密文件，与 `openssl enc -aes-128-ctr` 的结果逐字节比对；
#   再用 OpenSSL 解密 provider 产出的密文，确认能还原原文。
#
# 注意：本目录含中文，为避免命令行参数编码问题，统一切到本目录后用相对路径。
param([string]$OpenSSL = 'D:\develop\msys2\ucrt64')

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"
$env:OPENSSL_MODULES = $here

$key = '000102030405060708090a0b0c0d0e0f'
$iv = 'f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'
$sizes = @(1024, 100000, 1048576, 3145735)
$variants = @('AES-128-CTR-SW', 'AES-128-CTR-NI', 'AES-128-CTR-OMP', 'AES-128-CTR-NIOMP')
$fail = 0

Push-Location $here
try {
    New-Item -ItemType Directory -Force -Path 'tmp' | Out-Null

    foreach ($size in $sizes) {
        $pf = "tmp\plain_$size.bin"
        if (-not (Test-Path $pf)) { & openssl rand -out $pf $size }
        & openssl enc -aes-128-ctr -K $key -iv $iv -provider default -in $pf -out "tmp\ref_$size.bin"
        $refHash = (Get-FileHash "tmp\ref_$size.bin" -Algorithm MD5).Hash

        foreach ($alg in $variants) {
            & .\ctr_tool.exe $alg $pf "tmp\out.bin" $key $iv | Out-Null
            if ($LASTEXITCODE -ne 0) {
                Write-Host ("[FAIL] {0} size={1} 加密调用失败" -f $alg, $size)
                $fail++; continue
            }
            if ((Get-FileHash 'tmp\out.bin' -Algorithm MD5).Hash -ne $refHash) {
                Write-Host ("[FAIL] {0} size={1} 密文与 OpenSSL 不一致" -f $alg, $size)
                $fail++; continue
            }
            & openssl enc -d -aes-128-ctr -K $key -iv $iv -provider default -in 'tmp\out.bin' -out 'tmp\dec.bin'
            if ((Get-FileHash 'tmp\dec.bin' -Algorithm MD5).Hash -ne (Get-FileHash $pf -Algorithm MD5).Hash) {
                Write-Host ("[FAIL] {0} size={1} 解密未能还原" -f $alg, $size)
                $fail++; continue
            }
            Write-Host ("[ OK ] {0,-18} size={1,-8} 与 OpenSSL 密文一致，且可正确解密" -f $alg, $size)
        }
    }
}
finally {
    Pop-Location
}

Write-Host ''
if ($fail -eq 0) {
    Write-Host '文件级验证：全部通过'
    exit 0
} else {
    Write-Host ("文件级验证：失败 {0} 项" -f $fail)
    exit 1
}
