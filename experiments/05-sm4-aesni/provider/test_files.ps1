# 文件级验证：三个 SM4 provider 与 OpenSSL SM4-ECB 逐字节比对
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
        & openssl enc -sm4-ecb -K $key -provider default -in $pf -out "tmp\ref_$size.bin"
        $refHash = (Get-FileHash "tmp\ref_$size.bin" -Algorithm MD5).Hash
        foreach ($alg in @('SM4-ECB-REF', 'SM4-ECB-AESNI', 'SM4-ECB-FINAL')) {
            & .\aes_tool.exe $alg $pf 'tmp\out.bin' $key | Out-Null
            if ($LASTEXITCODE -ne 0 -or (Get-FileHash 'tmp\out.bin' -Algorithm MD5).Hash -ne $refHash) {
                Write-Host ("[FAIL] {0} size={1}" -f $alg, $size)
                $fail++; continue
            }
            Write-Host ("[ OK ] {0,-16} size={1,-8}" -f $alg, $size)
        }
    }
}
finally { Pop-Location }

Write-Host ''
if ($fail -eq 0) { Write-Host '文件级验证：全部通过'; exit 0 }
else { Write-Host ("文件级验证：失败 {0} 项" -f $fail); exit 1 }
