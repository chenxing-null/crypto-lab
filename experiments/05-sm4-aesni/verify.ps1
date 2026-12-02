# 实验五程序级验证：三个独立程序分别加密，与 openssl enc -sm4-ecb 比对
param(
    [int[]]$Sizes = @(1024, 100000, 1048576, 3145728),
    [string]$OpenSSL = 'D:\develop\msys2\ucrt64'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"
$fixedKey = 'a51d2a772b993cd67f7eb019a376f299'
$fail = 0

function Test-One([string]$exe, [string]$dir, [int]$size) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $plain = Join-Path $dir 'in.bin'
    if (-not (Test-Path $plain)) { & openssl rand -out $plain $size }
    Push-Location $dir
    "in.bin" | & $exe 2>&1 | Out-Null
    Pop-Location

    if ((Split-Path $exe -Leaf) -eq 'sm4_test.exe') {
        # 基线：无填充，密钥保存在 key_iv 文件中
        $kv = [System.IO.File]::ReadAllBytes((Join-Path $dir 'key_iv_sm4_ref.bin'))
        $key = (($kv[0..15]) | ForEach-Object { $_.ToString('x2') }) -join ''
        $cipher = Join-Path $dir 'ciphertext_sm4_ref.bin'
        Push-Location $dir
        & openssl enc -sm4-ecb -K $key -nopad -in in.bin -out ref.bin
        Pop-Location
    }
    else {
        # AES-NI / final：固定密钥 + PKCS#7
        $key = $fixedKey
        $cipher = Join-Path $dir 'in.bin.enc.opt'
        Push-Location $dir
        & openssl enc -sm4-ecb -K $key -in in.bin -out ref.bin
        Pop-Location
    }

    if (-not (Test-Path $cipher)) { return $false }
    return (Get-FileHash $cipher -Algorithm MD5).Hash -eq (Get-FileHash (Join-Path $dir 'ref.bin') -Algorithm MD5).Hash
}

$variants = @(
    @{ Name = 'SM4-REF';   Exe = 'src\sm4_test.exe';       Dir = 'tmp\ref' },
    @{ Name = 'SM4-AESNI'; Exe = 'src\aesni-sm4_test.exe'; Dir = 'tmp\aesni' },
    @{ Name = 'SM4-FINAL'; Exe = 'src\finalfinal_test.exe'; Dir = 'tmp\final' }
)

Push-Location $here
try {
    foreach ($size in $Sizes) {
        foreach ($v in $variants) {
            $ok = Test-One (Join-Path $here $v.Exe) (Join-Path $here $v.Dir) $size
            if ($ok) { Write-Host ("[ OK ] {0,-10} size={1,-8}" -f $v.Name, $size) }
            else { Write-Host ("[FAIL] {0,-10} size={1,-8}" -f $v.Name, $size); $fail++ }
        }
    }
}
finally { Pop-Location }

Write-Host ''
if ($fail -eq 0) { Write-Host '程序级验证：全部通过'; exit 0 }
else { Write-Host ("程序级验证：失败 {0} 项" -f $fail); exit 1 }
