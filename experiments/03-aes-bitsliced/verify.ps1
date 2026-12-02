# 实验三正确性验证：
#   1) 用 aes_bitsliced.exe 加密文件（随机密钥，程序内部 PKCS#7 填充）
#   2) 用同一密钥交给 openssl enc -aes-128-ecb 生成参照密文
#   3) 比较 MD5，并用 openssl 解密本程序的密文，确认与填充后的明文一致
param(
    [int[]]$Sizes = @(1024, 100000, 1048576, 3145735),
    [string]$OpenSSL = 'D:\develop\msys2\ucrt64'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"
$exe = Join-Path $here 'src\aes_bitsliced.exe'
$work = Join-Path $here 'tmp'
New-Item -ItemType Directory -Force -Path $work | Out-Null

$fail = 0
Push-Location $work
try {
    foreach ($size in $Sizes) {
        $name = "plain_$size.bin"
        if (-not (Test-Path $name)) { & openssl rand -out $name $size }

        # 程序从 stdin 读取文件名，输出密文到 ciphertext/、密钥到 key/
        $name | & $exe | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Host ("[FAIL] size={0} 加密失败" -f $size)
            $fail++; continue
        }

        $keyBytes = [System.IO.File]::ReadAllBytes((Join-Path $work "key\$name.key"))
        $key = ($keyBytes | ForEach-Object { $_.ToString('x2') }) -join ''
        $cipher = Join-Path $work "ciphertext\encrypted_$name.bin"

        # PKCS#7 填充后的明文（参照密文应对它加密）
        $plain = [System.IO.File]::ReadAllBytes((Join-Path $work $name))
        $pad = 16 - ($plain.Length % 16)
        $padded = New-Object byte[] ($plain.Length + $pad)
        [Array]::Copy($plain, $padded, $plain.Length)
        for ($i = 0; $i -lt $pad; $i++) { $padded[$plain.Length + $i] = [byte]$pad }
        $paddedPath = Join-Path $work "padded_$size.bin"
        [System.IO.File]::WriteAllBytes($paddedPath, $padded)

        & openssl enc -aes-128-ecb -K $key -nopad -in $paddedPath -out (Join-Path $work "ref_$size.bin")
        if ((Get-FileHash $cipher -Algorithm MD5).Hash -ne (Get-FileHash (Join-Path $work "ref_$size.bin") -Algorithm MD5).Hash) {
            Write-Host ("[FAIL] size={0} 密文与 OpenSSL 不一致" -f $size)
            $fail++; continue
        }

        & openssl enc -d -aes-128-ecb -K $key -nopad -in $cipher -out (Join-Path $work "dec_$size.bin")
        if ((Get-FileHash (Join-Path $work "dec_$size.bin") -Algorithm MD5).Hash -ne (Get-FileHash $paddedPath -Algorithm MD5).Hash) {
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
if ($fail -eq 0) { Write-Host '正确性验证：全部通过'; exit 0 }
else { Write-Host ("正确性验证：失败 {0} 项" -f $fail); exit 1 }
