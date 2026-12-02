# 实验七正确性验证：程序级 + Provider 级，全部与 OpenSSL SHA-256 比对
param(
    [int[]]$Sizes = @(1024, 100000, 1048576, 3145735),
    [string]$OpenSSL = 'D:\develop\msys2\ucrt64'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"
$work = Join-Path $here 'tmp'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$fail = 0

function Get-Hash([string]$exe, [string]$file) {
    $line = & $exe $file 2>&1 | Select-Object -First 1
    if ($line -match '=\s*([0-9a-fA-F]{64})') { return $matches[1].ToLower() }
    if ($line -match '^([0-9a-fA-F]{64})$') { return $matches[1].ToLower() }
    return $null
}

Push-Location $here
try {
    foreach ($size in $Sizes) {
        $f = Join-Path $work "p_$size.bin"
        if (-not (Test-Path $f)) { & openssl rand -out $f $size }
        $ref = (& openssl dgst -sha256 $f).Split('=')[1].Trim().ToLower()

        foreach ($v in @(@{N='SW'; E='sha256_sw.exe'}, @{N='NI'; E='sha256_ni.exe'})) {
            $h = Get-Hash (Join-Path $here $v.E) $f
            if ($h -eq $ref) { Write-Host ("[ OK ] {0,-4} size={1,-8}" -f $v.N, $size) }
            else { Write-Host ("[FAIL] {0,-4} size={1,-8}" -f $v.N, $size); $fail++ }
        }
    }

    Push-Location provider
    try {
        $env:OPENSSL_MODULES = (Get-Location).Path
        foreach ($size in $Sizes) {
            $f = Join-Path $work "p_$size.bin"
            $ref = (& openssl dgst -sha256 $f).Split('=')[1].Trim().ToLower()
            foreach ($alg in @('SHA256-SW', 'SHA256-NI')) {
                $h = (& .\digest_tool.exe $alg $f).Trim().ToLower()
                if ($h -eq $ref) { Write-Host ("[ OK ] provider {0,-10} size={1,-8}" -f $alg, $size) }
                else { Write-Host ("[FAIL] provider {0,-10} size={1,-8}" -f $alg, $size); $fail++ }
            }
        }
    }
    finally { Pop-Location }
}
finally { Pop-Location }

Write-Host ''
if ($fail -eq 0) { Write-Host '验证：全部通过'; exit 0 }
else { Write-Host ("验证：失败 {0} 项" -f $fail); exit 1 }
