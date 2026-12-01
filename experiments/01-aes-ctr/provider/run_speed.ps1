# 用 `openssl speed` 测试 provider 中 4 个 AES-128-CTR 变体（以及 OpenSSL 自带实现作参照）
#
# 说明：-bytes N 决定每次 EVP_EncryptUpdate 的数据量，相当于"一次加密 N 字节文件"。
#       原实验按文件大小计时，这里用同一组 N 复现，因此可以直接对比不同规模的并行收益。
param(
    [int]$Seconds = 2,
    [int[]]$Sizes = @(1024, 1048576, 8388608),
    [string]$OpenSSL = 'D:\develop\msys2\ucrt64'
)

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"
$env:OPENSSL_MODULES = $here

$runs = @(
    @{ Alg = 'AES-128-CTR-SW';    Prov = 'aesctr_sw' },
    @{ Alg = 'AES-128-CTR-NI';    Prov = 'aesctr_ni' },
    @{ Alg = 'AES-128-CTR-OMP';   Prov = 'aesctr_omp' },
    @{ Alg = 'AES-128-CTR-NIOMP'; Prov = 'aesctr_niomp' },
    @{ Alg = 'AES-128-CTR';       Prov = 'default' }   # OpenSSL 自带实现
)

function Get-Rate([string[]]$lines) {
    $line = $lines | Where-Object { $_ -match '^\S+\s+[\d.]+k\s*$' } | Select-Object -Last 1
    if ($line -and $line -match '([\d.]+)k\s*$') { return [double]$matches[1] }
    return $null
}

$rows = @()
foreach ($size in $Sizes) {
    Write-Host ("=== buffer = {0} bytes ===" -f $size)
    foreach ($r in $runs) {
        $out = & openssl speed -elapsed -provider default -provider $r.Prov -evp $r.Alg `
                                -seconds $Seconds -bytes $size 2>&1
        $k = Get-Rate $out
        if ($null -eq $k) {
            Write-Host ("  [WARN] {0} 未取得结果" -f $r.Alg)
            $out | Select-Object -Last 3 | ForEach-Object { Write-Host ("      " + $_) }
            continue
        }
        $rows += [pscustomobject]@{
            Algorithm = $r.Alg
            Bytes     = $size
            'MB/s'    = [math]::Round($k / 1000.0, 2)
        }
    }
}

Write-Host ''
$rows | Format-Table -AutoSize
$rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $here 'speed_results.csv')
Write-Host ("结果已保存: {0}" -f (Join-Path $here 'speed_results.csv'))
