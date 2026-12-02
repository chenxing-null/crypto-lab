# 实验一验证脚本：用 ProVerif 复跑 11 个模型，核对“攻击可复现 / 修复后属性成立且事件可达”
# 用法：
#   .\verify.ps1
#   .\verify.ps1 -Proverif 'C:\path\to\proverif.exe'
param(
    [string]$Proverif = ''
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Find-Proverif {
    if ($Proverif -and (Test-Path $Proverif)) { return $Proverif }
    $cmd = Get-Command proverif.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($p in @($env:PROVERIF, 'D:\tools\proverif\proverif2.05\proverif.exe')) {
        if ($p -and (Test-Path $p)) { return $p }
    }
    return $null
}

$exe = Find-Proverif
if (-not $exe) {
    Write-Host '未找到 proverif.exe。请安装 ProVerif 2.05，或用 -Proverif 指定可执行文件路径。'
    exit 2
}
Write-Host ("ProVerif: " + $exe)
Write-Host ''

# 漏洞模型：期望被违背的属性条数（不含“非空真检查”行）
$expectedBroken = [ordered]@{
    'NS.pv'                      = 3
    'NeedhamSchroederPK-var1.pv' = 3
    'NeedhamSchroederPK-var2.pv' = 3
    'NeedhamSchroederPK-var3.pv' = 4
    'NeedhamSchroederPK-var4.pv' = 4
    'NeedhamSchroederPK-var5.pv' = 3
}

$rows = @('model,group,properties,failed_expected,reachability,status')
$fail = 0
$total = 0

function Get-Results([string]$text) {
    $pat = '(?m)^RESULT (.+?) is (true|false)\.\s*$'
    [regex]::Matches($text, $pat)
}

# ---------- 漏洞模型 ----------
foreach ($name in $expectedBroken.Keys) {
    $path = Join-Path $here ('src\' + $name)
    $out = (& $exe $path 2>&1 | Out-String)
    $total++
    if ($out -match '(?m)^Error') {
        Write-Host ("[FAIL] {0,-34} 运行失败" -f $name)
        $rows += "$name,attack,0,0,,-,fail"
        $fail++
        continue
    }

    $res = Get-Results $out
    $props = @($res | Where-Object { $_.Groups[1].Value -notmatch '^not event\(' })
    $broken = @($props | Where-Object { $_.Groups[2].Value -eq 'false' }).Count
    $need = $expectedBroken[$name]

    if ($broken -eq $need) {
        Write-Host ("[ OK ] {0,-34} 违背属性 {1} 条（符合预期）" -f $name, $broken)
        $rows += "$name,attack,$($props.Count),$broken,,-,ok"
    }
    else {
        Write-Host ("[FAIL] {0,-34} 违背属性 {1} 条，预期 {2} 条" -f $name, $broken, $need)
        $rows += "$name,attack,$($props.Count),$broken,,-,fail"
        $fail++
    }
}

# ---------- 修复模型 ----------
$fixedFiles = Get-ChildItem (Join-Path $here 'src\fixed') -Filter *.pv | Sort-Object Name
foreach ($f in $fixedFiles) {
    $out = (& $exe $f.FullName 2>&1 | Out-String)
    $total++
    if ($out -match '(?m)^Error') {
        Write-Host ("[FAIL] {0,-34} 运行失败" -f $f.Name)
        $rows += "$($f.Name),fixed,0,0,0,fail"
        $fail++
        continue
    }

    $res = Get-Results $out
    $props = @($res | Where-Object { $_.Groups[1].Value -notmatch '^not event\(' })
    $reach = @($res | Where-Object { $_.Groups[1].Value -match '^not event\(' })
    $broken = @($props | Where-Object { $_.Groups[2].Value -eq 'false' }).Count
    $reachable = @($reach | Where-Object { $_.Groups[2].Value -eq 'false' }).Count

    if ($broken -eq 0 -and $reach.Count -gt 0 -and $reachable -eq $reach.Count) {
        Write-Host ("[ OK ] {0,-34} 属性全部成立，{1} 个事件可达" -f $f.Name, $reachable)
        $rows += "$($f.Name),fixed,$($props.Count),$broken,$reachable/$($reach.Count),ok"
    }
    else {
        Write-Host ("[FAIL] {0,-34} 失败 {1} 条，可达 {2}/{3}" -f $f.Name, $broken, $reachable, $reach.Count)
        $rows += "$($f.Name),fixed,$($props.Count),$broken,$reachable/$($reach.Count),fail"
        $fail++
    }
}

# ---------- 结果落盘 ----------
$utf8 = New-Object System.Text.UTF8Encoding($false)
$csv = Join-Path $here 'data\verify_results.csv'
[System.IO.File]::WriteAllText($csv, ($rows -join "`r`n") + "`r`n", $utf8)
Write-Host ''
Write-Host ("模型共 {0} 个，结果写入 data/verify_results.csv" -f $total)

if ($fail -eq 0) { Write-Host '验证：全部通过'; exit 0 }
Write-Host ("验证：失败 {0} 项" -f $fail)
exit 1
