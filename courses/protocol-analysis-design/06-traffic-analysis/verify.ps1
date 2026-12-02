# 实验六验证脚本：WSL 抓包 -> 合并 -> 四视图分析 -> 数据校验
# 用法：
#   .\verify.ps1
param()

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$fail = 0
$skip = 0

function Report([string]$name, [bool]$ok, [string]$detail) {
    if ($ok) { Write-Host ("[ OK ] {0,-30} {1}" -f $name, $detail) }
    else { Write-Host ("[FAIL] {0,-30} {1}" -f $name, $detail); $script:fail++ }
}
function Note-Skip([string]$name, [string]$detail) {
    Write-Host ("[SKIP] {0,-30} {1}" -f $name, $detail); $script:skip++
}
function To-WslPath([string]$winPath) {
    $p = $winPath.Replace('\', '/')
    return '/mnt/' + $p.Substring(0, 1).ToLower() + $p.Substring(2)
}

# ---------- 1. WSL 抓包 ----------
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
$captured = $false
if ($wsl) {
    $script = To-WslPath (Join-Path $here 'scripts\capture.sh')
    $out = (& wsl bash $script 2>&1 | Out-String)
    $normal = [regex]::Match($out, 'normal: captured (\d+) packets')
    $attack = [regex]::Match($out, 'attack: captured (\d+) packets')
    $ok = $normal.Success -and $attack.Success -and ([int]$normal.Groups[1].Value -gt 0) -and ([int]$attack.Groups[1].Value -gt 0)
    Report 'capture (WSL)' $ok ("normal={0}, attack={1}" -f $normal.Groups[1].Value, $attack.Groups[1].Value)
    $captured = $ok
}
else {
    Note-Skip 'capture (WSL)' '未检测到 WSL'
}

if (-not $captured) {
    Write-Host ''
    Write-Host '验证：抓包未完成，后续检查跳过'
    exit 1
}

# ---------- 2. 合并 ----------
$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) {
    Note-Skip 'merge / analyse' '未找到 python'
    Write-Host '验证：全部跳过'
    exit 0
}

Push-Location $here
try { $mergeOut = (& python 'src\merge_dataset.py' 2>&1 | Out-String) } finally { Pop-Location }
$mn = [regex]::Match($mergeOut, '正常流量样本数:\s*(\d+)')
$ma = [regex]::Match($mergeOut, '攻击流量样本数:\s*(\d+)')
Report 'merge dataset' ($mn.Success -and $ma.Success) ("normal={0}, attack={1}" -f $mn.Groups[1].Value, $ma.Groups[1].Value)

# ---------- 3. 四视图分析 ----------
Push-Location $here
try { $anaOut = (& python 'src\analyze_traffic.py' 2>&1 | Out-String) } finally { Pop-Location }
$png = Join-Path $here 'docs\images\security_analysis_report.png'
$ok = (Test-Path $png) -and ((Get-Item $png).Length -gt 50000)
Report 'four-view chart' $ok ("security_analysis_report.png, {0:N0} bytes" -f (Get-Item $png).Length)

# ---------- 4. 数据校验 ----------
Push-Location $here
try { $chk = (& python 'src\check_dataset.py' 2>&1 | Out-String) } finally { Pop-Location }
$zero = $chk -match 'attack_zero_payload=True'
$win = [regex]::Match($chk, 'attack_window_unique=(\d+)')
$total = [regex]::Match($chk, 'total=(\d+)')
Report 'attack = zero payload' $zero 'SYN 泛洪报文全部无载荷'
Report 'attack window fixed' ($win.Success -and [int]$win.Groups[1].Value -eq 1) ("unique window = {0}" -f $win.Groups[1].Value)

Write-Host ''
if ($fail -eq 0) {
    if ($skip -gt 0) { Write-Host ("验证：全部通过（{0} 项跳过）" -f $skip) }
    else { Write-Host '验证：全部通过' }
    exit 0
}
Write-Host ("验证：失败 {0} 项" -f $fail)
exit 1
