# 实验五验证脚本：通过 WSL 运行 PBC 配对、可链接环签名与 BBS04 群签名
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

$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if (-not $wsl) {
    Note-Skip 'all PBC checks' '未检测到 WSL'
    Write-Host '验证：全部跳过'
    exit 0
}

$script = To-WslPath (Join-Path $here 'scripts\run_pbc.sh')
$out = (& wsl bash $script 2>&1 | Out-String)

# ---------- 1. 配对双线性 ----------
$pairLines = [regex]::Matches($out, 'Result of pairing[^:]*:\s*(.+)') | ForEach-Object { $_.Groups[1].Value.Trim() }
$pairOk = ($pairLines.Count -ge 3) -and ($pairLines[0] -eq $pairLines[1]) -and ($pairLines[1] -eq $pairLines[2])
Report 'pairing bilinearity' $pairOk 'e(aP,bQ) = e(P,Q)^(ab)，三行结果一致'

# ---------- 2. 可链接环签名 ----------
$ringOk = ($out -match '验证签名: 成功') -and ($out -match '按预期失败') -and
          ($out -match 'I 相同（可链接）') -and ($out -match 'I 不同（不可链接到前者）') -and
          ($out -match 'I 不同（按消息区分）') -and ($out -match '签名2 验证: 成功')
Report 'linkable ring signature' $ringOk '验签通过、错误消息失败、I 可链接且区分消息'

# ---------- 3. BBS04 群签名 ----------
$bbsOk = ($out -match '验证结果 = True') -and ($out -match '打开结果 = \w+')
Report 'BBS04 group signature' $bbsOk '验签通过，管理员可打开签名'

Write-Host ''
if ($fail -eq 0) {
    if ($skip -gt 0) { Write-Host ("验证：全部通过（{0} 项跳过）" -f $skip) }
    else { Write-Host '验证：全部通过' }
    exit 0
}
Write-Host ("验证：失败 {0} 项" -f $fail)
exit 1
