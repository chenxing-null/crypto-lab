# 实验二验证脚本：复跑 12 个模型，核对每条查询的预期结果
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

# 每个模型：说明 + 必须出现的输出片段
$checks = [ordered]@{
    'src\ex_handshake.pv' = @{
        desc = '单向认证：中间人攻击，s 泄露'
        want = @('RESULT not attacker\(s\[\]\) is false\.')
    }
    'src\ex_handshake_fix.pv' = @{
        desc = 'CA 证书 + nonce：s 保密'
        want = @('RESULT not attacker\(s\[\]\) is true\.')
    }
    'src\ex_handshake_annotated.pv' = @{
        desc = '服务器端校验 pkX：双向认证成立'
        want = @(
            'RESULT not attacker\(s\[\]\) is true\.',
            'Query event\(termClient.*==>.*is true\.',
            'Query inj-event\(termServer.*==>.*is true\.'
        )
    }
    'src\ex_handshake_annotated_fixed.pv' = @{
        desc = '签名内绑定 pkA：s 保密，认证查询成立'
        want = @(
            'RESULT not attacker\(s\[\]\) is true\.',
            'Query event\(termClient.*==>.*is true\.',
            'Query inj-event\(termServer.*==>.*is true\.'
        )
    }
    'src\ex_handshake_forward_secrecy_skA.pv' = @{
        desc = '课程版 skA 模型（泄露语句被注释）：s 保密'
        want = @('RESULT not attacker\(s\[\]\) is true\.')
    }
    'src\ex_handshake_forward_secrecy_skB.pv' = @{
        desc = '课程版 skB 模型（一开始就公开 skB）：s 泄露'
        want = @('RESULT not attacker\(s\[\]\) is false\.')
    }
    'src\ex_handshake_RoR.pv' = @{
        desc = '课程版 RoR 模型（无 choice）：s 保密'
        want = @(
            'RESULT not attacker\(s\[\]\) is true\.',
            'Query event\(termClient.*==>.*is true\.'
        )
    }
    'src\fixed\handshake_mutual_auth.pv' = @{
        desc = '双向认证 + 事件可达'
        want = @(
            'RESULT not attacker\(s\[\]\) is true\.',
            'Query event\(termClient.*==>.*is true\.',
            'Query inj-event\(termServer.*==>.*is true\.',
            'RESULT not event\(acceptsClient.*is false\.',
            'RESULT not event\(acceptsServer.*is false\.',
            'RESULT not event\(termClient.*is false\.',
            'RESULT not event\(termServer.*is false\.'
        )
    }
    'src\fixed\fs_skA_leak.pv' = @{
        desc = '前向保密：泄露 skA 后 s 泄露（不满足 FS）'
        want = @('RESULT not attacker_p1\(s\[\]\) is false\.')
    }
    'src\fixed\fs_skB_safe.pv' = @{
        desc = '前向保密：泄露 skB 后 s 仍保密（满足 FS）'
        want = @('RESULT not attacker_p1\(s\[\]\) is true\.')
    }
    'src\fixed\ror_replay.pv' = @{
        desc = 'RoR：无新鲜性，重放可区分真实密钥与随机值'
        want = @('Observational equivalence cannot be proved\.')
    }
    'src\fixed\ror_nonce.pv' = @{
        desc = 'RoR：nonce 抵御重放，观测等价成立'
        want = @('Observational equivalence is true\.')
    }
}

$fail = 0
$total = 0

foreach ($rel in $checks.Keys) {
    $item = $checks[$rel]
    $path = Join-Path $here $rel
    $total++
    if (-not (Test-Path $path)) {
        Write-Host ("[FAIL] {0,-42} 文件不存在" -f (Split-Path $rel -Leaf))
        $fail++
        continue
    }

    $out = (& $exe $path 2>&1 | Out-String)
    if ($out -match '(?m)^Error') {
        Write-Host ("[FAIL] {0,-42} 运行失败" -f (Split-Path $rel -Leaf))
        $fail++
        continue
    }

    # RoR 模型有多个中间结论，只核对最后的 Verification summary
    $target = $out
    if ((Split-Path $rel -Leaf) -like 'ror_*') {
        $i = $target.LastIndexOf('Verification summary:')
        if ($i -ge 0) { $target = $target.Substring($i) }
    }

    $missing = @()
    foreach ($pattern in $item.want) {
        if (-not [regex]::IsMatch($target, $pattern)) { $missing += $pattern }
    }

    if ($missing.Count -eq 0) {
        Write-Host ("[ OK ] {0,-42} {1}" -f (Split-Path $rel -Leaf), $item.desc)
    }
    else {
        Write-Host ("[FAIL] {0,-42} {1}" -f (Split-Path $rel -Leaf), $item.desc)
        foreach ($m in $missing) { Write-Host ("       缺少: " + $m) }
        $fail++
    }
}

Write-Host ''
Write-Host ("模型共 {0} 个" -f $total)
if ($fail -eq 0) { Write-Host '验证：全部通过'; exit 0 }
Write-Host ("验证：失败 {0} 项" -f $fail)
exit 1
