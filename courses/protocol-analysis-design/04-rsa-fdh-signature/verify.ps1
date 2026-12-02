# 实验四验证脚本：编译并运行 C++ / Python / Socket / 盲签名示例，核对关键输出
# 用法：
#   .\verify.ps1
#   .\verify.ps1 -Gpp 'D:\develop\msys2\ucrt64\bin\g++.exe'
param(
    [string]$Gpp = 'g++'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$build = Join-Path $here 'build'
New-Item -ItemType Directory -Force -Path $build | Out-Null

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

# ---------- 1. C++：RSA 签名 / 验签 / 篡改检测 ----------
Push-Location $here
try {
    & $Gpp -O2 'src\rsa_sign.cpp' -o 'build\rsa_sign.exe' -lssl -lcrypto -Wno-deprecated-declarations 2>&1 | Out-Null
    $ok = ($LASTEXITCODE -eq 0)
}
finally { Pop-Location }
Report 'compile rsa_sign.cpp' $ok ($(if ($ok) { 'build\rsa_sign.exe' } else { '编译失败' }))

if (Test-Path (Join-Path $build 'rsa_sign.exe')) {
    Push-Location $build
    try { $out = (& '.\rsa_sign.exe' 2>&1 | Out-String) } finally { Pop-Location }
    Report 'run C++ sign/verify' (($out -match '签名验证成功') -and ($out -match '成功检测到数据篡改')) '签名通过，篡改被检测'
}

# ---------- 2. Python：教科书式 RSA 签名 ----------
$py = Get-Command python -ErrorAction SilentlyContinue
if ($py) {
    Push-Location $here
    try { $out = (& python 'src\rsa_sign.py' 2>&1 | Out-String) } finally { Pop-Location }
    Report 'run python rsa_sign.py' ($out -match 'Verify:Successfully!') '哈希后指数运算，验签成功'

    Push-Location $here
    try { $out = (& python 'src\blind_signature.py' 2>&1 | Out-String) } finally { Pop-Location }
    Report 'run blind_signature.py' (($out -match 'Successfully!') -and ($out -match 'Failed \(detected\)')) '盲签名解盲后可验证，篡改被检测'
}
else {
    Note-Skip 'run python demos' '未找到 python'
}

# ---------- 3. Socket 签名 / 验签（WSL 或 Linux） ----------
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
    $script = To-WslPath (Join-Path $here 'scripts\run_socket.sh')
    $out = (& wsl bash $script 2>&1 | Out-String)
    Report 'socket sign/verify (WSL)' (($out -match '签名验证成功') -and ($out -match '成功检测到数据篡改')) '签名者/验证者通过网络完成签名与验签'
}
else {
    Note-Skip 'socket sign/verify' '未检测到 WSL，POSIX 套接字示例未运行'
}

Write-Host ''
if ($fail -eq 0) {
    if ($skip -gt 0) { Write-Host ("验证：全部通过（{0} 项跳过）" -f $skip) }
    else { Write-Host '验证：全部通过' }
    exit 0
}
Write-Host ("验证：失败 {0} 项" -f $fail)
exit 1
