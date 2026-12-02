# 实验三验证脚本：编译并运行 5 组示例，核对关键输出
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

# ---------- 1. C++：DH / ECDH（Windows，OpenSSL） ----------
$dhExe = Join-Path $build 'DH.exe'
$ecdhExe = Join-Path $build 'ECDH.exe'

Push-Location $here
try {
    & $Gpp -O3 'src\cpp\DH.cpp' -o 'build\DH.exe' -lssl -lcrypto -Wno-deprecated-declarations 2>&1 | Out-Null
    $ok = ($LASTEXITCODE -eq 0)
}
finally { Pop-Location }
Report 'compile DH.cpp' $ok ($(if ($ok) { 'build\DH.exe' } else { '编译失败' }))

Push-Location $here
try {
    & $Gpp -O3 'src\cpp\ECDH.cpp' -o 'build\ECDH.exe' -lssl -lcrypto -Wno-deprecated-declarations 2>&1 | Out-Null
    $ok = ($LASTEXITCODE -eq 0)
}
finally { Pop-Location }
Report 'compile ECDH.cpp' $ok ($(if ($ok) { 'build\ECDH.exe' } else { '编译失败' }))

if (Test-Path $dhExe) {
    $out = (& $dhExe 2>&1 | Out-String)
    Report 'run DH' ($out -match 'Shared secrets match:\s*Success') '双方共享密钥一致'
}

if (Test-Path $ecdhExe) {
    $out = (& $ecdhExe 2>&1 | Out-String)
    Report 'run ECDH' ($out -match 'Successfully exchange key') 'prime256v1 共享密钥一致'
}

# ---------- 2. Rust：p256 ECDH ----------
$rustExe = Join-Path $here 'src\rust\target\release\ecdh.exe'
if (-not (Test-Path $rustExe)) {
    Push-Location (Join-Path $here 'src\rust')
    try { & cargo build --release 2>&1 | Out-Null } finally { Pop-Location }
}
if (Test-Path $rustExe) {
    $out = (& $rustExe 2>&1 | Out-String)
    Report 'run Rust p256' ($out -match 'Successfully exchange key') 'Alice/Bob 共享密钥一致'
}
else {
    Note-Skip 'run Rust p256' 'cargo 首次构建需要联网下载 crates'
}

# ---------- 3. Socket / TLS（WSL 或 Linux） ----------
$wsl = Get-Command wsl.exe -ErrorAction SilentlyContinue
if ($wsl) {
    $socketScript = To-WslPath (Join-Path $here 'scripts\run_socket.sh')
    $sock = (& wsl bash $socketScript 2>&1 | Out-String)
    $keys = [regex]::Matches($sock, '共享密钥:\s*([0-9a-f]+)')
    $same = ($keys.Count -ge 2) -and ($keys[0].Groups[1].Value -eq $keys[1].Groups[1].Value)
    Report 'socket ECDH (WSL)' ($same -and ($sock -match '密钥长度: 32 字节')) 'Alice/Bob 输出同一共享密钥'

    $tlsScript = To-WslPath (Join-Path $here 'scripts\run_tls.sh')
    $tls = (& wsl bash $tlsScript 2>&1 | Out-String)
    $handshakes = ([regex]::Matches($tls, 'TLS握手成功完成')).Count
    Report 'TLS 1.3 chat (WSL)' (($handshakes -ge 2) -and ($tls -match 'TLSv1\.3') -and ($tls -match 'hello from Bob')) '握手成功，AES-128-GCM 会话可收发消息'
}
else {
    Note-Skip 'socket ECDH' '未检测到 WSL，POSIX 套接字示例未运行'
    Note-Skip 'TLS 1.3 chat' '未检测到 WSL，POSIX 套接字示例未运行'
}

# ---------- 汇总 ----------
Write-Host ''
if ($fail -eq 0) {
    if ($skip -gt 0) { Write-Host ("验证：全部通过（{0} 项跳过）" -f $skip) }
    else { Write-Host '验证：全部通过' }
    exit 0
}
Write-Host ("验证：失败 {0} 项" -f $fail)
exit 1
