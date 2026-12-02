# 实验四正确性验证：7 个实现分别加密同一文件，与 openssl enc -aes-128-ecb 比对
param(
    [int[]]$Sizes = @(1024, 100000, 1048576, 3145735),
    [string]$OpenSSL = 'D:\develop\msys2\ucrt64'
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:PATH = "$OpenSSL\bin;$env:PATH"
$key = '000102030405060708090a0b0c0d0e0f'

# 名称 -> (可执行文件, 输出文件相对路径)
$variants = @(
    @{ Name = 'CPU';       Exe = 'bin\aes_cpu.exe';     Out = 'cipher.txt' },
    @{ Name = 'T-CPU';     Exe = 'bin\aes_t_cpu.exe';   Out = 'cipher.bin' },
    @{ Name = 'GPU-1';     Exe = 'bin\aes_gpu_1.exe';   Out = 'cipher.txt' },
    @{ Name = 'GPU-2';     Exe = 'bin\aes_gpu_2.exe';   Out = 'cipher.bin' },
    @{ Name = 'T-GPU-1';   Exe = 'bin\aes_t_gpu_1.exe'; Out = 'cipher.bin' },
    @{ Name = 'T-GPU-2';   Exe = 'bin\aes_t_gpu_2.exe'; Out = 'cipher.bin' },
    @{ Name = 'T-GPU-3';   Exe = 'bin\aes_t_gpu_3.exe'; Out = 'cipher.bin' }
)

$work = Join-Path $here 'tmp'
New-Item -ItemType Directory -Force -Path $work | Out-Null
$fail = 0

foreach ($size in $Sizes) {
    $plain = Join-Path $work "plain_$size.bin"
    if (-not (Test-Path $plain)) { & openssl rand -out $plain $size }
    & openssl enc -aes-128-ecb -K $key -in $plain -out (Join-Path $work "ref_$size.bin")
    $refHash = (Get-FileHash (Join-Path $work "ref_$size.bin") -Algorithm MD5).Hash

    foreach ($v in $variants) {
        $dir = Join-Path $work ($v.Name -replace '[^A-Za-z0-9]', '')
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        Copy-Item $plain (Join-Path $dir 'in.bin') -Force

        Push-Location $dir
        try {
            & (Join-Path $here $v.Exe) in.bin -K $key 2>&1 | Out-Null
            $code = $LASTEXITCODE
        }
        finally { Pop-Location }

        if ($code -ne 0 -or -not (Test-Path (Join-Path $dir $v.Out))) {
            Write-Host ("[FAIL] {0,-8} size={1,-8} 运行失败" -f $v.Name, $size)
            $fail++; continue
        }
        if ((Get-FileHash (Join-Path $dir $v.Out) -Algorithm MD5).Hash -ne $refHash) {
            Write-Host ("[FAIL] {0,-8} size={1,-8} 密文不一致" -f $v.Name, $size)
            $fail++; continue
        }
        Write-Host ("[ OK ] {0,-8} size={1,-8}" -f $v.Name, $size)
    }
}

Write-Host ''
if ($fail -eq 0) { Write-Host '正确性验证：全部通过'; exit 0 }
else { Write-Host ("正确性验证：失败 {0} 项" -f $fail); exit 1 }
