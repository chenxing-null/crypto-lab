# 构建实验四：CPU 基线、CPU T 表、5 个 CUDA 变体
$ErrorActionPreference = 'Stop'
$OpenSSL = 'D:\develop\msys2\ucrt64'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

# 定位 MSVC 的 cl.exe（nvcc 需要）
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$clDir = $null
if (Test-Path $vswhere) {
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vs) {
        $msvc = Get-ChildItem "$vs\VC\Tools\MSVC" -Directory | Sort-Object Name -Descending | Select-Object -First 1
        if ($msvc) { $clDir = Join-Path $msvc.FullName 'bin\Hostx64\x64' }
    }
}
$env:PATH = "$OpenSSL\bin;$($clDir);$env:PATH"

Push-Location $here
try {
    New-Item -ItemType Directory -Force -Path bin | Out-Null

    Write-Host 'g++ aes_cpu.cpp / aes_t_cpu.cpp'
    & g++ -O3 -std=c++14 -o bin\aes_cpu.exe src\cpu\aes_cpu.cpp
    if ($LASTEXITCODE -ne 0) { throw 'build failed: aes_cpu.cpp' }
    & g++ -O3 -std=c++14 -o bin\aes_t_cpu.exe src\cpu\aes_t_cpu.cpp
    if ($LASTEXITCODE -ne 0) { throw 'build failed: aes_t_cpu.cpp' }

    $gpus = @('aes_gpu_1', 'aes_gpu_2', 'aes_t_gpu_1', 'aes_t_gpu_2', 'aes_t_gpu_3')
    foreach ($g in $gpus) {
        Write-Host ("nvcc {0}.cu" -f $g)
        & nvcc -O3 -arch=sm_86 -Xcompiler "/utf-8" -o "bin\$g.exe" "src\gpu\$g.cu"
        if ($LASTEXITCODE -ne 0) { throw "build failed: $g.cu" }
    }

    Get-ChildItem bin\*.exe | Select-Object Name, Length | Format-Table -AutoSize
    Write-Host 'build finished'
}
finally {
    Pop-Location
}
