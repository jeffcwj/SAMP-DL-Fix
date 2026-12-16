# 独立构建和打包；UTF-8 BOM 兼容 Windows PowerShell 5.1 的中文解析。
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$OutputEncoding = [System.Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = $OutputEncoding
$manifest = Join-Path $PSScriptRoot 'Cargo.toml'
$targetDirectory = Join-Path $PSScriptRoot 'target'

& cargo fmt --manifest-path $manifest -- --check
if ($LASTEXITCODE -ne 0) { throw 'Rust 格式检查失败' }

# 仅为此产物选择静态 CRT，不改已有 helper 的构建配置或调用者环境变量。
& cargo rustc --manifest-path $manifest --release --target i686-pc-windows-msvc --target-dir $targetDirectory --offline --locked -- -C target-feature=+crt-static
if ($LASTEXITCODE -ne 0) { throw '32 位 ASI 编译失败' }

$dll = Join-Path $targetDirectory 'i686-pc-windows-msvc\release\rnsamp_dl_compat.dll'
$bytes = [System.IO.File]::ReadAllBytes($dll)
if ($bytes.Length -lt 64 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw '编译产物缺少 MZ 文件头'
}
$pe = [BitConverter]::ToInt32($bytes, 0x3C)
if ($pe -lt 64 -or $pe -gt ($bytes.Length - 26) -or
    [BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550 -or
    [BitConverter]::ToUInt16($bytes, $pe + 4) -ne 0x014C -or
    [BitConverter]::ToUInt16($bytes, $pe + 24) -ne 0x010B -or
    ([BitConverter]::ToUInt16($bytes, $pe + 22) -band 0x2000) -eq 0) {
    throw '编译产物不是 PE32/x86 DLL'
}

$package = Join-Path $targetDirectory 'package'
New-Item -ItemType Directory -Force -Path $package | Out-Null
$asi = Join-Path $package 'rnsamp_dl_compat.asi'
Copy-Item -LiteralPath $dll -Destination $asi -Force
$hash = (Get-FileHash -LiteralPath $asi -Algorithm SHA256).Hash
Write-Output "ASI：$asi"
Write-Output "大小：$($bytes.Length) 字节；PE32/x86 DLL"
Write-Output "SHA-256：$hash"
