# build-setup.ps1 -- build the XiaoXiFSR4Swap installer (self-contained, embeds the app + README + icon).
# ASCII only (PowerShell 5.1 reads ANSI unless the file has a BOM).
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File installer\build-setup.ps1
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot          # ...\XiaoXiFSR4Swap (workspace folder)
$src  = Join-Path $root 'src'
$dist = Join-Path $root 'dist'
$csc  = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'

$app    = Join-Path $root 'XiaoXiFSR4Swap.exe'
$readme = Join-Path $root 'README.md'
$ico    = Join-Path $src  'app.ico'
$manifest = Join-Path $src 'app.manifest'
$setup  = Join-Path $PSScriptRoot 'Setup.cs'

# FSR payload bundled with the installer: RX 9000 official signed 4.1.1 only.
if (-not $FsrSigned) {
    $fsrRoot = 'D:\Tools\XiaoXiFSR4Swap\fsr'
    $c = Get-ChildItem -LiteralPath $fsrRoot -Recurse -Filter 'amd_fidelityfx_upscaler_dx12.dll' -ErrorAction SilentlyContinue |
         Where-Object { $_.Directory.Name -like '4.1.1 *' } | Select-Object -First 1
    if ($c) { $FsrSigned = $c.FullName }
    if (-not $FsrSigned) { $FsrSigned = 'C:\Users\XiaoXi\Downloads\amd_fidelityfx_upscaler_dx12.dll' }
}

foreach ($p in @($csc, $app, $readme, $ico, $manifest, $setup, $FsrSigned)) {
    if (-not (Test-Path -LiteralPath $p)) { throw "missing: $p" }
}

if (-not (Test-Path -LiteralPath $dist)) { New-Item -ItemType Directory -Force -Path $dist | Out-Null }
$out = Join-Path $dist 'XiaoXiFSR4Swap-Setup-1.4.1.exe'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }

$cscArgs = @(
    '/nologo'
    '/target:winexe'
    '/platform:x64'
    '/optimize+'
    '/codepage:65001'
    '/utf8output'
    '/warn:4'
    ('/win32icon:' + $ico)
    ('/win32manifest:' + $manifest)
    ('/resource:' + $app + ',AppPayload')
    ('/resource:' + $readme + ',Readme')
    ('/resource:' + $ico + ',SetupIcon')
    ('/resource:' + $FsrSigned + ',FsrSigned')
    ('/out:' + $out)
    '/r:System.dll'
    '/r:System.Core.dll'
    '/r:System.Drawing.dll'
    '/r:System.Windows.Forms.dll'
    $setup
)

Write-Host ('Compiling setup: ' + $setup)
$log = & $csc $cscArgs 2>&1
$log | ForEach-Object { Write-Host $_ }
$errors = @($log | Where-Object { $_ -match 'error CS' })
if ($errors.Count -gt 0) { throw ('setup build failed: ' + $errors.Count + ' compiler error(s)') }
if (-not (Test-Path -LiteralPath $out)) { throw 'setup build failed: exe not produced' }

$sign = Join-Path $root 'tools\sign.ps1'
if (Test-Path -LiteralPath $sign) {
    Write-Host 'Signing setup ...'
    & powershell -NoProfile -ExecutionPolicy Bypass -File $sign -Exe $out
}

$fi  = Get-Item -LiteralPath $out
$sig = Get-AuthenticodeSignature -LiteralPath $out
Write-Host ('OK -> {0}  ({1:N0} bytes)  signature={2}' -f $fi.FullName, $fi.Length, $sig.Status)
