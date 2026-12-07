# build.ps1 -- compile XiaoXiFSR4Swap.exe with the .NET Framework 4.x csc (no SDK / no NuGet needed).
# ASCII only: Windows PowerShell 5.1 reads .ps1 in the ANSI codepage unless the file has a BOM.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'

$root = $PSScriptRoot
$csc  = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw "csc.exe not found: $csc" }

$src  = Join-Path $root 'src\XiaoXiFSR4Swap.cs'
$ico  = Join-Path $root 'src\app.ico'
$man  = Join-Path $root 'src\app.manifest'
$out  = Join-Path $root 'XiaoXiFSR4Swap.exe'

if (-not (Test-Path -LiteralPath $ico)) {
    Write-Host 'app.ico missing, generating from the source art ...'
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'tools\make-icon.ps1')
}

$refs = @(
    '/r:System.dll'
    '/r:System.Core.dll'
    '/r:System.Drawing.dll'
    '/r:System.Windows.Forms.dll'
    '/r:System.Web.Extensions.dll'
)

$cscArgs = @(
    '/nologo'
    '/target:winexe'
    '/platform:x64'
    '/optimize+'
    '/codepage:65001'
    '/utf8output'
    '/warn:4'
    '/win32icon:' + $ico
    '/win32manifest:' + $man
    '/resource:' + $ico + ',AppIcon'
    '/out:' + $out
) + $refs + @($src)

Write-Host ('Compiling: ' + $csc)
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$log = & $csc $cscArgs 2>&1
$log | ForEach-Object { Write-Host $_ }

$errors = @($log | Where-Object { $_ -match 'error CS' })
if ($errors.Count -gt 0) { throw ('build failed: ' + $errors.Count + ' compiler error(s)') }
if (-not (Test-Path -LiteralPath $out)) { throw 'build failed: XiaoXiFSR4Swap.exe not produced' }

$sign = Join-Path $root 'tools\sign.ps1'
if (Test-Path -LiteralPath $sign) {
    Write-Host 'Signing (Authenticode, local code-signing cert) ...'
    & powershell -NoProfile -ExecutionPolicy Bypass -File $sign -Exe $out
}

$fi  = Get-Item -LiteralPath $out
$sig = Get-AuthenticodeSignature -LiteralPath $out
Write-Host ('OK -> {0}  ({1:N0} bytes)  signature={2}' -f $fi.FullName, $fi.Length, $sig.Status)

