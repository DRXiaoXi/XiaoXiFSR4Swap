# sign.ps1 -- give XiaoXiFSR4Swap.exe a real Authenticode signature with a locally trusted code-signing cert,
# so Windows stops showing "未知发布者 / 无法验证发布者" when the exe is started via the shell.
# ASCII only (PowerShell 5.1 reads ANSI unless the .ps1 has a BOM).
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\sign.ps1 [-Exe <path>] [-Subject <CN=...>]
param(
    [string]$Exe     = (Join-Path (Split-Path -Parent $PSScriptRoot) 'XiaoXiFSR4Swap.exe'),
    [string]$Subject = 'CN=XiaoXi'
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $Exe)) { throw "exe not found: $Exe" }

$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $Subject } |
        Sort-Object NotAfter -Descending | Select-Object -First 1

if (-not $cert) {
    Write-Host "creating self-signed code-signing certificate: $Subject"
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -KeyUsage DigitalSignature `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -KeyExportPolicy Exportable `
        -CertStoreLocation Cert:\CurrentUser\My `
        -NotAfter (Get-Date).AddYears(10)
}

# trust it for the current user (silent: certutil, not X509Store which pops a dialog)
$cer = Join-Path $env:TEMP ('fsr4swap-sign-' + $cert.Thumbprint + '.cer')
[System.IO.File]::WriteAllBytes($cer, $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
foreach ($store in @('Root', 'TrustedPublisher')) {
    $have = Get-ChildItem "Cert:\CurrentUser\$store" -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $cert.Thumbprint }
    if (-not $have) {
        & certutil -user -addstore -f $store $cer | Out-Null
        Write-Host "  trusted in CurrentUser\$store"
    }
}
Remove-Item -LiteralPath $cer -ErrorAction SilentlyContinue

$sig = Set-AuthenticodeSignature -FilePath $Exe -Certificate $cert -HashAlgorithm SHA256
$check = Get-AuthenticodeSignature -LiteralPath $Exe

Write-Host ("signature status : {0}" -f $check.Status)
Write-Host ("signer           : {0}" -f $check.SignerCertificate.Subject)
Write-Host ("thumbprint       : {0}" -f $cert.Thumbprint)
if ($check.Status -ne 'Valid') {
    Write-Host "WARN: status is not Valid; run this script again or check the certificate chain." -ForegroundColor Yellow
    exit 2
}
Write-Host ("OK -> {0}" -f (Get-Item -LiteralPath $Exe).FullName)
