# selftest.ps1 -- end-to-end tests for XiaoXiFSR4Swap on a fixture tree (never touches the real game install).
# ASCII only (PowerShell 5.1 reads ANSI unless the .ps1 has a BOM).
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\selftest.ps1
param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [string]$RealDll = 'D:\WeGameApps\rail_apps\DeltaForce(2001918)\DeltaForce\Binaries\Win64\amd_fidelityfx_dx12.dll',
    [string]$Fsr4Dll = 'C:\Users\XiaoXi\Desktop\FSR 4.1.1 INT8\4.1.1b\amd_fidelityfx_upscaler_dx12.dll'
)
$ErrorActionPreference = 'Stop'
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'

$fx    = Join-Path $Root 'fixtures'
$game  = Join-Path $fx 'game'
$win64 = Join-Path $game 'DeltaForce\Binaries\Win64'
$run   = Join-Path $fx 'run'
$target = Join-Path $win64 'amd_fidelityfx_dx12.dll'
$exe    = Join-Path $Root 'XiaoXiFSR4Swap.exe'

$results = New-Object System.Collections.ArrayList
function Check([string]$name, [bool]$ok, [string]$detail) {
    $tag = 'PASS'
    if (-not $ok) { $tag = 'FAIL' }
    [void]$results.Add([pscustomobject]@{ Name = $name; Ok = $ok; Detail = $detail })
    Write-Host ("[{0}] {1}  {2}" -f $tag, $name, $detail)
}

# ---------- prepare fixture ----------
foreach ($d in @($fx, $game, $win64, $run)) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }

# 每次测试都从真实 FSR3.1.4 复原夹具，并清掉上次残留
Copy-Item -LiteralPath $RealDll -Destination $target -Force
Remove-Item -LiteralPath ($target + '.fsr3.orig') -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Join-Path $win64 '.fsr4stage') -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "fixture reset from the real FSR3.1.4 dll"
Copy-Item -LiteralPath $exe -Destination (Join-Path $run 'XiaoXiFSR4Swap.exe') -Force

$stubSrc = Join-Path $fx 'stub.cs'
if (-not (Test-Path -LiteralPath $stubSrc)) {
    Set-Content -LiteralPath $stubSrc -Encoding ASCII -Value @'
using System.Threading;
class P { static void Main() { Thread.Sleep(6000); } }
'@
}
$launcher = Join-Path $game 'DeltaForceClient.exe'
$shipping = Join-Path $win64 'DeltaForceClient-Win64-Shipping.exe'
foreach ($p in @($launcher, $shipping)) {
    if (-not (Test-Path -LiteralPath $p)) {
        & $csc /nologo /target:exe ('/out:' + $p) $stubSrc | Out-Null
        & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root 'tools\sign.ps1') -Exe $p | Out-Null
    }
}

# 测试桩也要有签名，否则从资源管理器/Start-Process 打开时会弹“未知发布者”
$signScript = Join-Path $Root 'tools\sign.ps1'
foreach ($p in @($launcher, $shipping)) {
    $sig = Get-AuthenticodeSignature -LiteralPath $p
    if ($sig.Status -ne 'Valid') {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $signScript -Exe $p | Out-Null
    }
}
$cfg = @{
    GameDir = $game; TargetDll = $null; SourceDll = $Fsr4Dll; StageDir = $null
    PollMs = 40; KeepTimestamps = $true; RestoreOnExit = $true; AutoStart = $false
    Variants = @(@{ Name = '4.1.1b'; Path = $Fsr4Dll })
} | ConvertTo-Json -Depth 4
Set-Content -LiteralPath (Join-Path $run 'config.json') -Value $cfg -Encoding UTF8
Remove-Item -LiteralPath (Join-Path $run 'state.json') -ErrorAction SilentlyContinue

function Get-Len([string]$p) { if (Test-Path -LiteralPath $p) { (Get-Item -LiteralPath $p).Length } else { -1 } }
function Get-Sha([string]$p) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() }

$origLen = Get-Len $target
$origSha = Get-Sha $target
$fsrLen  = Get-Len $Fsr4Dll
$fsrSha  = Get-Sha $Fsr4Dll
Write-Host ("baseline {0:N0} B  fsr4 {1:N0} B" -f $origLen, $fsrLen)

function Wait-Len([string]$p, [long]$want, [int]$timeoutMs) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $timeoutMs) {
        if ((Get-Len $p) -eq $want) { return $sw.ElapsedMilliseconds }
        Start-Sleep -Milliseconds 10
    }
    return -1
}

function Start-NoShell([string]$exePath, [string]$argLine) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exePath
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    return [System.Diagnostics.Process]::Start($psi)
}
# ---------- T1: watch mode, swap at launch, restore at exit ----------
$watcher = Start-NoShell (Join-Path $run 'XiaoXiFSR4Swap.exe') '--watch'
Start-Sleep -Milliseconds 1500

$fake = Start-NoShell $shipping ""
$t0 = [DateTime]::UtcNow
$ms = Wait-Len $target $fsrLen 8000
$lat = [int](([DateTime]::UtcNow - $t0).TotalMilliseconds)
Check 'T1 swap on launch' ($ms -ge 0 -and (Get-Sha $target) -eq $fsrSha) ("swapped in {0} ms (detect->on-disk)" -f $lat)

$fake.WaitForExit(15000) | Out-Null
$back = Wait-Len $target $origLen 15000
Check 'T1 restore on exit' ($back -ge 0 -and (Get-Sha $target) -eq $origSha) ("restored after {0} ms" -f $back)

Stop-Process -Id $watcher.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

# ---------- T2: crash while swapped -> auto recovery on next start ----------
$watcher2 = Start-NoShell (Join-Path $run 'XiaoXiFSR4Swap.exe') '--watch'
Start-Sleep -Milliseconds 1200
$fake2 = Start-NoShell $shipping ""
$ms2 = Wait-Len $target $fsrLen 8000
Stop-Process -Id $watcher2.Id -Force -ErrorAction SilentlyContinue   # hard crash, no restore
$fake2.WaitForExit(15000) | Out-Null
Start-Sleep -Milliseconds 300
$leftSwapped = ((Get-Len $target) -eq $fsrLen)
$out = & (Join-Path $run 'XiaoXiFSR4Swap.exe') --status 2>&1 | Out-String
$recovered = ((Get-Len $target) -eq $origLen) -and ((Get-Sha $target) -eq $origSha)
Check 'T2 crash recovery' ($ms2 -ge 0 -and $leftSwapped -and $recovered) ("left swapped={0}, after --status restored={1}" -f $leftSwapped, $recovered)

# ---------- T3: locked target must fail cleanly ----------
$lock = [System.IO.File]::Open($target, 'Open', 'Read', 'None')
$code = -1
try {
    & (Join-Path $run 'XiaoXiFSR4Swap.exe') --swap 2>&1 | Out-Null
    $code = $LASTEXITCODE
}
finally { $lock.Close() }
$stillOrig = ((Get-Len $target) -eq $origLen)
Check 'T3 locked target handled' ($stillOrig -and ($code -ne 0)) ("target untouched, cli exit code $code")

# ---------- T4: swap + restore round trip through CLI ----------
$sw1 = & (Join-Path $run 'XiaoXiFSR4Swap.exe') --swap 2>&1 | Out-String
$afterSwap = ((Get-Len $target) -eq $fsrLen)
$sw2 = & (Join-Path $run 'XiaoXiFSR4Swap.exe') --restore 2>&1 | Out-String
$afterRestore = ((Get-Len $target) -eq $origLen) -and ((Get-Sha $target) -eq $origSha)
Check 'T4 CLI swap/restore' ($afterSwap -and $afterRestore) ("swap={0} restore={1}" -f $afterSwap, $afterRestore)

# ---------- T5: idempotent restore when already original ----------
$sw3 = & (Join-Path $run 'XiaoXiFSR4Swap.exe') --restore 2>&1 | Out-String
$stillOk = ((Get-Sha $target) -eq $origSha)
Check 'T5 restore is idempotent' $stillOk ("hash unchanged")

# ---------- T7: swap delay from config ----------
$cfgText = Get-Content (Join-Path $run 'config.json') -Raw
$cfgObj = $cfgText | ConvertFrom-Json
$cfgObj | Add-Member -NotePropertyName SwapDelayMs -NotePropertyValue 1200 -Force
$cfgObj | Add-Member -NotePropertyName RestoreDelayMs -NotePropertyValue 300 -Force
$cfgObj | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $run 'config.json') -Encoding UTF8
Remove-Item (Join-Path $run 'state.json') -Force -ErrorAction SilentlyContinue

$watcher3 = Start-NoShell (Join-Path $run 'XiaoXiFSR4Swap.exe') '--watch'
Start-Sleep -Milliseconds 1200
$fake3 = Start-NoShell $shipping ""
$t3 = [DateTime]::UtcNow
$ms3 = Wait-Len $target $fsrLen 12000
$lat3 = [int](([DateTime]::UtcNow - $t3).TotalMilliseconds)
Check 'T7 swap delay honored' (($lat3 -ge 1150) -and ($ms3 -ge 0)) ("swapped after {0} ms (config delay 1200 ms)" -f $lat3)
$fake3.WaitForExit(15000) | Out-Null
$back3 = Wait-Len $target $origLen 15000
Stop-Process -Id $watcher3.Id -Force -ErrorAction SilentlyContinue
Check 'T7 delayed run restored' ($back3 -ge 0) ("restored {0} ms after exit" -f $back3)

$cfgObj.SwapDelayMs = 0
$cfgObj | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $run 'config.json') -Encoding UTF8

# ---------- T6: icon resource ----------
Add-Type -AssemblyName System.Drawing
$icoPath = Join-Path $Root 'src\app.ico'
$iconOk = $false
try {
    $ic = New-Object System.Drawing.Icon $icoPath, (New-Object System.Drawing.Size 32, 32)
    $small = New-Object System.Drawing.Icon $icoPath, (New-Object System.Drawing.Size 16, 16)
    $iconOk = ($ic.Width -eq 32 -and $small.Width -eq 16)
    $ic.Dispose(); $small.Dispose()
} catch { $iconOk = $false }
$exeIconOk = (Get-Item -LiteralPath $exe).Length -gt 500000
Check 'T6 icon embedded' ($iconOk -and $exeIconOk) ("ico 32/16 readable, exe size {0:N0}" -f (Get-Item -LiteralPath $exe).Length)

# ---------- summary ----------
$fail = @($results | Where-Object { -not $_.Ok })
Write-Host ''
Write-Host ("==== {0} checks, {1} failed ====" -f $results.Count, $fail.Count)
if ($fail.Count -gt 0) { exit 1 } else { exit 0 }
