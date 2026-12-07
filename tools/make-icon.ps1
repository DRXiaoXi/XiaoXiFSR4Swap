# make-icon.ps1 -- build a multi-size app.ico (16..256, all DIB entries) from a square JPG/PNG.
# ASCII only on purpose: Windows PowerShell 5.1 reads .ps1 in the ANSI codepage unless the file has a BOM.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\make-icon.ps1 [-Source <img>] [-Out <ico>]
param(
    [string]$Source = 'C:\Users\XiaoXi\.dsh\attachments\v1\objects\82\822e701f9ceea4d9253550f39b20cd449368d80861c46a57ca7fdc9d3a29c24c',
    [string]$Out    = (Join-Path (Split-Path -Parent $PSScriptRoot) 'src\app.ico')
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

if (-not (Test-Path -LiteralPath $Source)) { throw "source image not found: $Source" }

$sizes = 16, 20, 24, 32, 40, 48, 64, 96, 128, 256

# wide crop for large sizes, tight face crop for tiny sizes so 16px still reads as a character
$cropBig   = New-Object System.Drawing.Rectangle 190, 150, 700, 700
$cropSmall = New-Object System.Drawing.Rectangle 280, 340, 480, 480

$srcBmp = [System.Drawing.Bitmap]::FromFile($Source)

function New-Square([System.Drawing.Rectangle]$crop, [int]$size) {
    $dst = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($dst)
    try {
        $g.InterpolationMode  = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g.PixelOffsetMode    = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
        $g.SmoothingMode      = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $g.Clear([System.Drawing.Color]::Transparent)
        $destRect = New-Object System.Drawing.Rectangle 0, 0, $size, $size
        $g.DrawImage($srcBmp, $destRect, $crop, [System.Drawing.GraphicsUnit]::Pixel)
    } finally { $g.Dispose() }
    return $dst
}

$bitmaps = @{}
foreach ($s in $sizes) {
    $crop = $cropBig
    if ($s -lt 96) { $crop = $cropSmall }
    $bitmaps[$s] = New-Square $crop $s
}

# ---- build DIB payloads ----
$payloads = @()
foreach ($s in $sizes) {
    $bmp = $bitmaps[$s]
    $rowBytes = $s * 4
    $andRow   = [int]([math]::Floor(($s + 31) / 32) * 4)
    $maskSize = $andRow * $s
    $imgSize  = $rowBytes * $s

    $px = New-Object System.IO.MemoryStream
    $pw = New-Object System.IO.BinaryWriter $px

    # BITMAPINFOHEADER (biHeight is doubled: XOR bitmap + AND mask)
    $pw.Write([uint32]40)
    $pw.Write([int32]$s)
    $pw.Write([int32]($s * 2))
    $pw.Write([uint16]1)
    $pw.Write([uint16]32)
    $pw.Write([uint32]0)
    $pw.Write([uint32]($imgSize + $maskSize))
    $pw.Write([int32]0)
    $pw.Write([int32]0)
    $pw.Write([uint32]0)
    $pw.Write([uint32]0)
    if ($px.Length -ne 40) { throw "header size $($px.Length) for $s px, expected 40" }

    for ($y = $s - 1; $y -ge 0; $y--) {
        for ($x = 0; $x -lt $s; $x++) {
            $c = $bmp.GetPixel($x, $y)
            $pw.Write([byte]$c.B)
            $pw.Write([byte]$c.G)
            $pw.Write([byte]$c.R)
            $pw.Write([byte]$c.A)
        }
    }
    $pw.Write((New-Object byte[] $maskSize))
    $pw.Flush()

    $total = 40 + $imgSize + $maskSize
    if ($px.Length -ne $total) { throw "payload size $($px.Length) for $s px, expected $total" }
    $payloads += ,($px.ToArray())
    $pw.Dispose()
    $px.Dispose()
}

# ---- assemble the ICO container ----
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter $ms
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$sizes.Count)

$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]
    $data = $payloads[$i]
    $dim = $s
    if ($s -ge 256) { $dim = 0 }
    $bw.Write([byte]$dim)
    $bw.Write([byte]$dim)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]32)
    $bw.Write([uint32]$data.Length)
    $bw.Write([uint32]$offset)
    $offset += $data.Length
}
foreach ($data in $payloads) { $bw.Write($data) }
$bw.Flush()

$outDir = Split-Path -Parent $Out
if (-not (Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
[System.IO.File]::WriteAllBytes($Out, $ms.ToArray())
$bw.Dispose()
$ms.Dispose()
foreach ($b in $bitmaps.Values) { $b.Dispose() }
$srcBmp.Dispose()

# ---- read back to verify ----
$len = (Get-Item -LiteralPath $Out).Length
Write-Host ("OK  -> {0} ({1:N0} bytes)" -f $Out, $len)
foreach ($s in $sizes) {
    $ic = New-Object System.Drawing.Icon $Out, (New-Object System.Drawing.Size $s, $s)
    Write-Host ("    request {0,3}px -> got {1}x{2}" -f $s, $ic.Width, $ic.Height)
    $ic.Dispose()
}
