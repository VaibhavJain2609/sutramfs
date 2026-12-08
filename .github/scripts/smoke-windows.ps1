# Install the NSIS build silently, launch it, check the sidecar lifecycle, uninstall.
#   smoke-windows.ps1 -Installer <setup.exe> -Out <dir> [-Label <name>]
param(
  [Parameter(Mandatory)] [string] $Installer,
  [Parameter(Mandatory)] [string] $Out,
  [string] $Label = 'windows'
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

function Get-Sidecar {
  Get-CimInstance Win32_Process -Filter "Name = 'sutramfsd.exe'" |
    Where-Object { $_.CommandLine -match '--listen 127\.0\.0\.1:(\d+)' }
}

if (Get-Sidecar) { throw 'A sutramfsd sidecar is already running before the test starts' }

$setup = Start-Process -FilePath $Installer -ArgumentList '/S' -Wait -PassThru
if ($setup.ExitCode -ne 0) { throw "Installer exited with $($setup.ExitCode)" }

$installDir = Join-Path $env:LOCALAPPDATA 'SUTRAM-FS'
Get-ChildItem -Recurse $installDir | Select-Object FullName, Length | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
$app = Get-ChildItem $installDir -Filter *.exe |
  Where-Object { $_.Name -notmatch '^(uninstall|sutramfsd)' } | Select-Object -First 1
if (-not $app) { throw "No app executable in $installDir" }
if (-not (Test-Path (Join-Path $installDir 'sutramfsd.exe'))) { throw 'sutramfsd.exe was not installed next to the app' }

$proc = Start-Process -FilePath $app.FullName -PassThru
$sidecar = $null
for ($i = 0; $i -lt 60 -and -not $sidecar; $i++) {
  if ($proc.HasExited) { throw "App exited with $($proc.ExitCode) before spawning the sidecar" }
  Start-Sleep -Seconds 1
  $sidecar = Get-Sidecar | Select-Object -First 1
}
if (-not $sidecar) { throw 'No sidecar after 60s' }
$port = [int]([regex]::Match($sidecar.CommandLine, '--listen 127\.0\.0\.1:(\d+)').Groups[1].Value)
$listening = $null
for ($i = 0; $i -lt 30 -and -not $listening; $i++) {
  $listening = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue |
    Where-Object OwningProcess -eq $sidecar.ProcessId
  if (-not $listening) { Start-Sleep -Seconds 1 }
}
if (-not $listening) { throw "Sidecar $($sidecar.ProcessId) is not listening on $port" }
Write-Host "App $($proc.Id), sidecar $($sidecar.ProcessId) listening on 127.0.0.1:$port"

# Let WebView2 paint, then capture the screen.
Start-Sleep -Seconds 15
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
[System.Drawing.Graphics]::FromImage($bmp).CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$bmp.Save((Join-Path $Out "$Label.png"), [System.Drawing.Imaging.ImageFormat]::Png)

# Graceful close of the main window must take the sidecar down with the app.
$proc.Refresh()
if (-not $proc.CloseMainWindow()) { throw 'App has no main window to close' }
if (-not $proc.WaitForExit(20000)) { throw 'App did not exit within 20s of closing its window' }
$gone = $false
for ($i = 0; $i -lt 15 -and -not $gone; $i++) {
  $gone = -not (Get-Process -Id $sidecar.ProcessId -ErrorAction SilentlyContinue)
  if (-not $gone) { Start-Sleep -Seconds 1 }
}
if (-not $gone) {
  Stop-Process -Id $sidecar.ProcessId -Force
  throw "Sidecar $($sidecar.ProcessId) outlived the app after a window close"
}
Write-Host 'Sidecar exited after the window closed'

$uninstaller = Join-Path $installDir 'uninstall.exe'
if (Test-Path $uninstaller) {
  Start-Process -FilePath $uninstaller -ArgumentList '/S' -Wait
}
