<#
.SYNOPSIS
  Build Petri for Windows: a portable .zip and an .msi installer.

.DESCRIPTION
  Run from anywhere:   powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1

  Produces, in dist\package\:
    Petri-<version>-windows-x64.zip   portable: unzip anywhere and run petri.exe
    Petri-<version>-windows-x64.msi   per-user installer (no admin prompt)

  Needs: Rust (stable, MSVC toolchain). For the .msi, also the WiX Toolset v4+
  `wix` command (`dotnet tool install --global wix`). WiX v7 asks you to accept
  its Open Source Maintenance Fee EULA once: `wix eula accept wix7`. That is
  your agreement to make, so this script never accepts it for you.

.PARAMETER SkipMsi
  Build only the portable zip.
#>
param([switch]$SkipMsi)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $repo

$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
Write-Host "Building Petri $version" -ForegroundColor Cyan

cargo build --release
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

# .cargo/config.toml points the target dir at dist/
$exe = Join-Path $repo 'dist\release\petri.exe'
$out = Join-Path $repo 'dist\package'
New-Item -ItemType Directory -Force $out | Out-Null

# the icon is drawn by the app itself, so ask it for one
$icon = Join-Path $out 'petri.ico'
& $exe --export-icon $icon
if ($LASTEXITCODE -ne 0) { throw "could not export the icon" }

# ---- portable zip
$stage = Join-Path $out "Petri-$version"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory $stage | Out-Null
Copy-Item $exe $stage
Copy-Item LICENSE (Join-Path $stage 'LICENSE.txt')
Copy-Item NOTICE (Join-Path $stage 'NOTICE.txt')
@"
Petri $version - portable

Run petri.exe. To pin it: start it, right-click its taskbar icon, "Pin to taskbar".
Data is kept in %LOCALAPPDATA%\Petri (set PETRI_HOME to change that).
To add Petri to "Open with": petri.exe --register   (--unregister undoes it)
To see what else to install:  petri.exe doctor
Keep petri.exe in a folder of its own, not loose in Downloads.

Official source: https://github.com/PyMite6941/petri
"@ | Out-File -Encoding utf8 (Join-Path $stage 'README.txt')
$zip = Join-Path $out "Petri-$version-windows-x64.zip"
Remove-Item $zip -ErrorAction SilentlyContinue
Compress-Archive -Path "$stage\*" -DestinationPath $zip
Remove-Item -Recurse -Force $stage
Write-Host "  portable  $zip" -ForegroundColor Green

# ---- installer
if ($SkipMsi) { return }
if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    Write-Warning "wix not found - skipping the .msi. Install it with: dotnet tool install --global wix"
    return
}
$msi = Join-Path $out "Petri-$version-windows-x64.msi"
wix build "$PSScriptRoot\Petri.wxs" `
    -arch x64 `
    -d "Version=$version" `
    -d "ExePath=$exe" `
    -d "IconPath=$icon" `
    -d "RepoRoot=$repo" `
    -o $msi
if ($LASTEXITCODE -ne 0) {
    throw "wix build failed. If it mentions the EULA, run 'wix eula accept wix7' once (after reading it) and try again."
}
Remove-Item (Join-Path $out '*.wixpdb') -ErrorAction SilentlyContinue
Write-Host "  installer $msi" -ForegroundColor Green
