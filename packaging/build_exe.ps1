#requires -Version 5.1
<#
.SYNOPSIS
  1-Klick Windows-EXE-Generator (Electron + electron-builder Portable EXE).
#>
$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -Path "$ProjectRoot"

Write-Host "=== Windows-EXE-Build gestartet in: $ProjectRoot ===" -ForegroundColor Cyan

Write-Host "[1/4] Installiere Abhaengigkeiten (npm install --legacy-peer-deps)..." -ForegroundColor Yellow
& npm install --legacy-peer-deps
if ($LASTEXITCODE -ne 0) {
    throw "npm install --legacy-peer-deps ist fehlgeschlagen (Exit-Code $LASTEXITCODE)."
}

Write-Host "[2/4] Baue Web-App und portable Windows-.exe (npm run build:exe)..." -ForegroundColor Yellow
& npm run build:exe
if ($LASTEXITCODE -ne 0) {
    throw "npm run build:exe ist fehlgeschlagen (Exit-Code $LASTEXITCODE)."
}

$DistExeDir = Join-Path "$ProjectRoot" "dist_exe"
if (-not (Test-Path "$DistExeDir")) {
    throw "Ausgabeordner dist_exe wurde nicht gefunden: $DistExeDir"
}

$ExeFiles = Get-ChildItem -Path "$DistExeDir" -Filter "*.exe" -File
if ($ExeFiles.Count -eq 0) {
    throw "Keine .exe-Datei im Ausgabeordner gefunden: $DistExeDir"
}

Write-Host "[3/4] Erzeuge SHA256SUMS.txt und kopiere Begleitdokumente..." -ForegroundColor Yellow
$SumLines = @()
foreach ($Exe in $ExeFiles) {
    $HashObj = Get-FileHash -Path "$($Exe.FullName)" -Algorithm SHA256
    $SumLines += "$($HashObj.Hash.ToLowerInvariant())  $($Exe.Name)"
}
$ShaFile = Join-Path "$DistExeDir" "SHA256SUMS.txt"
Set-Content -Path "$ShaFile" -Value $SumLines -Encoding UTF8

foreach ($DocName in @("LICENSE", "THIRD_PARTY_LICENSES.md", "PRIVACY.md", "README.md")) {
    $SrcDoc = Join-Path "$ProjectRoot" "$DocName"
    if (Test-Path "$SrcDoc") {
        Copy-Item -Path "$SrcDoc" -Destination (Join-Path "$DistExeDir" "$DocName") -Force
    }
}

Write-Host "[4/4] Fertig! Ausgabeordner wird im Windows-Explorer geoeffnet:" -ForegroundColor Green
foreach ($Exe in $ExeFiles) {
    $SizeMb = [Math]::Round($Exe.Length / 1MB, 2)
    Write-Host "  - $($Exe.Name) ($SizeMb MB)" -ForegroundColor Green
}
Write-Host "  - SHA256SUMS.txt" -ForegroundColor DarkGray

Start-Process explorer.exe "`"$DistExeDir`""
