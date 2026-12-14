#requires -Version 5.1
<#
.SYNOPSIS
  1-Klick Windows-EXE-Generator (Electron + electron-builder Portable EXE).
#>
$ErrorActionPreference = "Stop"

$env:Path = "C:\Program Files\nodejs;$env:Path"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location -Path "$ProjectRoot"
$DistExeDir = Join-Path "$ProjectRoot" "dist_exe"

Write-Host "=== Windows-EXE-Build gestartet in: $ProjectRoot ===" -ForegroundColor Cyan

# Laufende App-Prozesse aus dist_exe bzw. mit App-Namen sauber beenden
Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ProcessName -like "BT-Sanitizer*" -or
    ($_.Path -and $_.Path -like "$DistExeDir*")
} | ForEach-Object {
    Write-Host "Beende blockierenden Prozess: $($_.ProcessName) (PID $($_.Id))..." -ForegroundColor DarkYellow
    Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
}

# Altes dist_exe Verzeichnis mit Retry-Schleife entfernen (Schutz gegen EBUSY)
if (Test-Path "$DistExeDir") {
    Write-Host "[0/4] Bereinige vorheriges dist_exe-Verzeichnis..." -ForegroundColor Yellow
    $Cleaned = $false
    for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
        try {
            Remove-Item -Path "$DistExeDir" -Recurse -Force -ErrorAction Stop
            $Cleaned = $true
            break
        } catch {
            if ($Attempt -lt 3) {
                Write-Host "  Versuch $Attempt/3 fehlgeschlagen (Datei noch gesperrt). Warte 2 Sekunden..." -ForegroundColor DarkYellow
                Start-Sleep -Seconds 2
            }
        }
    }
    if (-not $Cleaned -or (Test-Path "$DistExeDir")) {
        Write-Host ""
        Write-Host "[FEHLER] Der Ordner 'dist_exe' konnte nicht geloescht werden (resource busy / EBUSY)." -ForegroundColor Red
        Write-Host "Moegliche Ursachen: Ein geoeffnetes Windows-Explorer-Fenster in 'dist_exe', OneDrive-Synchronisierung oder Windows Defender." -ForegroundColor Yellow
        Write-Host "Loesung: Bitte alle Explorer-Fenster in 'dist_exe' schliessen oder den Projektordner aus OneDrive/Desktop z. B. nach C:\build verschieben." -ForegroundColor Yellow
        throw "dist_exe ist weiterhin gesperrt (EBUSY)."
    }
}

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

foreach ($DocName in @("LICENSE", "THIRD_PARTY_LICENSES.md", "PRIVACY.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "README.md")) {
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
