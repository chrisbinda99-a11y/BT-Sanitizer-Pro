# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
# https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

<#
.SYNOPSIS
    Sauberes Release-Build-, Hygiene- & Zero-PII-Pruefskript fuer BT-Sanitizer Pro (sanizer).
.DESCRIPTION
    1. Bereinigt temporaere Laufzeit-, Backup-, Log- und Build-Artefakte vor dem Build.
    2. Prueft den gesamten Quellcode-Baum auf versehentliche PII, E-Mail-Adressen,
       hardkodierte Benutzerpfade (C:\Users\...) oder private Hostnamen.
    3. Fuehrt Lint, Unit-Tests und den sauberen Windows-EXE-Build aus.
    4. Berechnet SHA256SUMS.txt fuer alle erzeugten Release-Artefakte.
#>
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [switch]$IncludeInnoSetup
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$env:Path = "C:\Program Files\nodejs;$env:Path"
$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RootDir

Write-Host "=== BT-Sanitizer Pro — Release-Hygiene & Clean Build ===" -ForegroundColor Cyan

# 1. Temporaere Verzeichnisse & Artefakte bereinigen
$CleanupDirs = @('backups', 'logs', 'build', 'dist', 'dist_exe', '__pycache__')
foreach ($Dir in $CleanupDirs) {
    $Target = Join-Path $RootDir $Dir
    if (Test-Path $Target) {
        Write-Host "[CLEAN] Entferne $Dir ..." -ForegroundColor Yellow
        for ($Attempt = 1; $Attempt -le 3; $Attempt++) {
            try {
                Remove-Item -Path $Target -Recurse -Force -ErrorAction Stop
                break
            } catch {
                if ($Attempt -eq 3) {
                    throw "Ordner '$Dir' ist gesperrt (z. B. Explorer, OneDrive oder Defender). Bitte schliessen oder Projekt nach C:\build verschieben."
                }
                Start-Sleep -Seconds 2
            }
        }
    }
}

Get-ChildItem -Path $RootDir -Include *.reg, *.log -File -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "[CLEAN] Entferne temporaere Datei $($_.Name)" -ForegroundColor Yellow
    Remove-Item -Path $_.FullName -Force -ErrorAction SilentlyContinue
}

# 2. Zero-PII-, Pfad- und Secret-Pruefung vor dem Build
Write-Host "[AUDIT] Starte Zero-PII- und Pfad-Scanner ..." -ForegroundColor Cyan

$AtChar = [char]64
$EmailPattern = "[A-Za-z0-9._%+-]+" + $AtChar + "[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
$UserPathPattern = "C:\\Users\\[A-Za-z0-9._-]+"
$SecretPattern = "(AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{36}|sk-[0-9A-Za-z]{32,})"

$SkipDirs = @('node_modules', '.git', 'dist', 'dist_exe', 'backups', 'logs', '.playwright-cli', '.aistudio')
$SkipExts = @('.ico', '.png', '.jpg', '.jpeg', '.exe', '.dll', '.zip', '.lock')
$Violations = New-Object System.Collections.Generic.List[string]

$SourceFiles = Get-ChildItem -Path $RootDir -Recurse -File -ErrorAction SilentlyContinue | Where-Object {
    $Rel = $_.FullName.Substring($RootDir.Length).TrimStart('\', '/')
    $TopDir = ($Rel -split '[\\/]')[0]
    ($SkipDirs -notcontains $TopDir) -and
    ($SkipExts -notcontains $_.Extension.ToLowerInvariant()) -and
    ($_.Name -ne 'package-lock.json') -and
    ($_.Name -ne 'build_release.ps1')
}

foreach ($File in $SourceFiles) {
    $Content = Get-Content -Path $File.FullName -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    if ([string]::IsNullOrEmpty($Content)) { continue }
    $RelPath = $File.FullName.Substring($RootDir.Length).TrimStart('\', '/')

    if ($Content -match $EmailPattern) {
        $Violations.Add("[E-MAIL] $RelPath")
    }
    if ($Content -match $UserPathPattern) {
        $Violations.Add("[USER-PATH] $RelPath")
    }
    if ($Content -match $SecretPattern) {
        $Violations.Add("[SECRET] $RelPath")
    }
}

if ($Violations.Count -gt 0) {
    Write-Host "FEHLER: Zero-PII-Pruefung fehlgeschlagen!" -ForegroundColor Red
    $Violations | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host "[OK] Zero-PII- und Pfad-Pruefung bestanden (0 Treffer)." -ForegroundColor Green

if ($SkipBuild) {
    Write-Host "[INFO] -SkipBuild aktiv — Build uebersprungen." -ForegroundColor Yellow
    exit 0
}

# 3. Abhaengigkeiten, Lint, Tests & Clean-Build
Write-Host "[BUILD] Installiere Abhaengigkeiten & pruefe Tests ..." -ForegroundColor Cyan
npm install --legacy-peer-deps
if ($LASTEXITCODE -ne 0) { throw "npm install fehlgeschlagen." }

npm run lint
if ($LASTEXITCODE -ne 0) { throw "TypeScript-Lint fehlgeschlagen." }

npm test
if ($LASTEXITCODE -ne 0) { throw "Unit-Tests fehlgeschlagen." }

Write-Host "[BUILD] Erzeuge portable Windows-.exe ..." -ForegroundColor Cyan
npm run build:exe
if ($LASTEXITCODE -ne 0) { throw "npm run build:exe fehlgeschlagen." }

# Optional: Inno Setup Installer kompilieren
if ($IncludeInnoSetup) {
    $Iscc = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if (-not $Iscc -and (Test-Path "C:\Program Files (x86)\Inno Setup 6\ISCC.exe")) {
        $Iscc = Get-Item "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
    }
    if ($Iscc) {
        Write-Host "[SETUP] Kompiliere Inno Setup Installer ..." -ForegroundColor Cyan
        & $Iscc.FullName (Join-Path $RootDir "packaging\installer.iss")
        if ($LASTEXITCODE -ne 0) { throw "Inno Setup fehlgeschlagen." }
    } else {
        Write-Host "[WARN] Inno Setup (ISCC.exe) nicht gefunden — Installer uebersprungen." -ForegroundColor Yellow
    }
}

# 4. SHA-256 Pruefsummen erstellen
$DistExeDir = Join-Path $RootDir "dist_exe"
if (Test-Path $DistExeDir) {
    $ExeFiles = Get-ChildItem -Path $DistExeDir -Filter *.exe -File
    $SumLines = @()
    foreach ($Exe in $ExeFiles) {
        $Hash = (Get-FileHash -Path $Exe.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $SumLines += "$Hash  $($Exe.Name)"
    }
    $SumFile = Join-Path $DistExeDir "SHA256SUMS.txt"
    $SumLines | Set-Content -Path $SumFile -Encoding UTF8
    Write-Host "[OK] Pruefsummen geschrieben: $SumFile" -ForegroundColor Green
    $SumLines | ForEach-Object { Write-Host "  $_" -ForegroundColor Gray }
}

Write-Host "=== Release-Build erfolgreich abgeschlossen ===" -ForegroundColor Green
