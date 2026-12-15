// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import {
  sanitizeComPortNumber,
  sanitizeOemInfName,
  sanitizePnpInstanceId,
} from '../engine/bluetoothLogic';
import { SystemState } from '../engine/types';

export interface RepairScriptOptions {
  includeModule1Ghosts: boolean;
  includeModule2ComDb: boolean;
  includeModule3AudioAndPairing: boolean;
  includeModule4ProblemCodes: boolean;
  includeModule5DriverStore: boolean;
  includeModule6SecurityHardening: boolean;
  keySize: 7 | 16;
  disableHandsFreeConflict: boolean;
  disableDiscoverable: boolean;
  disableAdvertising: boolean;
  disablePrepairing: boolean;
  disableProximal: boolean;
  unlockedHidIds?: string[];
}

export const DEFAULT_REPAIR_SCRIPT_OPTIONS: RepairScriptOptions = {
  includeModule1Ghosts: true,
  includeModule2ComDb: true,
  includeModule3AudioAndPairing: true,
  includeModule4ProblemCodes: true,
  includeModule5DriverStore: true,
  includeModule6SecurityHardening: true,
  keySize: 16,
  disableHandsFreeConflict: false,
  disableDiscoverable: true,
  disableAdvertising: true,
  disablePrepairing: true,
  disableProximal: true,
};

function safePsLiteral(value: string): string {
  return value.replace(/'/g, "''");
}

export function generateRepairPowerShellScript(
  state: SystemState,
  options: RepairScriptOptions = DEFAULT_REPAIR_SCRIPT_OPTIONS
): string {
  const unlockedSet = new Set(options.unlockedHidIds ?? []);

  const ghostInstanceIds = state.devices
    .filter(
      (d) =>
        d.status === 'ghost' &&
        (!d.isActiveInputDevice || unlockedSet.has(d.id))
    )
    .map((d) => sanitizePnpInstanceId(d.instanceId));

  const restartInstanceIds = state.devices
    .filter((d) => d.problemCode === 43 || d.problemCode === 10 || d.problemCode === 31)
    .map((d) => sanitizePnpInstanceId(d.instanceId));

  const enableInstanceIds = state.devices
    .filter((d) => d.problemCode === 22)
    .map((d) => sanitizePnpInstanceId(d.instanceId));

  const orphanComPorts = state.comPorts
    .filter((c) => c.isOrphanedBlocked)
    .map((c) => sanitizeComPortNumber(c.portNumber));

  const outdatedOemInfs = state.driverPackages
    .filter((p) => !p.inUse && p.isOutdatedDuplicate)
    .map((p) => sanitizeOemInfName(p.publishedName));

  const keySize = options.keySize === 7 ? 7 : 16;

  const ghostArrayLiteral = ghostInstanceIds
    .map((id) => `    '${safePsLiteral(id)}'`)
    .join(",\n");
  const restartArrayLiteral = restartInstanceIds
    .map((id) => `    '${safePsLiteral(id)}'`)
    .join(",\n");
  const enableArrayLiteral = enableInstanceIds
    .map((id) => `    '${safePsLiteral(id)}'`)
    .join(",\n");
  const comArrayLiteral = orphanComPorts.join(', ');
  const driverArrayLiteral = outdatedOemInfs
    .map((inf) => `    '${safePsLiteral(inf)}'`)
    .join(",\n");

  const lines: string[] = [
    '<#',
    'SPDX-License-Identifier: MIT',
    'Copyright (c) 2026 Tiktakticus',
    'https://github.com/chrisbinda99-a11y/bt-sanitizer-pro',
    '',
    '.SYNOPSIS',
    '  BT-Sanitizer Pro — 1-Klick Live-AutoFix-Skript (BT-Sanitizer-AutoFix.ps1)',
    '  Führt alle Reparaturen unter Windows 10 / 11 standardmäßig sofort LIVE mit automatischer UAC-Elevation aus.',
    '',
    '.PARAMETER DryRun',
    '  Optionale Simulation ohne Schreiboperationen auf Registry, PnP oder Dienste.',
    '',
    '.PARAMETER RollbackSecurity',
    '  Setzt die Bluetooth-Sicherheits-Policies unter',
    '  HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth auf Windows-Standard zurück.',
    '',
    '.EXAMPLE',
    '  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\BT-Sanitizer-AutoFix.ps1',
    '  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\BT-Sanitizer-AutoFix.ps1 -DryRun',
    '  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\BT-Sanitizer-AutoFix.ps1 -RollbackSecurity',
    '#>',
    '',
    '#requires -Version 5.1',
    '[CmdletBinding()]',
    'param(',
    '    [switch]$DryRun,',
    '    [switch]$RollbackSecurity',
    ')',
    '',
    "$ErrorActionPreference = 'Stop'",
    '',
    '# ---------------------------------------------------------------------------',
    '# 0. Automatische UAC-Administrator-Elevation',
    '# ---------------------------------------------------------------------------',
    '$CurrentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()',
    '$Principal = New-Object Security.Principal.WindowsPrincipal($CurrentIdentity)',
    '$IsAdmin = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)',
    '',
    'if (-not $IsAdmin) {',
    '    Write-Host "[UAC] Starte BT-Sanitizer-AutoFix.ps1 automatisch mit Administratorrechten..." -ForegroundColor Cyan',
    "    $ArgList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('\"' + $PSCommandPath + '\"'))",
    "    if ($DryRun) { $ArgList += '-DryRun' }",
    "    if ($RollbackSecurity) { $ArgList += '-RollbackSecurity' }",
    "    Start-Process -FilePath 'powershell.exe' -ArgumentList $ArgList -Verb RunAs",
    '    exit 0',
    '}',
    '',
    "$Timestamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'",
    "$SanizerRoot = Join-Path $env:LOCALAPPDATA 'Sanizer'",
    '$BackupDir = Join-Path $SanizerRoot ("backups\\" + $Timestamp)',
    "$PolicyKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth'",
    '',
    'Write-Host "=== BT-Sanitizer Pro 1-Klick Live-AutoFix ===" -ForegroundColor Cyan',
    'Write-Host ("Modus: " + ($(if ($DryRun) { \'DRY-RUN (Optionale Simulation)\' } elseif ($RollbackSecurity) { \'ROLLBACK SECURITY\' } else { \'LIVE-AUTO-FIX (Standard)\' }))) -ForegroundColor Green',
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 7 (Vorab-Pflicht): Registry-Backups & Systemwiederherstellungspunkt',
    '# ---------------------------------------------------------------------------',
    'function Invoke-MandatoryBackup {',
    '    param([string]$Reason)',
    '    if ($DryRun) {',
    '        Write-Host "[DRY-RUN] Würde Backup-Ordner anlegen: $BackupDir" -ForegroundColor Yellow',
    '        return',
    '    }',
    '    New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null',
    '    $ExportTargets = @(',
    "        @{ Key = 'HKLM\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter'; File = 'com_name_arbiter.reg' },",
    "        @{ Key = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices'; File = 'bthport_devices.reg' },",
    "        @{ Key = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters'; File = 'bthle_parameters.reg' },",
    "        @{ Key = $PolicyKey; File = 'bluetooth_policies.reg' }",
    '    )',
    '    foreach ($t in $ExportTargets) {',
    '        $OutFile = Join-Path $BackupDir $t.File',
    '        & reg.exe export $t.Key $OutFile /y 2>$null | Out-Null',
    '    }',
    '    $Snapshot = [PSCustomObject]@{',
    "        exportedAt = (Get-Date).ToString('o')",
    '        reason = $Reason',
    '        devicesBefore = @(Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | Select-Object FriendlyName, InstanceId, Status, Problem)',
    '    }',
    "    $Snapshot | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $BackupDir 'pre_repair_snapshot.json') -Encoding UTF8",
    '',
    '    try {',
    '        Checkpoint-Computer -Description ("BT-Sanitizer Pro: " + $Reason) -RestorePointType \'MODIFY_SETTINGS\' -ErrorAction Stop',
    '        Write-Host "[BACKUP] Systemwiederherstellungspunkt + .reg-Exporte in $BackupDir gesichert." -ForegroundColor Green',
    '    } catch {',
    '        Write-Host "[BACKUP] .reg-Exporte & JSON-Snapshot in $BackupDir gesichert (Computerschutz deaktiviert/24h-Limit)." -ForegroundColor DarkYellow',
    '    }',
    '}',
    '',
    '# ---------------------------------------------------------------------------',
    '# 1-Klick Security-Rollback Option',
    '# ---------------------------------------------------------------------------',
    'if ($RollbackSecurity) {',
    "    Invoke-MandatoryBackup -Reason 'Security-Policy-Rollback'",
    '    $PolicyNames = @(',
    "        'EnableMinimumEncryptionKeySize',",
    "        'MinimumEncryptionKeySize',",
    "        'AllowDiscoverableMode',",
    "        'AllowAdvertising',",
    "        'AllowPrepairing',",
    "        'AllowPromptedProximalConnections'",
    '    )',
    '    foreach ($Name in $PolicyNames) {',
    '        if ($DryRun) {',
    '            Write-Host ("[DRY-RUN] reg.exe delete " + $PolicyKey + " /v " + $Name + " /f") -ForegroundColor Yellow',
    '        } else {',
    '            & reg.exe delete $PolicyKey /v $Name /f 2>$null | Out-Null',
    '            Write-Host "[ROLLBACK] Zurückgesetzt auf Windows-Standard: $Name" -ForegroundColor Green',
    '        }',
    '    }',
    '    exit 0',
    '}',
    '',
    '# ---------------------------------------------------------------------------',
    '# Vorher-Status erfassen (Modul 7 Verifikation)',
    '# ---------------------------------------------------------------------------',
    "$BeforeDevices = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Class -eq 'Bluetooth' -or $_.InstanceId -match 'BTHENUM|BTHLE' })",
    "$BeforeGhosts = @($BeforeDevices | Where-Object { -not $_.Present -or $_.Status -eq 'Unknown' }).Count",
    "$BeforeFaulty = @($BeforeDevices | Where-Object { $_.Problem -ne 0 -and $_.Status -ne 'OK' }).Count",
    '',
    "Invoke-MandatoryBackup -Reason 'BT-Sanitizer-Pro-Live-AutoFix'",
  ];

  // Modul 1
  lines.push(
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 1: Ghost- & Phantom-Geräte entfernen (HID-Schutz aktiv)',
    '# ---------------------------------------------------------------------------'
  );
  if (options.includeModule1Ghosts) {
    lines.push(
      'Write-Host "`n[Modul 1] Entferne verwaiste Ghost-/Unplugged-Instanzen (inkl. Live-Scan)..." -ForegroundColor Cyan',
      '$StaticGhostIds = @(',
      ghostArrayLiteral,
      ')',
      "$LiveGhostIds = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { ($_.Class -eq 'Bluetooth' -or $_.InstanceId -match 'BTHENUM|BTHLE|MMDEVAPI') -and (-not $_.Present -or $_.Status -eq 'Unknown') -and -not ($_.Class -eq 'HIDClass' -and $_.Status -eq 'OK' -and $_.Present) } | Select-Object -ExpandProperty InstanceId)",
      '$GhostInstanceIds = @($StaticGhostIds + $LiveGhostIds | Where-Object { $_ } | Select-Object -Unique)',
      'foreach ($InstId in $GhostInstanceIds) {',
      "    if ($InstId -notmatch '^[A-Za-z0-9\\\\&_\\-{}.]+$') { continue }",
      '    if ($DryRun) {',
      '        Write-Host ("[DRY-RUN] pnputil.exe /remove-device " + $InstId) -ForegroundColor Yellow',
      '    } else {',
      '        & pnputil.exe /remove-device $InstId | Out-Host',
      '    }',
      '}'
    );
  } else {
    lines.push('# Modul 1 deaktiviert durch Export-Auswahl');
  }

  // Modul 2
  lines.push(
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 2: Verwaiste BT-SPP ComDB-Bits freigeben (COM1/2 & SERIALCOMM geschützt)',
    '# ---------------------------------------------------------------------------'
  );
  if (options.includeModule2ComDb) {
    lines.push(
      'Write-Host "`n[Modul 2] Bereinige verwaiste BT-SPP ComDB-Reservierungen..." -ForegroundColor Cyan',
      `$OrphanComPorts = @(${comArrayLiteral})`,
      'if ($OrphanComPorts.Count -gt 0) {',
      "    $ArbiterPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter'",
      "    $SerialComm = Get-ItemProperty -Path 'HKLM:\\HARDWARE\\DEVICEMAP\\SERIALCOMM' -ErrorAction SilentlyContinue",
      '    $ActiveComMap = @{}',
      '    if ($SerialComm) {',
      "        $SerialComm.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {",
      '            $ActiveComMap[$_.Value.ToString().ToUpper()] = $true',
      '        }',
      '    }',
      '    if ($DryRun) {',
      '        Write-Host ("[DRY-RUN] Würde ComDB-Bits bereinigen für: " + (($OrphanComPorts | ForEach-Object { "COM$_" }) -join \', \')) -ForegroundColor Yellow',
      '    } else {',
      "        $RawComDb = [byte[]](Get-ItemProperty -Path $ArbiterPath -Name 'ComDB').ComDB",
      '        foreach ($Port in $OrphanComPorts) {',
      '            if ($Port -le 2 -or $ActiveComMap.ContainsKey("COM$Port")) {',
      '                Write-Host "[SCHUTZ] COM$Port ist aktiv oder Systemport — übersprungen." -ForegroundColor DarkYellow',
      '                continue',
      '            }',
      '            $ByteIndex = [math]::Floor(($Port - 1) / 8)',
      '            $BitIndex = ($Port - 1) % 8',
      '            if ($ByteIndex -lt $RawComDb.Length) {',
      '                $RawComDb[$ByteIndex] = $RawComDb[$ByteIndex] -band (-bnot (1 -shl $BitIndex))',
      '                Write-Host "[OK] COM$Port in ComDB freigegeben." -ForegroundColor Green',
      '            }',
      '        }',
      "        Set-ItemProperty -Path $ArbiterPath -Name 'ComDB' -Value $RawComDb -Type Binary",
      '    }',
      '}'
    );
  } else {
    lines.push('# Modul 2 deaktiviert durch Export-Auswahl');
  }

  // Modul 3
  lines.push(
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 3: Bluetooth-Audio, HFP/SCO-Option & Pairing-Loop-Dienste neu starten',
    '# ---------------------------------------------------------------------------'
  );
  if (options.includeModule3AudioAndPairing) {
    lines.push(
      'Write-Host "`n[Modul 3] Stabilisiere Audio-Endpunkte, Pairing-Caches & Dienste..." -ForegroundColor Cyan'
    );
    if (options.disableHandsFreeConflict) {
      lines.push(
        'if ($DryRun) {',
        '    Write-Host \'[DRY-RUN] reg.exe add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\HandsFree" /v SCOEnabled /t REG_DWORD /d 0 /f\' -ForegroundColor Yellow',
        '} else {',
        '    & reg.exe add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\HandsFree" /v SCOEnabled /t REG_DWORD /d 0 /f | Out-Null',
        "    Write-Host '[OK] Hands-Free SCO-Konflikt deaktiviert (SCOEnabled=0).' -ForegroundColor Green",
        '}'
      );
    }
    lines.push(
      "$OrderedServices = @('bthserv', 'BthAvctpSvc', 'BTAGService', 'DeviceAssociationService', 'Audiosrv')",
      'foreach ($SvcName in $OrderedServices) {',
      '    if ($DryRun) {',
      '        Write-Host "[DRY-RUN] Restart-Service $SvcName + StopPending-Guard + WaitForStatus(\'Running\', 10s)" -ForegroundColor Yellow',
      '    } else {',
      '        $svc = Get-Service -Name $SvcName -ErrorAction SilentlyContinue',
      '        if ($null -eq $svc) { continue }',
      '        if ($svc.StartType -eq [System.ServiceProcess.ServiceStartMode]::Disabled) {',
      '            Set-Service -Name $SvcName -StartupType Manual -ErrorAction SilentlyContinue',
      '        }',
      '        if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {',
      '            Stop-Service -Name $SvcName -Force -ErrorAction SilentlyContinue',
      '            try { $svc.WaitForStatus(\'Stopped\', [TimeSpan]::FromSeconds(10)) } catch {}',
      '            $svc.Refresh()',
      '        }',
      '        if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {',
      '            try { $svc.WaitForStatus(\'Stopped\', [TimeSpan]::FromSeconds(5)) } catch {}',
      '            $svc.Refresh()',
      '        }',
      '        $RecoveredPid = $null',
      '        if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {',
      '            $CimSvc = Get-CimInstance Win32_Service -Filter ("Name=\'" + $SvcName + "\'") -ErrorAction SilentlyContinue',
      '            $SvcPid = if ($CimSvc) { [int]$CimSvc.ProcessId } else { 0 }',
      '            $SharedSvcs = if ($SvcPid -gt 0) { @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { [int]$_.ProcessId -eq $SvcPid }) } else { @() }',
      '            if ($SvcPid -gt 0 -and $SharedSvcs.Count -eq 1) {',
      '                Stop-Process -Id $SvcPid -Force -ErrorAction SilentlyContinue',
      '                Start-Sleep -Milliseconds 1500',
      '                try { $svc.WaitForStatus(\'Stopped\', [TimeSpan]::FromSeconds(5)) } catch {}',
      '                $svc.Refresh()',
      '                $RecoveredPid = $SvcPid',
      '            } elseif ($SvcPid -gt 0 -and $SharedSvcs.Count -gt 1) {',
      '                Write-Host "[WARN_MANUAL] $SvcName hängt in geteiltem svchost (PID=$SvcPid) — Neustart erforderlich" -ForegroundColor Yellow',
      '                continue',
      '            }',
      '        }',
      '        Start-Service -Name $SvcName -ErrorAction SilentlyContinue',
      '        $svc.Refresh()',
      '        try {',
      '            $svc.WaitForStatus(\'Running\', [TimeSpan]::FromSeconds(10))',
      '            if ($RecoveredPid) {',
      '                Write-Host "[LIVE] Hung StopPending PID=$RecoveredPid isoliert beendet -> $SvcName neu gestartet -> Running" -ForegroundColor Green',
      '            } else {',
      '                Write-Host "[OK] Dienst deterministisch gestartet & verifiziert (Running): $SvcName" -ForegroundColor Green',
      '            }',
      '        } catch {',
      '            $svc.Refresh()',
      '            Write-Host "[WARN] Dienst $SvcName erreichte Running nicht innerhalb von 10s (Status=$($svc.Status), StartType=$($svc.StartType))." -ForegroundColor Yellow',
      '        }',
      '    }',
      '}'
    );
  } else {
    lines.push('# Modul 3 deaktiviert durch Export-Auswahl');
  }

  // Modul 4
  lines.push(
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 4: Automatisierte Problemcode-Heilung (Code 10/22/28/31/43) & USB Power',
    '# ---------------------------------------------------------------------------'
  );
  if (options.includeModule4ProblemCodes) {
    lines.push(
      'Write-Host "`n[Modul 4] Heile aktive Geräte-Problemcodes & deaktiviere USB Selective Suspend..." -ForegroundColor Cyan',
      '$EnableIds = @(',
      enableArrayLiteral,
      ')',
      'foreach ($InstId in $EnableIds) {',
      "    if ($InstId -notmatch '^[A-Za-z0-9\\\\&_\\-{}.]+$') { continue }",
      '    if ($DryRun) {',
      '        Write-Host ("[DRY-RUN] pnputil.exe /enable-device " + $InstId) -ForegroundColor Yellow',
      '    } else {',
      '        & pnputil.exe /enable-device $InstId | Out-Host',
      '    }',
      '}',
      '$RestartIds = @(',
      restartArrayLiteral,
      ')',
      'foreach ($InstId in $RestartIds) {',
      "    if ($InstId -notmatch '^[A-Za-z0-9\\\\&_\\-{}.]+$') { continue }",
      '    if ($DryRun) {',
      '        Write-Host ("[DRY-RUN] AllowIdleIrpInD3=0 & pnputil.exe /restart-device " + $InstId) -ForegroundColor Yellow',
      '    } else {',
      "        $UsbParamPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\' + $InstId + '\\Device Parameters'",
      '        if (Test-Path $UsbParamPath) {',
      "            Set-ItemProperty -Path $UsbParamPath -Name 'AllowIdleIrpInD3' -Value 0 -Type DWord -ErrorAction SilentlyContinue",
      "            Set-ItemProperty -Path $UsbParamPath -Name 'SelectiveSuspendEnabled' -Value 0 -Type DWord -ErrorAction SilentlyContinue",
      '        }',
      '        & pnputil.exe /restart-device $InstId | Out-Host',
      '    }',
      '}',
      'if ($DryRun) {',
      '    Write-Host "[DRY-RUN] pnputil.exe /scan-devices" -ForegroundColor Yellow',
      '} else {',
      '    & pnputil.exe /scan-devices | Out-Host',
      '}'
    );
  } else {
    lines.push('# Modul 4 deaktiviert durch Export-Auswahl');
  }

  // Modul 5
  lines.push(
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 5: DriverStore-Hygiene (strikt OHNE /force)',
    '# ---------------------------------------------------------------------------'
  );
  if (options.includeModule5DriverStore) {
    lines.push(
      'Write-Host "`n[Modul 5] Entferne veraltete unbenutzte Treiberpakete (ohne /force)..." -ForegroundColor Cyan',
      '$OutdatedInfs = @(',
      driverArrayLiteral,
      ')',
      'foreach ($Inf in $OutdatedInfs) {',
      "    if ($Inf -notmatch '^oem\\d+\\.inf$') { continue }",
      '    if ($DryRun) {',
      '        Write-Host "[DRY-RUN] pnputil.exe /delete-driver $Inf" -ForegroundColor Yellow',
      '    } else {',
      '        & pnputil.exe /delete-driver $Inf | Out-Host',
      '    }',
      '}'
    );
  } else {
    lines.push('# Modul 5 deaktiviert durch Export-Auswahl');
  }

  // Modul 6
  lines.push(
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 6: Wissenschaftliches Security-Hardening (NIST SP 800-121 / Anti-KNOB)',
    '# ---------------------------------------------------------------------------'
  );
  if (options.includeModule6SecurityHardening) {
    lines.push(
      `Write-Host "\`n[Modul 6] Wende Bluetooth Security-Hardening (${keySize * 8}-Bit) an..." -ForegroundColor Cyan`,
      '$Policies = @(',
      "    @{ Name = 'EnableMinimumEncryptionKeySize'; Val = 1 },",
      `    @{ Name = 'MinimumEncryptionKeySize'; Val = ${keySize} },`,
      `    @{ Name = 'AllowDiscoverableMode'; Val = ${options.disableDiscoverable ? 0 : 1} },`,
      `    @{ Name = 'AllowAdvertising'; Val = ${options.disableAdvertising ? 0 : 1} },`,
      `    @{ Name = 'AllowPrepairing'; Val = ${options.disablePrepairing ? 0 : 1} },`,
      `    @{ Name = 'AllowPromptedProximalConnections'; Val = ${options.disableProximal ? 0 : 1} }`,
      ')',
      'foreach ($Pol in $Policies) {',
      '    if ($DryRun) {',
      '        Write-Host ("[DRY-RUN] reg.exe add " + $PolicyKey + " /v " + $Pol.Name + " /t REG_DWORD /d " + $Pol.Val + " /f") -ForegroundColor Yellow',
      '    } else {',
      '        & reg.exe add $PolicyKey /v $Pol.Name /t REG_DWORD /d $Pol.Val /f | Out-Null',
      '        Write-Host "[HARDENING] $($Pol.Name) = $($Pol.Val)" -ForegroundColor Green',
      '    }',
      '}'
    );
  } else {
    lines.push('# Modul 6 deaktiviert durch Export-Auswahl');
  }

  // Modul 7 Verifikation
  lines.push(
    '',
    '# ---------------------------------------------------------------------------',
    '# Modul 7: PnP- & Audio-Handle-Settle-Phase (3000 ms) + Nachher-Re-Scan',
    '# ---------------------------------------------------------------------------',
    'if (-not $DryRun) {',
    '    Write-Host "`n[Modul 7] Warte 3000 ms (PnP- & A2DP/AVRCP/HFP-Handle-Settle-Phase)..." -ForegroundColor Cyan',
    '    Start-Sleep -Milliseconds 3000',
    '}',
    "$AfterDevices = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.Class -eq 'Bluetooth' -or $_.InstanceId -match 'BTHENUM|BTHLE' })",
    "$AfterGhosts = @($AfterDevices | Where-Object { -not $_.Present -or $_.Status -eq 'Unknown' }).Count",
    "$AfterFaulty = @($AfterDevices | Where-Object { $_.Problem -ne 0 -and $_.Status -ne 'OK' }).Count",
    '',
    'Write-Host "`n=== Vorher-Nachher-Verifikation abgeschlossen ===" -ForegroundColor Cyan',
    'Write-Host ("Ghosts:     $BeforeGhosts -> $AfterGhosts") -ForegroundColor Green',
    'Write-Host ("Fehlerhaft: $BeforeFaulty -> $AfterFaulty") -ForegroundColor Green',
    'if (-not $DryRun) {',
    '    Write-Host ("Backup gespeichert unter: $BackupDir") -ForegroundColor Gray',
    '}'
  );

  return lines.join('\n') + '\n';
}
