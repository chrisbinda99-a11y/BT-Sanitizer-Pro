// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const INSTANCE_ID_REGEX = /^[A-Za-z0-9\\&_\-{}.]+$/;
const OEM_INF_REGEX = /^oem\d+\.inf$/i;
const ALLOWED_SERVICES = new Set([
  'bthserv',
  'BTAGService',
  'DeviceAssociationService',
  'Audiosrv',
]);
const ALLOWED_KEY_SIZES = new Set([7, 16]);

function sanitizeInstanceId(rawId) {
  if (typeof rawId !== 'string') {
    throw new Error('Ungültige PnP-Instance-ID (kein String).');
  }
  const trimmed = rawId.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 260 ||
    trimmed.includes('..') ||
    !INSTANCE_ID_REGEX.test(trimmed)
  ) {
    throw new Error(`Abgelehnte PnP-Instance-ID (Sicherheitsprüfung): ${rawId}`);
  }
  return trimmed;
}

function sanitizeOemInf(rawInf) {
  if (typeof rawInf !== 'string' || !OEM_INF_REGEX.test(rawInf.trim())) {
    throw new Error(`Ungültiger OEM-Treibername: ${String(rawInf)}`);
  }
  return rawInf.trim().toLowerCase();
}

function sanitizeComPort(port) {
  const num = Number(port);
  if (!Number.isInteger(num) || num < 3 || num > 256) {
    throw new Error(`Ungültiger oder geschützter COM-Port: ${String(port)}`);
  }
  return num;
}

function sanitizeServiceName(name) {
  if (typeof name !== 'string' || !ALLOWED_SERVICES.has(name)) {
    throw new Error(`Nicht zugelassener Windows-Dienst: ${String(name)}`);
  }
  return name;
}

function nowStamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function folderStamp() {
  return nowStamp().replace(' ', '_').replace(/:/g, '-');
}

async function runSafeCommand(executable, args, timeoutMs = 25000) {
  try {
    const { stdout, stderr } = await execFileAsync(executable, args, {
      windowsHide: true,
      timeout: timeoutMs,
      encoding: 'utf8',
    });
    const combined = `${stdout || ''}${stderr ? `\n${stderr}` : ''}`.trim();
    return {
      returnCode: 0,
      output: combined || 'Erfolgreich ausgeführt (Exit-Code 0).',
      command: `${executable} ${args.join(' ')}`,
    };
  } catch (err) {
    const returnCode = typeof err.code === 'number' ? err.code : 1;
    const output = `${err.stdout || ''}\n${err.stderr || err.message || ''}`.trim();
    return {
      returnCode,
      output: output || 'Befehl fehlgeschlagen.',
      command: `${executable} ${args.join(' ')}`,
    };
  }
}

async function runPowerShellEncoded(scriptText, timeoutMs = 30000) {
  const encoded = Buffer.from(scriptText, 'utf16le').toString('base64');
  return runSafeCommand(
    'powershell.exe',
    ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
    timeoutMs
  );
}

async function checkIsAdmin() {
  if (process.platform !== 'win32') return false;
  const res = await runSafeCommand('fltmc.exe', [], 5000);
  return res.returnCode === 0;
}

function resolveBackupsRoot(baseDir) {
  const root = path.resolve(baseDir || process.cwd(), 'backups');
  if (!fs.existsSync(root)) {
    fs.mkdirSync(root, { recursive: true });
  }
  return root;
}

async function createMandatoryBackup(baseDir, reason, dryRun, snapshotPayload) {
  const backupsRoot = resolveBackupsRoot(baseDir);
  const stamp = folderStamp();
  const targetDir = path.resolve(backupsRoot, stamp);
  if (!targetDir.startsWith(backupsRoot + path.sep)) {
    throw new Error('Ungültiger Backup-Zielpfad.');
  }

  const logs = [];
  if (dryRun) {
    logs.push({
      timestamp: nowStamp(),
      command: `[DRY-RUN] reg.exe export COM Name Arbiter & BTHPORT -> backups/${stamp}/`,
      returnCode: 0,
      mode: 'DRY-RUN',
      output: `Simulation: Backup-Ordner backups/${stamp} würde vor der Schreibaktion erstellt.`,
    });
    return { folderName: `backups/${stamp}`, targetDir, logs, restorePointStatus: 'simulated' };
  }

  fs.mkdirSync(targetDir, { recursive: true });
  fs.writeFileSync(
    path.join(targetDir, 'pre_repair_snapshot.json'),
    JSON.stringify({ exportedAt: nowStamp(), reason, ...(snapshotPayload || {}) }, null, 2),
    'utf8'
  );

  const regTargets = [
    ['HKLM\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter', 'com_name_arbiter.reg'],
    ['HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices', 'bthport_devices.reg'],
    ['HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters', 'bthle_parameters.reg'],
    ['HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth', 'bluetooth_policies.reg'],
  ];

  for (const [regKey, fileName] of regTargets) {
    const outFile = path.join(targetDir, fileName);
    const res = await runSafeCommand('reg.exe', ['export', regKey, outFile, '/y']);
    logs.push({
      timestamp: nowStamp(),
      command: res.command,
      returnCode: res.returnCode,
      mode: res.returnCode === 0 ? 'BACKUP' : 'WARN',
      output:
        res.returnCode === 0
          ? `Registry-Backup gespeichert: ${fileName}`
          : `Schlüssel nicht vorhanden oder übersprungen (${fileName})`,
    });
  }

  const safeReason = String(reason || 'Reparatur').replace(/[^A-Za-z0-9ÄÖÜäöüß _-]/g, '').slice(0, 48);
  const psCheckpoint = `Checkpoint-Computer -Description 'BT-Sanitizer Pro: ${safeReason}' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop`;
  const cpRes = await runPowerShellEncoded(psCheckpoint, 45000);
  const restorePointStatus = cpRes.returnCode === 0 ? 'created' : 'skipped_disabled';
  logs.push({
    timestamp: nowStamp(),
    command: 'Checkpoint-Computer -RestorePointType MODIFY_SETTINGS',
    returnCode: cpRes.returnCode,
    mode: cpRes.returnCode === 0 ? 'BACKUP' : 'WARN',
    output:
      cpRes.returnCode === 0
        ? 'Windows-Systemwiederherstellungspunkt erstellt.'
        : 'Computerschutz deaktiviert oder 24h-Limit aktiv — .reg & JSON-Snapshot vollständig gesichert.',
  });

  return { folderName: `backups/${stamp}`, targetDir, logs, restorePointStatus };
}

async function scanWindowsSystem() {
  if (process.platform !== 'win32') {
    return { supported: false, reason: 'Live-Windows-Scan benötigt Windows 10 oder 11.' };
  }

  const isAdmin = await checkIsAdmin();
  const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$pnp = Get-PnpDevice | Where-Object {
  $_.Class -in @('Bluetooth','AudioEndpoint','MEDIA','HIDClass','Net','Ports') -and (
    $_.Class -eq 'Bluetooth' -or
    $_.InstanceId -match 'BTHENUM|BTHLE|BTHMODEM|MS_BTHPAN' -or
    ($_.FriendlyName -match 'Bluetooth' -and $_.Class -in @('AudioEndpoint','MEDIA'))
  )
} | Select-Object FriendlyName, InstanceId, Class, Status, Present, Problem

$comdbBytes = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter' -Name 'ComDB').ComDB
$serialComm = Get-ItemProperty -Path 'HKLM:\\HARDWARE\\DEVICEMAP\\SERIALCOMM'
$serialMap = @{}
if ($serialComm) {
  $serialComm.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
    $serialMap[$_.Value] = $_.Name
  }
}

$policyPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth'
$pol = if (Test-Path $policyPath) { Get-ItemProperty -Path $policyPath } else { $null }

$svcs = @('bthserv','BTAGService','DeviceAssociationService','Audiosrv') | ForEach-Object {
  $s = Get-Service -Name $_
  if ($s) {
    [PSCustomObject]@{ name = $s.Name; displayName = $s.DisplayName; status = $s.Status.ToString(); startType = $s.StartType.ToString() }
  }
}

$events = Get-WinEvent -FilterHashtable @{
  LogName='System'
  ProviderName=@('BTHUSB','BTHPORT','BTHLE','DeviceSetupManager')
  Level=@(1,2,3,4)
} -MaxEvents 25 | Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message

[PSCustomObject]@{
  pnp = @($pnp)
  comdb = if ($comdbBytes) { @($comdbBytes) } else { @() }
  serialMap = $serialMap
  services = @($svcs)
  events = @($events)
  policy = if ($pol) {
    [PSCustomObject]@{
      enableMinimumEncryptionKeySize = [int]($pol.EnableMinimumEncryptionKeySize -as [int])
      minimumEncryptionKeySize = [int]($pol.MinimumEncryptionKeySize -as [int])
      allowDiscoverableMode = if ($null -ne $pol.AllowDiscoverableMode) { [int]$pol.AllowDiscoverableMode } else { 1 }
      allowAdvertising = if ($null -ne $pol.AllowAdvertising) { [int]$pol.AllowAdvertising } else { 1 }
      allowPrepairing = if ($null -ne $pol.AllowPrepairing) { [int]$pol.AllowPrepairing } else { 1 }
      allowPromptedProximalConnections = if ($null -ne $pol.AllowPromptedProximalConnections) { [int]$pol.AllowPromptedProximalConnections } else { 1 }
    }
  } else {
    $null
  }
} | ConvertTo-Json -Depth 5 -Compress
`;

  const res = await runPowerShellEncoded(psScript, 35000);
  const drvRes = await runSafeCommand('pnputil.exe', ['/enum-drivers'], 20000);
  let parsed = {};
  try {
    parsed = JSON.parse(res.output || '{}');
  } catch {
    parsed = {};
  }

  return {
    supported: true,
    isAdmin,
    timestamp: nowStamp(),
    rawDriversOutput: drvRes.output,
    scanData: parsed,
    log: {
      timestamp: nowStamp(),
      command: 'Get-PnpDevice + ComDB + Services + Policies + pnputil /enum-drivers',
      returnCode: res.returnCode,
      mode: 'SCAN',
      output: `Live-Windows-Scan abgeschlossen (Admin=${isAdmin ? 'Ja' : 'Nein'}).`,
    },
  };
}

async function runRepair(baseDir, request) {
  const dryRun = Boolean(request && request.dryRun);
  const logs = [];

  if (process.platform !== 'win32') {
    return {
      success: false,
      dryRun,
      logs: [
        {
          timestamp: nowStamp(),
          command: 'platform-check',
          returnCode: 1,
          mode: 'WARN',
          output: 'Lokale Windows-Reparaturen benötigen Windows 10 oder 11.',
        },
      ],
      summary: 'Nur unter Windows ausführbar.',
    };
  }

  const isAdmin = await checkIsAdmin();
  if (!dryRun && !isAdmin) {
    return {
      success: false,
      dryRun,
      logs: [
        {
          timestamp: nowStamp(),
          command: 'fltmc.exe (UAC-Prüfung)',
          returnCode: 5,
          mode: 'WARN',
          output: 'Administratorrechte erforderlich. Bitte App als Administrator starten oder Dry-Run verwenden.',
        },
      ],
      summary: 'Fehlende UAC-Administratorrechte.',
    };
  }

  const backup = await createMandatoryBackup(
    baseDir,
    request.reason || 'BT-Sanitizer-Reparatur',
    dryRun,
    { request }
  );
  logs.push(...backup.logs);

  const actions = Array.isArray(request.actions) ? request.actions : [];
  let executedCount = 0;

  for (const act of actions) {
    if (!act || typeof act !== 'object') continue;

    if (act.type === 'remove_device') {
      const id = sanitizeInstanceId(act.instanceId);
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] pnputil.exe /remove-device "${id}"`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: Verwaiste PnP-Instanz ${id} würde entfernt.`,
        });
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/remove-device', id]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      }
      executedCount++;
    } else if (act.type === 'restart_device') {
      const id = sanitizeInstanceId(act.instanceId);
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] pnputil.exe /restart-device "${id}"`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: Gerät ${id} würde neu gestartet.`,
        });
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/restart-device', id]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      }
      executedCount++;
    } else if (act.type === 'enable_device') {
      const id = sanitizeInstanceId(act.instanceId);
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] pnputil.exe /enable-device "${id}"`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: Gerät ${id} würde aktiviert.`,
        });
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/enable-device', id]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      }
      executedCount++;
    } else if (act.type === 'scan_devices') {
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: '[DRY-RUN] pnputil.exe /scan-devices',
          returnCode: 0,
          mode: 'DRY-RUN',
          output: 'Simuliert: PnP-Hardware-Rescan würde ausgeführt.',
        });
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/scan-devices']);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      }
      executedCount++;
    } else if (act.type === 'delete_driver') {
      const inf = sanitizeOemInf(act.publishedName);
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] pnputil.exe /delete-driver ${inf}`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: Veraltetes Treiberpaket ${inf} würde ohne /force entfernt.`,
        });
      } else {
        // Strikt ohne /force
        const res = await runSafeCommand('pnputil.exe', ['/delete-driver', inf]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      }
      executedCount++;
    } else if (act.type === 'service_restart') {
      const svc = sanitizeServiceName(act.serviceName);
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] sc.exe stop ${svc} && sc.exe start ${svc}`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: Dienst ${svc} würde sauber neu gestartet.`,
        });
      } else {
        await runSafeCommand('sc.exe', ['stop', svc]);
        const res = await runSafeCommand('sc.exe', ['start', svc]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      }
      executedCount++;
    } else if (act.type === 'clear_com_ports') {
      const ports = Array.isArray(act.ports) ? act.ports.map(sanitizeComPort) : [];
      if (ports.length > 0) {
        const portList = ports.join(',');
        if (dryRun) {
          logs.push({
            timestamp: nowStamp(),
            command: `[DRY-RUN] ComDB Clear Bits [${ports.map((p) => `COM${p}`).join(', ')}]`,
            returnCode: 0,
            mode: 'DRY-RUN',
            output: `Simuliert: ComDB-Bits für ${ports.length} verwaiste BT-Ports würden zurückgesetzt.`,
          });
        } else {
          const psCom = `
$arbiter = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter'
$serial = Get-ItemProperty -Path 'HKLM:\\HARDWARE\\DEVICEMAP\\SERIALCOMM' -ErrorAction SilentlyContinue
$active = @{}
if ($serial) {
  $serial.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $active[$_.Value.ToUpper()] = $true }
}
$raw = [byte[]](Get-ItemProperty -Path $arbiter -Name 'ComDB').ComDB
foreach ($p in @(${portList})) {
  if ($p -le 2 -or $active.ContainsKey("COM$p")) { continue }
  $b = [math]::Floor(($p - 1) / 8)
  $bit = ($p - 1) % 8
  if ($b -lt $raw.Length) { $raw[$b] = $raw[$b] -band (-bnot (1 -shl $bit)) }
}
Set-ItemProperty -Path $arbiter -Name 'ComDB' -Value $raw -Type Binary
`;
          const res = await runPowerShellEncoded(psCom);
          logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        }
        executedCount++;
      }
    } else if (act.type === 'harden_security') {
      const keySize = Number(act.keySize) === 7 ? 7 : 16;
      if (!ALLOWED_KEY_SIZES.has(keySize)) {
        throw new Error('Ungültige Schlüssellänge.');
      }
      const policyKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth';
      const pairs = [
        ['EnableMinimumEncryptionKeySize', '1'],
        ['MinimumEncryptionKeySize', String(keySize)],
        ['AllowDiscoverableMode', act.disableDiscoverable === false ? '1' : '0'],
        ['AllowAdvertising', act.disableAdvertising === false ? '1' : '0'],
        ['AllowPrepairing', act.disablePrepairing === false ? '1' : '0'],
        ['AllowPromptedProximalConnections', act.disableProximal === false ? '1' : '0'],
      ];
      for (const [valName, valData] of pairs) {
        if (dryRun) {
          logs.push({
            timestamp: nowStamp(),
            command: `[DRY-RUN] reg.exe add "${policyKey}" /v ${valName} /t REG_DWORD /d ${valData} /f`,
            returnCode: 0,
            mode: 'DRY-RUN',
            output: `Simuliert: NIST/Anti-KNOB-Policy ${valName}=${valData}.`,
          });
        } else {
          const res = await runSafeCommand('reg.exe', [
            'add',
            policyKey,
            '/v',
            valName,
            '/t',
            'REG_DWORD',
            '/d',
            valData,
            '/f',
          ]);
          logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        }
      }
      executedCount++;
    }
  }

  return {
    success: true,
    dryRun,
    backupFolder: backup.folderName,
    restorePointStatus: backup.restorePointStatus,
    executedCount,
    logs,
    summary: dryRun
      ? `Dry-Run: ${executedCount} Reparatur-Aktion(en) simuliert.`
      : `${executedCount} Reparatur-Aktion(en) ausgeführt (Backup: ${backup.folderName}).`,
  };
}

async function rollbackSecurity(baseDir, options) {
  const dryRun = Boolean(options && options.dryRun);
  const logs = [];
  if (process.platform !== 'win32') {
    return { success: false, dryRun, logs, summary: 'Nur unter Windows ausführbar.' };
  }
  const backup = await createMandatoryBackup(baseDir, 'Security-Policy-Rollback', dryRun, {});
  logs.push(...backup.logs);

  const policyKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth';
  const names = [
    'EnableMinimumEncryptionKeySize',
    'MinimumEncryptionKeySize',
    'AllowDiscoverableMode',
    'AllowAdvertising',
    'AllowPrepairing',
    'AllowPromptedProximalConnections',
  ];

  for (const name of names) {
    if (dryRun) {
      logs.push({
        timestamp: nowStamp(),
        command: `[DRY-RUN] reg.exe delete "${policyKey}" /v ${name} /f`,
        returnCode: 0,
        mode: 'DRY-RUN',
        output: `Simuliert: Policy-Schlüssel ${name} würde auf Windows-Standard zurückgesetzt.`,
      });
    } else {
      const res = await runSafeCommand('reg.exe', ['delete', policyKey, '/v', name, '/f']);
      logs.push({
        timestamp: nowStamp(),
        command: res.command,
        returnCode: res.returnCode,
        mode: 'LIVE',
        output:
          res.returnCode === 0
            ? `Zurückgesetzt auf Windows-Standard: ${name}`
            : `Bereits Windows-Standard: ${name}`,
      });
    }
  }

  return {
    success: true,
    dryRun,
    backupFolder: backup.folderName,
    logs,
    summary: dryRun
      ? 'Dry-Run: Security-Rollback auf Windows-Standard simuliert.'
      : 'Security-Policies sauber auf Windows-Standard zurückgesetzt.',
  };
}

module.exports = {
  sanitizeInstanceId,
  sanitizeOemInf,
  sanitizeComPort,
  sanitizeServiceName,
  checkIsAdmin,
  resolveBackupsRoot,
  scanWindowsSystem,
  runRepair,
  rollbackSecurity,
};
