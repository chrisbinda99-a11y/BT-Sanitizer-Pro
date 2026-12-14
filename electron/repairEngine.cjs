// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

const { execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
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
const TASK_NAME = '\\SanizerAutoGuard';
const POLICY_REG_KEY = 'HKLM\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth';

const UTF8_PS_PREAMBLE = [
  '[Console]::OutputEncoding = [System.Text.Encoding]::UTF8',
  '$OutputEncoding = [System.Text.Encoding]::UTF8',
].join('; ') + '; ';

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

/**
 * Windows-compliant runtime directories under %LOCALAPPDATA%\Sanizer
 * (never writes runtime artifacts into C:\Program Files).
 */
function resolveSanizerDataRoot(customBaseDir) {
  if (customBaseDir) {
    const resolved = path.resolve(customBaseDir);
    fs.mkdirSync(resolved, { recursive: true });
    return resolved;
  }
  const localAppData =
    process.env.LOCALAPPDATA ||
    (process.platform === 'win32'
      ? path.join(os.homedir(), 'AppData', 'Local')
      : path.join(os.homedir(), '.local', 'share'));
  const root = path.resolve(localAppData, 'Sanizer');
  fs.mkdirSync(root, { recursive: true });
  return root;
}

function resolveBackupsRoot(customBaseDir) {
  const root = path.join(resolveSanizerDataRoot(customBaseDir), 'backups');
  fs.mkdirSync(root, { recursive: true });
  return root;
}

function resolveLogsRoot(customBaseDir) {
  const root = path.join(resolveSanizerDataRoot(customBaseDir), 'logs');
  fs.mkdirSync(root, { recursive: true });
  return root;
}

function resolveConfigPath(customBaseDir) {
  return path.join(resolveSanizerDataRoot(customBaseDir), 'config.json');
}

function appendAuditLogFile(customBaseDir, entries) {
  try {
    const logsRoot = resolveLogsRoot(customBaseDir);
    const day = nowStamp().slice(0, 10);
    const logFile = path.join(logsRoot, `sanizer-${day}.log`);
    const lines = entries.map(
      (e) =>
        `[${e.timestamp || nowStamp()}] [${e.mode || 'INFO'}] RC=${e.returnCode ?? 0} | ${e.command} :: ${e.output}`
    );
    fs.appendFileSync(logFile, lines.join('\n') + '\n', 'utf8');
    return logFile;
  } catch {
    return null;
  }
}

function getLatestLogFile(customBaseDir) {
  const logsRoot = resolveLogsRoot(customBaseDir);
  if (!fs.existsSync(logsRoot)) return null;
  const files = fs
    .readdirSync(logsRoot)
    .filter((f) => f.endsWith('.log'))
    .sort()
    .reverse();
  return files.length > 0 ? path.join(logsRoot, files[0]) : null;
}

async function runSafeCommand(executable, args, timeoutMs = 25000) {
  try {
    const { stdout, stderr } = await execFileAsync(executable, args, {
      windowsHide: true,
      timeout: timeoutMs,
      encoding: 'utf8',
      maxBuffer: 10 * 1024 * 1024,
    });
    const outClean = (stdout || '').trim();
    const errClean = (stderr || '').trim();
    const combined = errClean ? `${outClean}\n[STDERR] ${errClean}`.trim() : outClean;
    return {
      returnCode: 0,
      stdout: outClean,
      stderr: errClean,
      output: combined || 'Erfolgreich ausgeführt (Exit-Code 0).',
      command: `${executable} ${args.join(' ')}`,
    };
  } catch (err) {
    const returnCode = typeof err.code === 'number' ? err.code : 1;
    const outClean = (err.stdout || '').trim();
    const errClean = (err.stderr || err.message || '').trim();
    const combined = `${outClean}${errClean ? `\n[STDERR] ${errClean}` : ''}`.trim();
    return {
      returnCode,
      stdout: outClean,
      stderr: errClean,
      output: combined || 'Befehl fehlgeschlagen.',
      command: `${executable} ${args.join(' ')}`,
    };
  }
}

/**
 * Always enforces UTF-8 stdout/output encoding for Windows PowerShell 5.1
 * so German umlauts never corrupt JSON output.
 */
async function runPowerShellEncoded(scriptText, timeoutMs = 35000) {
  const fullScript = `${UTF8_PS_PREAMBLE}\n${scriptText}`;
  const encoded = Buffer.from(fullScript, 'utf16le').toString('base64');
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

/**
 * Compare dotted Windows driver version strings (e.g. "23.90.0.8" vs "23.40.0.2").
 */
function compareVersions(a, b) {
  const pa = String(a || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va !== vb) return va - vb;
  }
  return 0;
}

/**
 * Language-independent normalization of CIM Win32_PnPSignedDriver Bluetooth packages.
 * Never touches Windows inbox drivers (bth.inf, bthleenum.inf, etc.) or active bound drivers.
 */
function normalizeCimDriverPackages(cimDrivers, activeDeviceIdsSet) {
  if (!Array.isArray(cimDrivers)) return [];
  const packages = [];
  const seenKey = new Set();

  for (const row of cimDrivers) {
    if (!row || !row.InfName) continue;
    const infLower = String(row.InfName).trim().toLowerCase();
    const deviceId = String(row.DeviceID || '').trim();
    const hardwareId = String(row.HardWareID || '').trim();
    const version = String(row.DriverVersion || '—').trim();
    const provider = String(row.DriverProviderName || 'Unbekannt').trim();
    const deviceName = String(row.DeviceName || infLower).trim();
    const date = String(row.DriverDate || '—').trim();
    const isOem = OEM_INF_REGEX.test(infLower);
    const inUse = deviceId.length > 0 && activeDeviceIdsSet.has(deviceId.toUpperCase());

    const dedupeKey = `${infLower}|${hardwareId.toUpperCase()}|${version}`;
    if (seenKey.has(dedupeKey)) continue;
    seenKey.add(dedupeKey);

    packages.push({
      publishedName: infLower,
      originalName: deviceName,
      provider,
      className: 'Bluetooth',
      version,
      date,
      signer: provider,
      hardwareId,
      isOem,
      inUse,
      isOutdatedDuplicate: false,
      supersededBy: null,
    });
  }

  // Group strictly by HardwareID to flag only genuinely superseded unused oem*.inf packages
  const byHardware = new Map();
  for (const pkg of packages) {
    if (!pkg.hardwareId) continue;
    const k = pkg.hardwareId.toUpperCase();
    if (!byHardware.has(k)) byHardware.set(k, []);
    byHardware.get(k).push(pkg);
  }

  for (const group of byHardware.values()) {
    if (group.length < 2) continue;
    group.sort((a, b) => compareVersions(b.version, a.version));
    const newest = group[0];
    for (let i = 1; i < group.length; i++) {
      const candidate = group[i];
      if (
        candidate.isOem &&
        !candidate.inUse &&
        compareVersions(newest.version, candidate.version) > 0
      ) {
        candidate.isOutdatedDuplicate = true;
        candidate.supersededBy = `${newest.publishedName} (v${newest.version})`;
      }
    }
  }

  return packages;
}

/**
 * Single Source of Truth: Reads current Bluetooth Policy values from HKLM Registry.
 */
async function readCurrentBluetoothPolicies() {
  const ps = `
$path = 'HKLM:\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth'
if (Test-Path $path) {
  $p = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
  [PSCustomObject]@{
    exists = $true
    EnableMinimumEncryptionKeySize = if ($null -ne $p.EnableMinimumEncryptionKeySize) { [int]$p.EnableMinimumEncryptionKeySize } else { $null }
    MinimumEncryptionKeySize = if ($null -ne $p.MinimumEncryptionKeySize) { [int]$p.MinimumEncryptionKeySize } else { $null }
    AllowDiscoverableMode = if ($null -ne $p.AllowDiscoverableMode) { [int]$p.AllowDiscoverableMode } else { $null }
    AllowAdvertising = if ($null -ne $p.AllowAdvertising) { [int]$p.AllowAdvertising } else { $null }
    AllowPrepairing = if ($null -ne $p.AllowPrepairing) { [int]$p.AllowPrepairing } else { $null }
    AllowPromptedProximalConnections = if ($null -ne $p.AllowPromptedProximalConnections) { [int]$p.AllowPromptedProximalConnections } else { $null }
  } | ConvertTo-Json -Depth 3 -Compress
} else {
  [PSCustomObject]@{ exists = $false } | ConvertTo-Json -Depth 2 -Compress
}
`;
  const res = await runPowerShellEncoded(ps, 15000);
  if (res.returnCode !== 0 || !res.stdout) {
    return {
      ok: false,
      error: res.stderr || res.output,
      values: {},
    };
  }
  try {
    return {
      ok: true,
      error: null,
      values: JSON.parse(res.stdout),
    };
  } catch (parseErr) {
    return {
      ok: false,
      error: `JSON-Parserfehler beim Lesen der Policies: ${parseErr.message}`,
      values: {},
    };
  }
}

/**
 * Computes exact state-diff for Bluetooth security policies (Idempotency).
 * Returns ONLY keys where actual != desired.
 */
function computePolicyDiff(currentValues, desiredOptions = {}) {
  const keySize = Number(desiredOptions.keySize) === 7 ? 7 : 16;
  if (!ALLOWED_KEY_SIZES.has(keySize)) {
    throw new Error('Ungültige Schlüssellänge.');
  }
  const desired = {
    EnableMinimumEncryptionKeySize: 1,
    MinimumEncryptionKeySize: keySize,
    AllowDiscoverableMode: desiredOptions.disableDiscoverable === false ? 1 : 0,
    AllowAdvertising: desiredOptions.disableAdvertising === false ? 1 : 0,
    AllowPrepairing: desiredOptions.disablePrepairing === false ? 1 : 0,
    AllowPromptedProximalConnections: desiredOptions.disableProximal === false ? 1 : 0,
  };

  const changes = [];
  for (const [name, targetVal] of Object.entries(desired)) {
    const actualVal =
      currentValues && currentValues[name] !== undefined ? currentValues[name] : null;
    if (actualVal !== targetVal) {
      changes.push({ name, actualVal, targetVal });
    }
  }
  return { desired, changes };
}

/**
 * Single Source of Truth for enforcing Bluetooth policies with state-diff idempotency.
 */
async function enforceBluetoothPoliciesIdempotent(currentValues, desiredOptions, dryRun) {
  const { changes } = computePolicyDiff(currentValues, desiredOptions);
  const logs = [];

  if (changes.length === 0) {
    logs.push({
      timestamp: nowStamp(),
      command: `PolicyDiff(${POLICY_REG_KEY})`,
      returnCode: 0,
      mode: 'SCAN',
      output: 'Idempotenz-Prüfung: Alle 6 Bluetooth-Hardening-Policies entsprechen bereits dem Soll-Zustand (0 Schreibvorgänge).',
    });
    return { changedCount: 0, logs };
  }

  for (const item of changes) {
    if (dryRun) {
      logs.push({
        timestamp: nowStamp(),
        command: `[DRY-RUN] reg.exe add "${POLICY_REG_KEY}" /v ${item.name} /t REG_DWORD /d ${item.targetVal} /f`,
        returnCode: 0,
        mode: 'DRY-RUN',
        output: `Abweichung erkannt (Ist=${item.actualVal ?? 'fehlt'} → Soll=${item.targetVal}). Würde geschrieben.`,
      });
    } else {
      const res = await runSafeCommand('reg.exe', [
        'add',
        POLICY_REG_KEY,
        '/v',
        item.name,
        '/t',
        'REG_DWORD',
        '/d',
        String(item.targetVal),
        '/f',
      ]);
      logs.push({
        timestamp: nowStamp(),
        command: res.command,
        returnCode: res.returnCode,
        mode: res.returnCode === 0 ? 'LIVE' : 'WARN',
        output:
          res.returnCode === 0
            ? `Policy aktualisiert: ${item.name} (${item.actualVal ?? 'fehlt'} → ${item.targetVal})`
            : res.output,
      });
    }
  }

  return { changedCount: changes.length, logs };
}

async function createMandatoryBackup(customBaseDir, reason, dryRun, snapshotPayload) {
  const backupsRoot = resolveBackupsRoot(customBaseDir);
  const stamp = folderStamp();
  const targetDir = path.resolve(backupsRoot, stamp);
  if (!targetDir.startsWith(backupsRoot + path.sep)) {
    throw new Error('Ungültiger Backup-Zielpfad.');
  }

  const logs = [];
  if (dryRun) {
    logs.push({
      timestamp: nowStamp(),
      command: `[DRY-RUN] Backup -> %LOCALAPPDATA%\\Sanizer\\backups\\${stamp}`,
      returnCode: 0,
      mode: 'DRY-RUN',
      output: `Simulation: Backup-Ordner ${targetDir} würde nur bei echten Änderungen erstellt.`,
    });
    return { folderName: targetDir, targetDir, logs, restorePointStatus: 'simulated' };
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
    [POLICY_REG_KEY, 'bluetooth_policies.reg'],
  ];

  for (const [regKey, fileName] of regTargets) {
    const outFile = path.join(targetDir, fileName);
    const res = await runSafeCommand('reg.exe', ['export', regKey, outFile, '/y']);
    logs.push({
      timestamp: nowStamp(),
      command: res.command,
      returnCode: res.returnCode,
      mode: res.returnCode === 0 ? 'BACKUP' : 'SCAN',
      output:
        res.returnCode === 0
          ? `Registry-Backup gespeichert: ${fileName}`
          : `[INFO] Schlüssel nicht vorhanden oder übersprungen (${fileName})`,
    });
  }

  // Windows throttles Checkpoint-Computer to 1 point per 24h: catch cleanly as [INFO], never crash
  const safeReason = String(reason || 'Reparatur').replace(/[^A-Za-z0-9ÄÖÜäöüß _-]/g, '').slice(0, 48);
  const psCheckpoint = `
try {
  Checkpoint-Computer -Description 'Sanizer: ${safeReason}' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
  Write-Output 'RESTORE_POINT_OK'
} catch {
  Write-Output ('RESTORE_POINT_INFO: ' + $_.Exception.Message)
}
`;
  const cpRes = await runPowerShellEncoded(psCheckpoint, 45000);
  const created = cpRes.stdout.includes('RESTORE_POINT_OK');
  const restorePointStatus = created ? 'created' : 'skipped_disabled';
  logs.push({
    timestamp: nowStamp(),
    command: 'Checkpoint-Computer -RestorePointType MODIFY_SETTINGS',
    returnCode: 0,
    mode: created ? 'BACKUP' : 'SCAN',
    output: created
      ? 'Windows-Systemwiederherstellungspunkt erstellt.'
      : `[INFO] Wiederherstellungspunkt übersprungen (24h-Drosselung oder Computerschutz aus) — .reg & JSON-Backup vollständig gesichert. ${cpRes.stdout.replace('RESTORE_POINT_INFO:', '').trim().slice(0, 160)}`,
  });

  return { folderName: targetDir, targetDir, logs, restorePointStatus };
}

/**
 * Paket 1: UTF-8 PowerShell 5.1 scanner + language-independent CIM driver query +
 * paired BTHPORT MAC whitelist + explicit error reporting (never silently swallows errors).
 */
async function scanWindowsSystem() {
  if (process.platform !== 'win32') {
    return { supported: false, reason: 'Live-Windows-Scan benötigt Windows 10 oder 11.' };
  }

  const isAdmin = await checkIsAdmin();
  const psScript = `
$ErrorActionPreference = 'Continue'
$errors = New-Object System.Collections.ArrayList

$cimDrivers = @()
try {
  $cimDrivers = @(
    Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop |
    Where-Object { $_.DeviceClass -eq 'BLUETOOTH' } |
    ForEach-Object {
      [PSCustomObject]@{
        DeviceName = $_.DeviceName
        InfName = $_.InfName
        DriverVersion = $_.DriverVersion
        DriverProviderName = $_.DriverProviderName
        HardWareID = $_.HardWareID
        DeviceID = $_.DeviceID
        DriverDate = if ($_.DriverDate) { ([datetime]$_.DriverDate).ToString('yyyy-MM-dd') } else { '—' }
      }
    }
  )
} catch {
  [void]$errors.Add("Win32_PnPSignedDriver: $($_.Exception.Message)")
}

$driverByDeviceId = @{}
foreach ($drv in $cimDrivers) {
  if ($drv.DeviceID) { $driverByDeviceId[$drv.DeviceID.ToUpper()] = $drv }
}

$pairedMacs = @()
try {
  $bthDevicesKey = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices'
  if (Test-Path $bthDevicesKey) {
    $pairedMacs = @(Get-ChildItem -Path $bthDevicesKey -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName.ToUpper() })
  }
} catch {
  [void]$errors.Add("BTHPORT\\Devices: $($_.Exception.Message)")
}

$pnp = @()
try {
  $btDirect = @(Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue)
  $btRelated = @(
    Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object {
      $_.Class -in @('AudioEndpoint','MEDIA','HIDClass','Net','Ports') -and (
        $_.InstanceId -match 'BTHENUM|BTHLE|BTHMODEM|BTHHFENUM|MS_BTHPAN' -or
        ($_.FriendlyName -match 'Bluetooth' -and $_.Class -in @('AudioEndpoint','MEDIA'))
      )
    }
  )
  $seenInst = @{}
  $combined = @()
  foreach ($item in ($btDirect + $btRelated)) {
    if ($item -and $item.InstanceId -and -not $seenInst.ContainsKey($item.InstanceId)) {
      $seenInst[$item.InstanceId] = $true
      $combined += $item
    }
  }
  $pnp = @(
    foreach ($dev in $combined) {
      $drv = $driverByDeviceId[$dev.InstanceId.ToUpper()]
      $probVal = 0
      try {
        $errProp = Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction SilentlyContinue
        if ($null -ne $errProp -and $null -ne $errProp.Data) {
          $probVal = [int]$errProp.Data
        } elseif ($dev.Problem -is [int]) {
          $probVal = [int]$dev.Problem
        } elseif (-not $dev.Present -or $dev.Status -eq 'Unknown') {
          $probVal = 45
        } elseif ($dev.Status -eq 'Error') {
          $probVal = 43
        }
      } catch {
        $probVal = if (-not $dev.Present -or $dev.Status -eq 'Unknown') { 45 } else { 0 }
      }
      [PSCustomObject]@{
        friendlyName = if ($dev.FriendlyName) { $dev.FriendlyName } else { $dev.InstanceId }
        instanceId = $dev.InstanceId
        hardwareId = if ($drv -and $drv.HardWareID) { $drv.HardWareID } else { $dev.InstanceId }
        deviceClass = if ($dev.Class) { $dev.Class } else { 'Bluetooth' }
        classGuid = $dev.ClassGuid
        status = [string]$dev.Status
        present = [bool]$dev.Present
        problemCode = $probVal
        driverProvider = if ($drv -and $drv.DriverProviderName) { $drv.DriverProviderName } elseif ($dev.Manufacturer) { $dev.Manufacturer } else { 'Microsoft' }
        driverVersion = if ($drv -and $drv.DriverVersion) { $drv.DriverVersion } else { '—' }
        driverDate = if ($drv -and $drv.DriverDate) { $drv.DriverDate } else { '—' }
        driverInf = if ($drv -and $drv.InfName) { $drv.InfName } else { 'Keine Bindung' }
      }
    }
  )
} catch {
  [void]$errors.Add("Get-PnpDevice: $($_.Exception.Message)")
}

$activePorts = @(
  Get-PnpDevice -Class Ports -ErrorAction SilentlyContinue |
  Where-Object { $_.Present -eq $true -and $_.FriendlyName -match 'COM\\d+' } |
  ForEach-Object {
    if ($_.FriendlyName -match '\\(COM(\\d+)\\)') {
      [PSCustomObject]@{ port = [int]$matches[1]; friendlyName = $_.FriendlyName; instanceId = $_.InstanceId }
    }
  }
)

$comdbBytes = @()
try {
  $rawCom = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter' -Name 'ComDB' -ErrorAction Stop).ComDB
  if ($rawCom) { $comdbBytes = @($rawCom) }
} catch {
  [void]$errors.Add("ComDB: $($_.Exception.Message)")
}

$serialMap = @{}
try {
  $serialComm = Get-ItemProperty -Path 'HKLM:\\HARDWARE\\DEVICEMAP\\SERIALCOMM' -ErrorAction SilentlyContinue
  if ($serialComm) {
    $serialComm.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
      $serialMap[$_.Value.ToString().ToUpper()] = $_.Name
    }
  }
} catch {}

$policyPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Policies\\Hardware\\Bluetooth'
$pol = if (Test-Path $policyPath) { Get-ItemProperty -Path $policyPath -ErrorAction SilentlyContinue } else { $null }
$hfpPath = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\HandsFree'
$hfp = if (Test-Path $hfpPath) { Get-ItemProperty -Path $hfpPath -ErrorAction SilentlyContinue } else { $null }

$svcs = @(
  foreach ($svcName in @('bthserv','BTAGService','DeviceAssociationService','Audiosrv')) {
    $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($s) {
      [PSCustomObject]@{ name = $s.Name; displayName = $s.DisplayName; status = $s.Status.ToString(); startType = $s.StartType.ToString() }
    }
  }
)

$events = @(
  Get-WinEvent -FilterHashtable @{
    LogName='System'
    ProviderName=@('BTHUSB','BTHPORT','BTHLE','DeviceSetupManager')
    Level=@(1,2,3,4)
  } -MaxEvents 30 -ErrorAction SilentlyContinue | ForEach-Object {
    [PSCustomObject]@{
      timestamp = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
      source = $_.ProviderName
      eventId = [int]$_.Id
      level = if ($_.Level -le 2) { 'Fehler' } elseif ($_.Level -eq 3) { 'Warnung' } else { 'Information' }
      message = ($_.Message -replace '\\s+', ' ').Trim()
    }
  }
)

$restoreEnabled = $false
try {
  $null = Get-ComputerRestorePoint -ErrorAction Stop | Select-Object -First 1
  $restoreEnabled = $true
} catch {
  $restoreEnabled = $false
}

[PSCustomObject]@{
  pnp = @($pnp)
  cimDrivers = @($cimDrivers)
  pairedMacs = @($pairedMacs)
  activePorts = @($activePorts)
  comdb = @($comdbBytes)
  serialMap = $serialMap
  services = @($svcs)
  events = @($events)
  errors = @($errors)
  systemRestoreEnabled = $restoreEnabled
  handsFreeScoDisabled = if ($hfp -and $null -ne $hfp.SCOEnabled) { ([int]$hfp.SCOEnabled) -eq 0 } else { $false }
  policy = if ($pol) {
    [PSCustomObject]@{
      enableMinimumEncryptionKeySize = if ($null -ne $pol.EnableMinimumEncryptionKeySize) { [int]$pol.EnableMinimumEncryptionKeySize } else { 0 }
      minimumEncryptionKeySize = if ($null -ne $pol.MinimumEncryptionKeySize) { [int]$pol.MinimumEncryptionKeySize } else { 0 }
      allowDiscoverableMode = if ($null -ne $pol.AllowDiscoverableMode) { [int]$pol.AllowDiscoverableMode } else { 1 }
      allowAdvertising = if ($null -ne $pol.AllowAdvertising) { [int]$pol.AllowAdvertising } else { 1 }
      allowPrepairing = if ($null -ne $pol.AllowPrepairing) { [int]$pol.AllowPrepairing } else { 1 }
      allowPromptedProximalConnections = if ($null -ne $pol.AllowPromptedProximalConnections) { [int]$pol.AllowPromptedProximalConnections } else { 1 }
    }
  } else {
    $null
  }
} | ConvertTo-Json -Depth 4 -Compress
`;

  const res = await runPowerShellEncoded(psScript, 45000);
  if (res.returnCode !== 0 || !res.stdout) {
    const errMsg = `PowerShell-Scan fehlgeschlagen (RC=${res.returnCode}): ${res.stderr || res.output}`;
    return {
      supported: true,
      scanFailed: true,
      isAdmin,
      timestamp: nowStamp(),
      reason: errMsg,
      log: {
        timestamp: nowStamp(),
        command: 'Get-PnpDevice -Class Bluetooth + Win32_PnPSignedDriver (UTF-8 JSON)',
        returnCode: res.returnCode || 1,
        mode: 'WARN',
        output: errMsg,
      },
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch (parseErr) {
    const errMsg = `JSON-Parser-Fehler im Windows-Scan: ${parseErr.message} | Stderr=${res.stderr || '—'} | Raw=${res.stdout.slice(0, 220)}`;
    return {
      supported: true,
      scanFailed: true,
      isAdmin,
      timestamp: nowStamp(),
      reason: errMsg,
      log: {
        timestamp: nowStamp(),
        command: 'JSON.parse(scanWindowsSystem)',
        returnCode: 1,
        mode: 'WARN',
        output: errMsg,
      },
    };
  }

  const pnpList = Array.isArray(parsed.pnp) ? parsed.pnp : [];
  const activeDeviceIdsSet = new Set(
    pnpList
      .filter((d) => d && d.instanceId && (d.present || d.status === 'OK'))
      .map((d) => String(d.instanceId).toUpperCase())
  );
  const driverPackages = normalizeCimDriverPackages(parsed.cimDrivers || [], activeDeviceIdsSet);
  const scanErrors = Array.isArray(parsed.errors) ? parsed.errors : [];

  return {
    supported: true,
    scanFailed: false,
    isAdmin,
    timestamp: nowStamp(),
    scanErrors,
    scanData: {
      ...parsed,
      driverPackages,
    },
    log: {
      timestamp: nowStamp(),
      command: 'Get-PnpDevice -Class Bluetooth + Win32_PnPSignedDriver + ComDB + BTHPORT\\Devices (UTF-8)',
      returnCode: scanErrors.length > 0 ? 1 : 0,
      mode: scanErrors.length > 0 ? 'WARN' : 'SCAN',
      output:
        `Live-Windows-Scan abgeschlossen: ${pnpList.length} PnP-Instanzen, ${driverPackages.length} BT-Treiberpakete (CIM), ` +
        `${(parsed.pairedMacs || []).length} gekoppelte MACs geschützt (Admin=${isAdmin ? 'Ja' : 'Nein'})` +
        (scanErrors.length > 0 ? ` | Teilfehler: ${scanErrors.join('; ')}` : '.'),
    },
  };
}

/**
 * Paket 3: Pure Evaluate -> Decide (SAFE_AUTO / WARN_MANUAL / KEEP) classifier on real Windows scan data.
 */
function evaluateSystemFindings(scanData, options = {}) {
  const pnpList = Array.isArray(scanData.pnp) ? scanData.pnp : [];
  const driverPackages = Array.isArray(scanData.driverPackages) ? scanData.driverPackages : [];
  const comdb = Array.isArray(scanData.comdb) ? scanData.comdb : [];
  const serialMap = scanData.serialMap || {};
  const activePortsList = Array.isArray(scanData.activePorts) ? scanData.activePorts : [];
  const events = Array.isArray(scanData.events) ? scanData.events : [];
  const pairedMacSet = new Set(
    (Array.isArray(scanData.pairedMacs) ? scanData.pairedMacs : []).map((m) =>
      String(m).replace(/[:-]/g, '').toUpperCase()
    )
  );

  const decisions = [];

  // 1. EventID 48 Compatibility Watchdog (encryption key size rejection)
  const event48Hits = events.filter(
    (e) =>
      (e.source === 'BTHUSB' || e.source === 'BTHPORT') &&
      Number(e.eventId) === 48
  );
  const hasEvent48 = event48Hits.length > 0;

  // 2. Policy Hardening Diff
  const currentPol = scanData.policy
    ? {
        EnableMinimumEncryptionKeySize: scanData.policy.enableMinimumEncryptionKeySize,
        MinimumEncryptionKeySize: scanData.policy.minimumEncryptionKeySize,
        AllowDiscoverableMode: scanData.policy.allowDiscoverableMode,
        AllowAdvertising: scanData.policy.allowAdvertising,
        AllowPrepairing: scanData.policy.allowPrepairing,
        AllowPromptedProximalConnections: scanData.policy.allowPromptedProximalConnections,
      }
    : {};
  const policyDiff = computePolicyDiff(currentPol, {
    keySize: options.keySize === 7 ? 7 : 16,
    disableDiscoverable: true,
    disableAdvertising: true,
    disablePrepairing: true,
    disableProximal: true,
  });

  if (hasEvent48) {
    decisions.push({
      id: 'policy-event48-guard',
      module: 'policy',
      category: 'WARN_MANUAL',
      title: `Kompatibilitäts-Wächter: ${event48Hits.length}× EventID 48 (Schlüssellänge abgelehnt)`,
      reason:
        'Ein älteres Bluetooth-Gerät wurde wegen MinimumEncryptionKeySize abgelehnt. Blindes Weiterhärten pausiert — 7-Byte-Kompatibilitätsmodus oder Rollback empfohlen.',
    });
  } else if (policyDiff.changes.length > 0) {
    decisions.push({
      id: 'policy-hardening',
      module: 'policy',
      category: 'SAFE_AUTO',
      title: `${policyDiff.changes.length} Bluetooth-Sicherheits-Policy(s) härten (NIST/Anti-KNOB)`,
      reason: `Abweichung vom 128-Bit-Soll-Zustand: ${policyDiff.changes.map((c) => `${c.name}=${c.actualVal ?? 'fehlt'}→${c.targetVal}`).join(', ')}`,
      changes: policyDiff.changes,
    });
  } else {
    decisions.push({
      id: 'policy-ok',
      module: 'policy',
      category: 'KEEP',
      title: 'Bluetooth-Sicherheits-Policies (128-Bit Anti-KNOB)',
      reason: 'Alle 6 Policies entsprechen bereits exakt dem Soll-Zustand (idempotent).',
    });
  }

  // 3. Phantom-/Ghost-PnP-Geräte with strict BTHPORT paired MAC whitelist
  const safeAutoGhosts = [];
  for (const dev of pnpList) {
    const id = String(dev.instanceId || '');
    const macMatch = id.match(/DEV_([0-9A-Fa-f]{12})/i);
    const macHex = macMatch ? macMatch[1].toUpperCase() : null;
    const isPairedInBthport = Boolean(macHex && pairedMacSet.has(macHex));
    const isPresentOrOk = Boolean(dev.present) || dev.status === 'OK';
    const isActiveHid = dev.deviceClass === 'HIDClass' && isPresentOrOk;

    if (isPresentOrOk || isActiveHid) {
      decisions.push({
        id: `keep-dev-${id}`,
        module: 'pnp',
        category: 'KEEP',
        title: dev.friendlyName || id,
        reason: isActiveHid
          ? 'Aktives HID-Eingabegerät (Lockout-Schutz).'
          : 'Gerät aktiv / Present == True (Status OK).',
        instanceId: id,
      });
    } else if (isPairedInBthport) {
      decisions.push({
        id: `keep-paired-${id}`,
        module: 'pnp',
        category: 'KEEP',
        title: dev.friendlyName || id,
        reason: `Gekoppeltes Bluetooth-Gerät (MAC ${macHex} aktiv in BTHPORT\\Parameters\\Devices) — strikt geschützt.`,
        instanceId: id,
      });
    } else if (!dev.present && dev.status === 'Unknown') {
      safeAutoGhosts.push(dev);
      decisions.push({
        id: `auto-ghost-${id}`,
        module: 'pnp',
        category: 'SAFE_AUTO',
        title: `Verwaistes Phantom-Gerät: ${dev.friendlyName || id}`,
        reason: 'Present == False, Status == Unknown und nicht in BTHPORT\\Parameters\\Devices gekoppelt.',
        instanceId: id,
      });
    }
  }

  // 4. ComDB Bitmask Hygiene (LSB-first per byte, cross-checked with SERIALCOMM + Present Ports PnP)
  const activePortsSet = new Set([1, 2]);
  for (const val of Object.values(serialMap)) {
    const m = String(val).match(/^COM(\d+)$/i);
    if (m) activePortsSet.add(Number(m[1]));
  }
  for (const ap of activePortsList) {
    if (ap && typeof ap.port === 'number') activePortsSet.add(ap.port);
  }
  const safeAutoComPorts = [];
  for (let byteIdx = 0; byteIdx < Math.min(comdb.length, 32); byteIdx++) {
    const byteVal = Number(comdb[byteIdx] || 0);
    for (let bitIdx = 0; bitIdx < 8; bitIdx++) {
      if ((byteVal & (1 << bitIdx)) !== 0) {
        const portNum = byteIdx * 8 + bitIdx + 1;
        if (portNum >= 3 && !activePortsSet.has(portNum)) {
          safeAutoComPorts.push(portNum);
        }
      }
    }
  }
  if (safeAutoComPorts.length > 0) {
    decisions.push({
      id: 'auto-comdb',
      module: 'comdb',
      category: 'SAFE_AUTO',
      title: `${safeAutoComPorts.length} verwaiste ComDB-Port-Bits freigeben`,
      reason: `Reserviert in ComDB, aber weder in SERIALCOMM noch als Present-PnP-Port vorhanden: ${safeAutoComPorts.map((p) => `COM${p}`).join(', ')}`,
      ports: safeAutoComPorts,
    });
  } else {
    decisions.push({
      id: 'keep-comdb',
      module: 'comdb',
      category: 'KEEP',
      title: 'COM Name Arbiter (ComDB)',
      reason: 'Alle reservierten COM-Ports entsprechen aktiven Hardware-/SERIALCOMM-Geräten.',
    });
  }

  // 5. Driver Store Hygiene (strictly WARN_MANUAL for superseded unused oem*.inf; KEEP for inbox/inUse)
  const outdatedDrivers = driverPackages.filter(
    (pkg) => pkg.isOem && !pkg.inUse && pkg.isOutdatedDuplicate
  );
  for (const drv of outdatedDrivers) {
    decisions.push({
      id: `warn-drv-${drv.publishedName}`,
      module: 'driver',
      category: 'WARN_MANUAL',
      title: `Veraltetes Treiberpaket: ${drv.publishedName} (v${drv.version})`,
      reason: `Unbenutzt und ersetzt durch ${drv.supersededBy || 'neuere Version'} für dieselbe Hardware-ID. Manuelle Entfernung ohne /force empfohlen.`,
      publishedName: drv.publishedName,
    });
  }

  return {
    decisions,
    hasEvent48,
    policyChanges: hasEvent48 ? [] : policyDiff.changes,
    safeAutoGhosts,
    safeAutoComPorts,
    outdatedDrivers,
    safeAutoCount: decisions.filter((d) => d.category === 'SAFE_AUTO').length,
    warnManualCount: decisions.filter((d) => d.category === 'WARN_MANUAL').length,
    keepCount: decisions.filter((d) => d.category === 'KEEP').length,
  };
}

async function runRepair(customBaseDir, request) {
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
          output: 'Administratorrechte erforderlich. Bitte die .exe mit UAC-Elevation starten.',
        },
      ],
      summary: 'Fehlende UAC-Administratorrechte.',
    };
  }

  const actions = Array.isArray(request.actions) ? request.actions : [];
  if (actions.length === 0) {
    return {
      success: true,
      dryRun,
      executedCount: 0,
      logs: [
        {
          timestamp: nowStamp(),
          command: 'Sanizer.evaluate()',
          returnCode: 0,
          mode: 'SCAN',
          output: 'System optimal — 0 Änderungen erforderlich (kein unnötiges Backup erstellt).',
        },
      ],
      summary: 'System optimal — keine Änderungen notwendig.',
    };
  }

  // Pre-check idempotency for harden_security-only requests so 0-diff creates 0 backups
  let currentPolicyValues = null;
  const hasPolicyAction = actions.some((a) => a && a.type === 'harden_security');
  if (hasPolicyAction) {
    const readRes = await readCurrentBluetoothPolicies();
    currentPolicyValues = readRes.values;
    const nonPolicyActions = actions.filter((a) => a && a.type !== 'harden_security');
    if (nonPolicyActions.length === 0) {
      const polAct = actions.find((a) => a && a.type === 'harden_security');
      const { changes } = computePolicyDiff(currentPolicyValues, polAct);
      if (changes.length === 0) {
        const noopLog = {
          timestamp: nowStamp(),
          command: `PolicyDiff(${POLICY_REG_KEY})`,
          returnCode: 0,
          mode: 'SCAN',
          output: 'System optimal: Alle 6 Bluetooth-Policies sind bereits identisch gehärtet (0 Schreibvorgänge, kein Backup nötig).',
        };
        appendAuditLogFile(customBaseDir, [noopLog]);
        return {
          success: true,
          dryRun,
          executedCount: 0,
          logs: [noopLog],
          summary: 'System optimal — alle Policies bereits aktiv (0 Änderungen).',
        };
      }
    }
  }

  const backup = await createMandatoryBackup(
    customBaseDir,
    request.reason || 'Sanizer-Reparatur',
    dryRun,
    { request }
  );
  logs.push(...backup.logs);

  let executedCount = 0;
  let policyEnforcedInBatch = false;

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
    } else if (act.type === 'disable_usb_selective_suspend') {
      const id = sanitizeInstanceId(act.instanceId);
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] Disable USB Selective Suspend -> ${id}`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: USB Selective Suspend für ${id} würde deaktiviert.`,
        });
      } else {
        const psUsb = `
$regDev = "HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\${id}\\Device Parameters"
if (Test-Path $regDev) {
  Set-ItemProperty -Path $regDev -Name 'AllowIdleIrpInD3' -Value 0 -Type DWord -ErrorAction SilentlyContinue
  Set-ItemProperty -Path $regDev -Name 'SelectiveSuspendEnabled' -Value 0 -Type DWord -ErrorAction SilentlyContinue
  Set-ItemProperty -Path $regDev -Name 'EnhancedPowerManagementEnabled' -Value 0 -Type DWord -ErrorAction SilentlyContinue
}
`;
        const res = await runPowerShellEncoded(psUsb);
        logs.push({
          timestamp: nowStamp(),
          command: `Set-ItemProperty AllowIdleIrpInD3=0 (${id})`,
          returnCode: res.returnCode,
          mode: res.returnCode === 0 ? 'LIVE' : 'WARN',
          output: res.returnCode === 0 ? 'USB-Selektives-Energiesparen für Bluetooth-Controller deaktiviert.' : res.output,
        });
      }
      executedCount++;
    } else if (act.type === 'disable_hfp_sco') {
      const hfpKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\HandsFree';
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] reg.exe add "${hfpKey}" /v SCOEnabled /t REG_DWORD /d 0 /f`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: 'Simuliert: Hands-Free SCOEnabled=0 würde gesetzt.',
        });
      } else {
        const res = await runSafeCommand('reg.exe', [
          'add',
          hfpKey,
          '/v',
          'SCOEnabled',
          '/t',
          'REG_DWORD',
          '/d',
          '0',
          '/f',
        ]);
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
  $serial.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { $active[$_.Value.ToString().ToUpper()] = $true }
}
Get-PnpDevice -Class Ports -ErrorAction SilentlyContinue | Where-Object { $_.Present -eq $true -and $_.FriendlyName -match '\\(COM(\\d+)\\)' } | ForEach-Object {
  if ($_.FriendlyName -match '\\(COM(\\d+)\\)') { $active["COM$($matches[1])"] = $true }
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
      // Single Source of Truth + guard against duplicate policy enforcement in same batch
      if (policyEnforcedInBatch) continue;
      policyEnforcedInBatch = true;
      const polRes = await enforceBluetoothPoliciesIdempotent(
        currentPolicyValues || (await readCurrentBluetoothPolicies()).values,
        act,
        dryRun
      );
      logs.push(...polRes.logs);
      if (polRes.changedCount > 0) executedCount++;
    }
  }

  appendAuditLogFile(customBaseDir, logs);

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

/**
 * Paket 3: Evaluate -> Decide -> Act 1-Click Auto-Fix Engine.
 * Executes ONLY verified SAFE_AUTO items. If 0 changes needed, writes 0 registry entries and 0 backups ("System optimal").
 */
async function runAutoFixAll(customBaseDir, options = {}) {
  const dryRun = Boolean(options && options.dryRun);
  const keySize = Number(options && options.keySize) === 7 ? 7 : 16;
  const disableHandsFreeConflict = Boolean(options && options.disableHandsFreeConflict);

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
          output: 'Direkter Live-Auto-Fix benötigt Windows 10 oder 11.',
        },
      ],
      summary: 'Nur unter Windows ausführbar.',
    };
  }

  const beforeScan = await scanWindowsSystem();
  if (!beforeScan.supported || beforeScan.scanFailed) {
    return {
      success: false,
      dryRun,
      logs: beforeScan.log ? [beforeScan.log] : [],
      summary: beforeScan.reason || 'Windows-Systemscan fehlgeschlagen.',
    };
  }

  const scanData = beforeScan.scanData || {};
  const assessment = evaluateSystemFindings(scanData, { keySize });
  const decisionLogs = assessment.decisions.map((d) => ({
    timestamp: nowStamp(),
    command: `Assess[${d.category}] ${d.module}`,
    returnCode: 0,
    mode: d.category === 'WARN_MANUAL' ? 'WARN' : 'SCAN',
    output: `${d.title} — ${d.reason}`,
  }));

  const actions = [];

  for (const g of assessment.safeAutoGhosts) {
    actions.push({ type: 'remove_device', instanceId: g.instanceId });
  }

  if (assessment.safeAutoComPorts.length > 0) {
    actions.push({ type: 'clear_com_ports', ports: assessment.safeAutoComPorts });
  }

  const pnpList = Array.isArray(scanData.pnp) ? scanData.pnp : [];
  let healedCodeCount = 0;
  let needsRescan = false;
  for (const d of pnpList) {
    if (d.problemCode === 10 || d.problemCode === 43) {
      if (d.deviceClass === 'Bluetooth' || String(d.instanceId).startsWith('USB\\')) {
        actions.push({ type: 'disable_usb_selective_suspend', instanceId: d.instanceId });
      }
      actions.push({ type: 'restart_device', instanceId: d.instanceId });
      healedCodeCount++;
    } else if (d.problemCode === 22) {
      actions.push({ type: 'enable_device', instanceId: d.instanceId });
      healedCodeCount++;
    } else if (d.problemCode === 28 || d.problemCode === 31) {
      needsRescan = true;
      healedCodeCount++;
    }
  }
  if (needsRescan) {
    actions.push({ type: 'scan_devices' });
  }

  if (disableHandsFreeConflict && !scanData.handsFreeScoDisabled) {
    actions.push({ type: 'disable_hfp_sco' });
  }

  // Only restart stopped critical services or when ghosts/problem codes were fixed
  const stoppedServices = (Array.isArray(scanData.services) ? scanData.services : []).filter(
    (s) => String(s.status || '').toUpperCase() !== 'RUNNING'
  );
  if (stoppedServices.length > 0 || healedCodeCount > 0 || assessment.safeAutoGhosts.length > 0) {
    for (const svcName of ['BTAGService', 'DeviceAssociationService', 'bthserv']) {
      actions.push({ type: 'service_restart', serviceName: svcName });
    }
  }

  if (assessment.policyChanges.length > 0) {
    actions.push({
      type: 'harden_security',
      keySize,
      disableDiscoverable: true,
      disableAdvertising: true,
      disablePrepairing: true,
      disableProximal: true,
    });
  }

  // Strict idempotency: if 0 SAFE_AUTO changes are needed -> NO backup, NO writes!
  if (actions.length === 0) {
    const optimalLog = {
      timestamp: nowStamp(),
      command: 'EvaluateDecideAct.summary()',
      returnCode: 0,
      mode: 'SCAN',
      output:
        assessment.warnManualCount > 0
          ? `0 automatische Änderungen nötig (${assessment.warnManualCount} manuelle Hinweise vorhanden, kein Backup erstellt).`
          : 'System optimal — 0 Änderungen erforderlich (kein Backup und keine Registry-Schreibvorgänge ausgelöst).',
    };
    const allLogs = [
      ...(beforeScan.log ? [beforeScan.log] : []),
      ...decisionLogs,
      optimalLog,
    ];
    appendAuditLogFile(customBaseDir, allLogs);
    return {
      success: true,
      dryRun,
      executedCount: 0,
      beforeScan,
      afterScan: beforeScan,
      assessment,
      counts: {
        removedGhosts: 0,
        freedComPorts: 0,
        healedProblemCodes: 0,
        removedDrivers: 0,
        hardenedPolicies: 0,
      },
      logs: allLogs,
      summary:
        assessment.warnManualCount > 0
          ? `System geprüft: 0 automatische Eingriffe nötig, ${assessment.warnManualCount} Hinweis(e) zur manuellen Prüfung.`
          : 'System optimal — keine Änderungen notwendig.',
    };
  }

  const repairRes = await runRepair(customBaseDir, {
    reason: 'Auto-Engine-SafeAuto',
    dryRun,
    actions,
  });

  const afterScan = dryRun ? beforeScan : await scanWindowsSystem();
  const combinedLogs = [
    ...(beforeScan.log ? [beforeScan.log] : []),
    ...decisionLogs,
    ...(repairRes.logs || []),
    ...(!dryRun && afterScan.log ? [afterScan.log] : []),
  ];
  appendAuditLogFile(customBaseDir, combinedLogs);

  return {
    ...repairRes,
    beforeScan,
    afterScan,
    assessment,
    counts: {
      removedGhosts: assessment.safeAutoGhosts.length,
      freedComPorts: assessment.safeAutoComPorts.length,
      healedProblemCodes: healedCodeCount,
      removedDrivers: 0, // Drivers remain WARN_MANUAL unless explicitly approved
      hardenedPolicies: assessment.policyChanges.length,
    },
    logs: combinedLogs,
  };
}

async function rollbackSecurity(customBaseDir, options) {
  const dryRun = Boolean(options && options.dryRun);
  const logs = [];
  if (process.platform !== 'win32') {
    return { success: false, dryRun, logs, summary: 'Nur unter Windows ausführbar.' };
  }

  const currentPol = await readCurrentBluetoothPolicies();
  if (!currentPol.values || !currentPol.values.exists) {
    const noopLog = {
      timestamp: nowStamp(),
      command: `RollbackCheck(${POLICY_REG_KEY})`,
      returnCode: 0,
      mode: 'SCAN',
      output: 'Policies entsprechen bereits dem Windows-Standard (kein Rollback nötig).',
    };
    return {
      success: true,
      dryRun,
      logs: [noopLog],
      summary: 'Bereits Windows-Standard.',
    };
  }

  const backup = await createMandatoryBackup(customBaseDir, 'Security-Policy-Rollback', dryRun, {});
  logs.push(...backup.logs);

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
        command: `[DRY-RUN] reg.exe delete "${POLICY_REG_KEY}" /v ${name} /f`,
        returnCode: 0,
        mode: 'DRY-RUN',
        output: `Simuliert: Policy-Schlüssel ${name} würde auf Windows-Standard zurückgesetzt.`,
      });
    } else {
      const res = await runSafeCommand('reg.exe', ['delete', POLICY_REG_KEY, '/v', name, '/f']);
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

  appendAuditLogFile(customBaseDir, logs);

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

/**
 * Paket 4: Elevated Windows Task Scheduler Autostart (\SanizerAutoGuard)
 * Uses InteractiveToken + HighestAvailable + 15s delay + PT0S + IgnoreNew + --tray --auto-optimize.
 */
async function getAutostartStatus() {
  if (process.platform !== 'win32') {
    return { supported: false, enabled: false, taskName: TASK_NAME };
  }
  const ps = `
$t = Get-ScheduledTask -TaskName 'SanizerAutoGuard' -ErrorAction SilentlyContinue
[PSCustomObject]@{ enabled = [bool]($null -ne $t) } | ConvertTo-Json -Compress
`;
  const res = await runPowerShellEncoded(ps, 10000);
  try {
    const parsed = JSON.parse(res.stdout || '{}');
    return { supported: true, enabled: Boolean(parsed.enabled), taskName: TASK_NAME };
  } catch {
    return { supported: true, enabled: false, taskName: TASK_NAME };
  }
}

async function setAutostartTask(enabled, exePath) {
  if (process.platform !== 'win32') {
    return { ok: false, enabled: false, message: 'Task-Scheduler Autostart wird nur unter Windows unterstützt.' };
  }
  if (!enabled) {
    const psRemove = `
Unregister-ScheduledTask -TaskName 'SanizerAutoGuard' -Confirm:$false -ErrorAction SilentlyContinue
Write-Output 'UNREGISTERED'
`;
    const res = await runPowerShellEncoded(psRemove, 15000);
    return {
      ok: res.returnCode === 0,
      enabled: false,
      message: 'Windows-Aufgabenplanungs-Task \\SanizerAutoGuard wurde entfernt.',
    };
  }

  const safeExe = String(exePath || process.execPath).replace(/'/g, "''");
  const psRegister = `
$userId = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute '${safeExe}' -Argument '--tray --auto-optimize'
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $userId
$trigger.Delay = 'PT15S'
$principal = New-ScheduledTaskPrincipal -UserId $userId -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName 'SanizerAutoGuard' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Sanizer Bluetooth Auto-Guard (Elevated Interactive Tray)' -Force | Out-Null
Write-Output 'REGISTERED'
`;
  const res = await runPowerShellEncoded(psRegister, 20000);
  return {
    ok: res.returnCode === 0 && res.stdout.includes('REGISTERED'),
    enabled: res.returnCode === 0 && res.stdout.includes('REGISTERED'),
    message:
      res.returnCode === 0
        ? 'Autostart via Aufgabenplanung (\\SanizerAutoGuard, InteractiveToken + HighestAvailable, 15s Verzögerung) aktiviert.'
        : `Autostart-Registrierung fehlgeschlagen: ${res.stderr || res.output}`,
  };
}

/**
 * Paket 7: Clean Uninstall & Reset (--uninstall-cleanup)
 * Removes \SanizerAutoGuard task and optionally deletes logs/config while keeping backups by default.
 */
async function runUninstallCleanup(customBaseDir, options = {}) {
  const removeLogs = options.removeLogs !== false;
  const removeBackups = Boolean(options.removeBackups);
  const actions = [];

  if (process.platform === 'win32') {
    const taskRes = await setAutostartTask(false);
    actions.push(taskRes.message);
  }

  const dataRoot = resolveSanizerDataRoot(customBaseDir);
  if (removeLogs) {
    const logsDir = path.join(dataRoot, 'logs');
    const cfgPath = path.join(dataRoot, 'config.json');
    if (fs.existsSync(logsDir)) fs.rmSync(logsDir, { recursive: true, force: true });
    if (fs.existsSync(cfgPath)) fs.rmSync(cfgPath, { force: true });
    actions.push('App-Logs und Konfiguration aus %LOCALAPPDATA%\\Sanizer entfernt.');
  }

  if (removeBackups) {
    const backupsDir = path.join(dataRoot, 'backups');
    if (fs.existsSync(backupsDir)) fs.rmSync(backupsDir, { recursive: true, force: true });
    actions.push('Registry-Backups explizit entfernt.');
  } else {
    actions.push('Registry-Backups bleiben zur Sicherheit unter %LOCALAPPDATA%\\Sanizer\\backups erhalten.');
  }

  return {
    ok: true,
    summary: actions.join(' '),
    actions,
  };
}

module.exports = {
  TASK_NAME,
  POLICY_REG_KEY,
  UTF8_PS_PREAMBLE,
  sanitizeInstanceId,
  sanitizeOemInf,
  sanitizeComPort,
  sanitizeServiceName,
  compareVersions,
  normalizeCimDriverPackages,
  computePolicyDiff,
  evaluateSystemFindings,
  checkIsAdmin,
  resolveSanizerDataRoot,
  resolveBackupsRoot,
  resolveLogsRoot,
  resolveConfigPath,
  getLatestLogFile,
  scanWindowsSystem,
  readCurrentBluetoothPolicies,
  enforceBluetoothPoliciesIdempotent,
  runRepair,
  runAutoFixAll,
  rollbackSecurity,
  getAutostartStatus,
  setAutostartTask,
  runUninstallCleanup,
};
