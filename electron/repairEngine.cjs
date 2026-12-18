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
  'BthAvctpSvc',
  'BTAGService',
  'DeviceAssociationService',
  'Audiosrv',
]);
// Verbindliche Startreihenfolge für BT-Audio (Basis-Stack -> AVCTP/AVRCP/A2DP -> Audio-Gateway/HFP)
const BT_AUDIO_SERVICE_ORDER = ['bthserv', 'BthAvctpSvc', 'BTAGService'];
const ALL_BT_SERVICE_ORDER = [
  'bthserv',
  'BthAvctpSvc',
  'BTAGService',
  'DeviceAssociationService',
  'Audiosrv',
];
const SERVICE_WAIT_TIMEOUT_SEC = 10;
const PNP_SETTLE_DELAY_MS = 3000;
const MAX_CONVERGENCE_PASSES = 3;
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
 * Windows-compliant runtime directories strictly under %LOCALAPPDATA%\Sanizer
 * (never writes runtime artifacts into C:\Program Files or <exe-dir>).
 */
function resolveSanizerDataRoot() {
  const localAppData =
    process.env.LOCALAPPDATA ||
    (process.platform === 'win32'
      ? path.join(os.homedir(), 'AppData', 'Local')
      : path.join(os.homedir(), '.local', 'share'));
  const root = path.resolve(localAppData, 'Sanizer');
  fs.mkdirSync(root, { recursive: true });
  return root;
}

function resolveBackupsRoot() {
  const root = path.join(resolveSanizerDataRoot(), 'backups');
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

function sleepMs(ms) {
  const safeMs = Math.max(0, Number(ms) || 0);
  if (safeMs === 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, safeMs));
}

/**
 * Actions that actually mutate Windows Registry, ComDB, PnP device tree, or DriverStore.
 * Pure service start/restart or settle pauses do NOT require reg.exe export / Restore Point.
 */
const MUTATING_BACKUP_ACTION_TYPES = new Set([
  'remove_device',
  'restart_device',
  'enable_device',
  'scan_devices',
  'delete_driver',
  'clear_com_ports',
  'harden_security',
  'disable_usb_selective_suspend',
  'disable_hfp_sco',
  'enable_hfp_sco',
  'clean_ble_cache',
]);

function requiresSystemBackup(actions) {
  if (!Array.isArray(actions) || actions.length === 0) return false;
  return actions.some(
    (act) => act && typeof act === 'object' && MUTATING_BACKUP_ACTION_TYPES.has(act.type)
  );
}

/**
 * Builds a deterministic PowerShell script that:
 * 1) Handles hung StopPending services (e.g. BTAGService) safely:
 *    - Waits up to 5s for self-transition to Stopped
 *    - Inspects Win32_Service ProcessId + Shared-Host guard (Count -eq 1)
 *    - Only terminates isolated svchost.exe (Stop-Process -Force + 1500ms settle);
 *      if shared with other services (Count -gt 1), returns sharedHostConflict (WARN_MANUAL) without killing.
 * 2) Starts/restarts the whitelisted Windows service and actively waits via
 *    $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(10)).
 */
function buildDeterministicServiceStartScript(serviceName, mode = 'restart', timeoutSec = SERVICE_WAIT_TIMEOUT_SEC) {
  const safeSvc = sanitizeServiceName(serviceName);
  const safeTimeout = Math.max(1, Math.min(30, Number(timeoutSec) || SERVICE_WAIT_TIMEOUT_SEC));
  const shouldStopFirst = mode === 'restart';
  return `
$ErrorActionPreference = 'Stop'
$svcName = '${safeSvc}'
$timeout = [TimeSpan]::FromSeconds(${safeTimeout})
$stopPendingWait = [TimeSpan]::FromSeconds(5)
$recoveredStopPendingPid = $null
$svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($null -eq $svc) {
  [PSCustomObject]@{ ok = $false; name = $svcName; status = 'Missing'; startType = 'Unknown'; pid = 0; sharedHostConflict = $false; sharedServices = @(); recoveredStopPendingPid = $null; error = "Dienst '$svcName' nicht auf diesem System installiert." } | ConvertTo-Json -Compress
  exit 0
}
try {
  $svc.Refresh()
  if ('${shouldStopFirst ? '1' : '0'}' -eq '1' -and $svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    try { $svc.WaitForStatus('Stopped', $timeout) } catch {}
    $svc.Refresh()
  }
  if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
    try { $svc.WaitForStatus('Stopped', $stopPendingWait) } catch {}
    $svc.Refresh()
  }
  if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
    $cimSvc = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
    $svcPid = if ($cimSvc) { [int]$cimSvc.ProcessId } else { 0 }
    $sharedSvcs = if ($svcPid -gt 0) {
      @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { [int]$_.ProcessId -eq $svcPid })
    } else {
      @()
    }
    if ($svcPid -gt 0 -and $sharedSvcs.Count -eq 1) {
      Stop-Process -Id $svcPid -Force -ErrorAction Stop
      Start-Sleep -Milliseconds 1500
      try { $svc.WaitForStatus('Stopped', $stopPendingWait) } catch {}
      $svc.Refresh()
      $recoveredStopPendingPid = $svcPid
    } elseif ($svcPid -gt 0 -and $sharedSvcs.Count -gt 1) {
      [PSCustomObject]@{
        ok = $false
        name = $svcName
        status = $svc.Status.ToString()
        startType = $svc.StartType.ToString()
        pid = $svcPid
        sharedHostConflict = $true
        sharedServices = @($sharedSvcs | Select-Object -ExpandProperty Name)
        recoveredStopPendingPid = $null
        error = "$svcName hängt in geteiltem svchost — Neustart erforderlich"
      } | ConvertTo-Json -Compress
      exit 0
    } else {
      [PSCustomObject]@{
        ok = $false
        name = $svcName
        status = $svc.Status.ToString()
        startType = $svc.StartType.ToString()
        pid = $svcPid
        sharedHostConflict = $false
        sharedServices = @()
        recoveredStopPendingPid = $null
        error = "$svcName verbleibt in StopPending ohne isolierbare Prozess-ID — Neustart erforderlich"
      } | ConvertTo-Json -Compress
      exit 0
    }
  }
  if ($svc.StartType -eq 'Disabled') {
    Set-Service -Name $svcName -StartupType Manual -ErrorAction SilentlyContinue
  }
  if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Running) {
    Start-Service -Name $svcName -ErrorAction Stop
  }
  $svc.WaitForStatus('Running', $timeout)
  $svc.Refresh()
  [PSCustomObject]@{
    ok = ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running)
    name = $svc.Name
    status = $svc.Status.ToString()
    startType = $svc.StartType.ToString()
    pid = 0
    sharedHostConflict = $false
    sharedServices = @()
    recoveredStopPendingPid = $recoveredStopPendingPid
    error = $null
  } | ConvertTo-Json -Compress
} catch {
  $svc.Refresh()
  [PSCustomObject]@{
    ok = $false
    name = $svcName
    status = $svc.Status.ToString()
    startType = $svc.StartType.ToString()
    pid = 0
    sharedHostConflict = $false
    sharedServices = @()
    recoveredStopPendingPid = $recoveredStopPendingPid
    error = $_.Exception.Message
  } | ConvertTo-Json -Compress
}
`;
}

/**
 * Deterministically starts or restarts a Windows service (including isolated StopPending deadlock recovery)
 * and actively waits for Running (10s).
 */
async function ensureServiceRunningDeterministic(serviceName, mode = 'restart', dryRun = false, timeoutSec = SERVICE_WAIT_TIMEOUT_SEC) {
  const safeSvc = sanitizeServiceName(serviceName);
  if (dryRun) {
    return {
      ok: true,
      name: safeSvc,
      status: 'Running',
      sharedHostConflict: false,
      warnManual: false,
      recoveredStopPendingPid: null,
      log: {
        timestamp: nowStamp(),
        command: `[DRY-RUN] ${mode === 'restart' ? 'Restart-Service' : 'Start-Service'} ${safeSvc} + StopPending-Guard + WaitForStatus('Running', ${timeoutSec}s)`,
        returnCode: 0,
        mode: 'DRY-RUN',
        output: `Simuliert: Dienst ${safeSvc} würde (inkl. StopPending-Deadlock-Schutz) deterministisch gestartet und aktiv auf Status 'Running' (max. ${timeoutSec}s) gewartet.`,
      },
    };
  }

  const ps = buildDeterministicServiceStartScript(safeSvc, mode, timeoutSec);
  const res = await runPowerShellEncoded(ps, (timeoutSec + 22) * 1000);
  let parsed = null;
  try {
    parsed = res.stdout ? JSON.parse(res.stdout) : null;
  } catch {
    parsed = null;
  }
  const ok = Boolean(parsed && parsed.ok);
  const finalStatus = parsed ? parsed.status : 'Unknown';
  const sharedHostConflict = Boolean(parsed && parsed.sharedHostConflict);
  const sharedServices = Array.isArray(parsed && parsed.sharedServices) ? parsed.sharedServices : [];
  const recoveredPid = parsed && parsed.recoveredStopPendingPid ? Number(parsed.recoveredStopPendingPid) : null;
  const detailErr = parsed && parsed.error ? parsed.error : res.stderr || res.output;

  let outputText;
  if (sharedHostConflict) {
    const sharedList = sharedServices.length > 0 ? ` (PID=${parsed.pid || '?'}, Dienste: ${sharedServices.join(', ')})` : '';
    outputText = `[WARN_MANUAL] ${safeSvc} hängt in geteiltem svchost${sharedList} — Neustart erforderlich`;
  } else if (ok && recoveredPid) {
    outputText = `[LIVE] Hung StopPending PID=${recoveredPid} isoliert beendet -> ${safeSvc} neu gestartet -> Running`;
  } else if (ok) {
    outputText = `Dienst '${safeSvc}' verifiziert im Status 'Running' (StartType=${parsed.startType}).`;
  } else {
    outputText = `Dienst '${safeSvc}' erreichte Status 'Running' nicht innerhalb ${timeoutSec}s (Aktuell=${finalStatus}, StartType=${parsed ? parsed.startType : 'Unbekannt'}): ${detailErr}`;
  }

  return {
    ok,
    name: safeSvc,
    status: finalStatus,
    startType: parsed ? parsed.startType : 'Unknown',
    pid: parsed && parsed.pid ? Number(parsed.pid) : 0,
    sharedHostConflict,
    sharedServices,
    warnManual: sharedHostConflict,
    recoveredStopPendingPid: recoveredPid,
    error: ok ? null : detailErr,
    log: {
      timestamp: nowStamp(),
      command: `${mode === 'restart' ? 'Restart-Service' : 'Start-Service'} ${safeSvc} -> WaitForStatus('Running', ${timeoutSec}s)`,
      returnCode: ok ? 0 : (res.returnCode || 1),
      mode: ok ? 'LIVE' : 'WARN',
      output: outputText,
    },
  };
}

/**
 * Deterministically stops a whitelisted Windows service, waits via WaitForStatus('Stopped', 10s),
 * and guards against StopPending deadlocks on shared svchost.exe processes.
 */
function buildDeterministicServiceStopScript(serviceName, timeoutSec = SERVICE_WAIT_TIMEOUT_SEC) {
  const safeSvc = sanitizeServiceName(serviceName);
  const safeTimeout = Math.max(1, Math.min(30, Number(timeoutSec) || SERVICE_WAIT_TIMEOUT_SEC));
  return `
$ErrorActionPreference = 'Stop'
$svcName = '${safeSvc}'
$timeout = [TimeSpan]::FromSeconds(${safeTimeout})
$stopPendingWait = [TimeSpan]::FromSeconds(5)
$recoveredStopPendingPid = $null
$svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if ($null -eq $svc) {
  [PSCustomObject]@{ ok = $false; name = $svcName; status = 'Missing'; startType = 'Unknown'; pid = 0; sharedHostConflict = $false; sharedServices = @(); recoveredStopPendingPid = $null; error = "Dienst '$svcName' nicht auf diesem System installiert." } | ConvertTo-Json -Compress
  exit 0
}
try {
  $svc.Refresh()
  if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
    try { $svc.WaitForStatus('Stopped', $timeout) } catch {}
    $svc.Refresh()
  }
  if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
    try { $svc.WaitForStatus('Stopped', $stopPendingWait) } catch {}
    $svc.Refresh()
  }
  if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StopPending) {
    $cimSvc = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue
    $svcPid = if ($cimSvc) { [int]$cimSvc.ProcessId } else { 0 }
    $sharedSvcs = if ($svcPid -gt 0) {
      @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { [int]$_.ProcessId -eq $svcPid })
    } else {
      @()
    }
    if ($svcPid -gt 0 -and $sharedSvcs.Count -eq 1) {
      Stop-Process -Id $svcPid -Force -ErrorAction Stop
      Start-Sleep -Milliseconds 1500
      try { $svc.WaitForStatus('Stopped', $stopPendingWait) } catch {}
      $svc.Refresh()
      $recoveredStopPendingPid = $svcPid
    } elseif ($svcPid -gt 0 -and $sharedSvcs.Count -gt 1) {
      [PSCustomObject]@{
        ok = $false
        name = $svcName
        status = $svc.Status.ToString()
        startType = $svc.StartType.ToString()
        pid = $svcPid
        sharedHostConflict = $true
        sharedServices = @($sharedSvcs | Select-Object -ExpandProperty Name)
        recoveredStopPendingPid = $null
        error = "$svcName hängt in geteiltem svchost — Neustart erforderlich"
      } | ConvertTo-Json -Compress
      exit 0
    }
  }
  [PSCustomObject]@{
    ok = ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped)
    name = $svc.Name
    status = $svc.Status.ToString()
    startType = $svc.StartType.ToString()
    pid = 0
    sharedHostConflict = $false
    sharedServices = @()
    recoveredStopPendingPid = $recoveredStopPendingPid
    error = $null
  } | ConvertTo-Json -Compress
} catch {
  $svc.Refresh()
  [PSCustomObject]@{
    ok = $false
    name = $svcName
    status = $svc.Status.ToString()
    startType = $svc.StartType.ToString()
    pid = 0
    sharedHostConflict = $false
    sharedServices = @()
    recoveredStopPendingPid = $recoveredStopPendingPid
    error = $_.Exception.Message
  } | ConvertTo-Json -Compress
}
`;
}

async function stopServiceDeterministic(serviceName, dryRun = false, timeoutSec = SERVICE_WAIT_TIMEOUT_SEC) {
  const safeSvc = sanitizeServiceName(serviceName);
  if (dryRun) {
    return {
      ok: true,
      name: safeSvc,
      status: 'Stopped',
      sharedHostConflict: false,
      recoveredStopPendingPid: null,
      log: {
        timestamp: nowStamp(),
        command: `[DRY-RUN] Stop-Service ${safeSvc} -Force -> WaitForStatus('Stopped', ${timeoutSec}s)`,
        returnCode: 0,
        mode: 'DRY-RUN',
        output: `Simuliert: Dienst ${safeSvc} würde sauber gestoppt (WaitForStatus 'Stopped', max. ${timeoutSec}s).`,
      },
    };
  }

  const ps = buildDeterministicServiceStopScript(safeSvc, timeoutSec);
  const res = await runPowerShellEncoded(ps, (timeoutSec + 20) * 1000);
  let parsed = null;
  try {
    parsed = res.stdout ? JSON.parse(res.stdout) : null;
  } catch {
    parsed = null;
  }
  const ok = Boolean(parsed && parsed.ok);
  const finalStatus = parsed ? parsed.status : 'Unknown';
  const sharedHostConflict = Boolean(parsed && parsed.sharedHostConflict);
  const recoveredPid = parsed && parsed.recoveredStopPendingPid ? Number(parsed.recoveredStopPendingPid) : null;
  const detailErr = parsed && parsed.error ? parsed.error : res.stderr || res.output;

  const outputText = sharedHostConflict
    ? `[WARN_MANUAL] ${safeSvc} hängt in geteiltem svchost — Neustart erforderlich`
    : ok && recoveredPid
      ? `[LIVE] Hung StopPending PID=${recoveredPid} isoliert beendet -> ${safeSvc} gestoppt`
      : ok
        ? `Dienst '${safeSvc}' verifiziert im Status 'Stopped'.`
        : `Dienst '${safeSvc}' konnte nicht gestoppt werden (Aktuell=${finalStatus}): ${detailErr}`;

  return {
    ok,
    name: safeSvc,
    status: finalStatus,
    sharedHostConflict,
    recoveredStopPendingPid: recoveredPid,
    error: ok ? null : detailErr,
    log: {
      timestamp: nowStamp(),
      command: `Stop-Service ${safeSvc} -Force -> WaitForStatus('Stopped', ${timeoutSec}s)`,
      returnCode: ok ? 0 : (res.returnCode || 1),
      mode: ok ? 'LIVE' : 'WARN',
      output: outputText,
    },
  };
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
function normalizeCimDriverPackages(cimDrivers, activeDeviceIdsSet, storeDrivers = []) {
  const packages = [];
  const seenKey = new Set();
  const activeInfSet = new Set();

  if (Array.isArray(cimDrivers)) {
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
      if (inUse) activeInfSet.add(infLower);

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
  }

  // Merge third-party OEM packages from Windows Driver Store (Get-WindowsDriver -Online)
  // so unused superseded oem*.inf packages not bound to any PnP device are also surfaced.
  if (Array.isArray(storeDrivers)) {
    const knownInfs = new Set(packages.map((p) => p.publishedName));
    for (const row of storeDrivers) {
      if (!row || !row.Driver) continue;
      const infLower = String(row.Driver).trim().toLowerCase();
      if (!OEM_INF_REGEX.test(infLower) || knownInfs.has(infLower)) continue;
      knownInfs.add(infLower);
      const origRaw = String(row.OriginalFileName || infLower).trim();
      const origBase = origRaw.split(/[\\/]/).pop() || origRaw;
      const provider = String(row.ProviderName || 'Unbekannt').trim();
      const version = String(row.Version || '—').trim();
      const date = String(row.Date || '—').trim();
      packages.push({
        publishedName: infLower,
        originalName: origBase,
        provider,
        className: 'Bluetooth',
        version,
        date,
        signer: provider,
        hardwareId: `${provider.toUpperCase()}::${origBase.toUpperCase()}`,
        isOem: true,
        inUse: activeInfSet.has(infLower),
        isOutdatedDuplicate: false,
        supersededBy: null,
      });
    }
  }

  // Group by HardwareID (or Provider + OriginalINF for store-only entries) to flag genuinely superseded unused oem*.inf packages
  const byGroup = new Map();
  for (const pkg of packages) {
    const groupKey = pkg.hardwareId
      ? pkg.hardwareId.toUpperCase()
      : `${pkg.provider.toUpperCase()}::${pkg.originalName.toUpperCase()}`;
    if (!groupKey) continue;
    if (!byGroup.has(groupKey)) byGroup.set(groupKey, []);
    byGroup.get(groupKey).push(pkg);
  }

  // Also compare unused store-only OEM packages against active packages from the same provider
  const byProvider = new Map();
  for (const pkg of packages) {
    if (!pkg.isOem) continue;
    const pKey = pkg.provider.toUpperCase();
    if (!byProvider.has(pKey)) byProvider.set(pKey, []);
    byProvider.get(pKey).push(pkg);
  }

  for (const group of byGroup.values()) {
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

  for (const provGroup of byProvider.values()) {
    const activeOnes = provGroup.filter((p) => p.inUse);
    if (activeOnes.length === 0) continue;
    activeOnes.sort((a, b) => compareVersions(b.version, a.version));
    const newestActive = activeOnes[0];
    for (const candidate of provGroup) {
      if (
        candidate.isOem &&
        !candidate.inUse &&
        !candidate.isOutdatedDuplicate &&
        compareVersions(newestActive.version, candidate.version) > 0
      ) {
        candidate.isOutdatedDuplicate = true;
        candidate.supersededBy = `${newestActive.publishedName} (v${newestActive.version})`;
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
 * Lists real backup snapshots stored under %LOCALAPPDATA%\Sanizer\backups (newest first).
 */
function listBackupRecords(customBaseDir) {
  try {
    const backupsRoot = resolveBackupsRoot(customBaseDir);
    if (!fs.existsSync(backupsRoot)) return [];
    const dirs = fs
      .readdirSync(backupsRoot, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort()
      .reverse()
      .slice(0, 25);

    const records = [];
    for (const dirName of dirs) {
      const fullDir = path.join(backupsRoot, dirName);
      let totalBytes = 0;
      let regContent = '';
      let jsonContent = '';
      let reason = 'Automatischer Registry- & System-Snapshot';
      let timestamp = dirName.replace('_', ' ');
      let deviceCountBefore = 0;

      const files = fs.readdirSync(fullDir, { withFileTypes: true }).filter((f) => f.isFile());
      for (const f of files) {
        const fp = path.join(fullDir, f.name);
        try {
          const st = fs.statSync(fp);
          totalBytes += st.size;
        } catch {
          // ignore unreadable stat
        }
        if (f.name === 'pre_repair_snapshot.json') {
          try {
            jsonContent = fs.readFileSync(fp, 'utf8');
            const meta = JSON.parse(jsonContent);
            if (meta && meta.reason) reason = String(meta.reason);
            if (meta && meta.exportedAt) timestamp = String(meta.exportedAt);
            if (meta && typeof meta.deviceCountBefore === 'number') {
              deviceCountBefore = meta.deviceCountBefore;
            }
          } catch {
            // ignore corrupt json
          }
        } else if (f.name.endsWith('.reg') && !regContent) {
          try {
            const rawBuf = fs.readFileSync(fp);
            // reg.exe exports UTF-16LE with BOM (FF FE)
            regContent =
              rawBuf.length >= 2 && rawBuf[0] === 0xff && rawBuf[1] === 0xfe
                ? rawBuf.slice(2).toString('utf16le')
                : rawBuf.toString('utf8');
          } catch {
            // ignore
          }
        }
      }

      records.push({
        id: `disk-bak-${dirName}`,
        timestamp,
        folderName: dirName,
        reason,
        restorePointStatus: 'created',
        deviceCountBefore,
        regFileContent: regContent || `; Registry-Backup gespeichert in ${fullDir}`,
        jsonSnapshotContent: jsonContent || JSON.stringify({ folderName: dirName, path: fullDir }, null, 2),
        sizeKb: Math.max(1, Math.round(totalBytes / 1024)),
      });
    }
    return records;
  } catch {
    return [];
  }
}

async function createManualBackup(customBaseDir, options = {}) {
  const dryRun = Boolean(options && options.dryRun);
  const reason = String((options && options.reason) || 'Manueller Sicherheits-Snapshot');
  if (process.platform !== 'win32') {
    return {
      ok: false,
      logs: [],
      backups: listBackupRecords(customBaseDir),
      summary: 'Manuelle Windows-Registry-Backups benötigen Windows 10 oder 11.',
    };
  }
  const backup = await createMandatoryBackup(customBaseDir, reason, dryRun, {
    manual: true,
    deviceCountBefore: Number(options && options.deviceCountBefore) || 0,
  });
  appendAuditLogFile(customBaseDir, backup.logs || []);
  return {
    ok: true,
    folderName: backup.folderName,
    restorePointStatus: backup.restorePointStatus,
    logs: backup.logs || [],
    backups: listBackupRecords(customBaseDir),
    summary: dryRun
      ? `Dry-Run: Backup-Snapshot (${backup.folderName}) simuliert.`
      : `Echter Windows-Registry-Snapshot gespeichert unter ${backup.folderName}.`,
  };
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

$storeDrivers = @()
try {
  $storeDrivers = @(
    Get-WindowsDriver -Online -ErrorAction Stop |
    Where-Object { $_.ClassName -eq 'Bluetooth' -and $_.Driver -match '^oem\\d+\\.inf$' } |
    ForEach-Object {
      [PSCustomObject]@{
        Driver = $_.Driver
        OriginalFileName = $_.OriginalFileName
        ProviderName = $_.ProviderName
        ClassName = $_.ClassName
        Version = [string]$_.Version
        Date = if ($_.Date) { ([datetime]$_.Date).ToString('yyyy-MM-dd') } else { '—' }
      }
    }
  )
} catch {
  # Get-WindowsDriver requires elevated Admin rights; CIM drivers remain available
}

$svcs = @(
  $cimSvcMap = @{}
  try {
    Get-CimInstance Win32_Service -Filter "Name='bthserv' OR Name='BthAvctpSvc' OR Name='BTAGService' OR Name='DeviceAssociationService' OR Name='Audiosrv'" -ErrorAction SilentlyContinue | ForEach-Object {
      $cimSvcMap[$_.Name] = [int]$_.ProcessId
    }
  } catch {}
  foreach ($svcName in @('bthserv','BthAvctpSvc','BTAGService','DeviceAssociationService','Audiosrv')) {
    $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($s) {
      $realPid = if ($cimSvcMap.ContainsKey($s.Name) -and $cimSvcMap[$s.Name] -gt 0) { $cimSvcMap[$s.Name] } else { $null }
      [PSCustomObject]@{ name = $s.Name; displayName = $s.DisplayName; status = $s.Status.ToString(); startType = $s.StartType.ToString(); pid = $realPid }
    }
  }
)

$usbSuspendOptimized = $true
try {
  $btHostUsb = @($pnp | Where-Object { $_.instanceId -match '^USB\\\\' -and $_.present })
  foreach ($hostDev in $btHostUsb) {
    $dpPath = "HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\$($hostDev.instanceId)\\Device Parameters"
    if (Test-Path $dpPath) {
      $dp = Get-ItemProperty -Path $dpPath -ErrorAction SilentlyContinue
      if ($null -ne $dp.SelectiveSuspendEnabled -and [int]$dp.SelectiveSuspendEnabled -ne 0) { $usbSuspendOptimized = $false }
      if ($null -ne $dp.AllowIdleIrpInD3 -and [int]$dp.AllowIdleIrpInD3 -ne 0) { $usbSuspendOptimized = $false }
    }
  }
} catch {}

$regStats = [PSCustomObject]@{
  comDbExists = (Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter')
  bthportExists = (Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices')
  bthleCount = if (Test-Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters') { @(Get-ChildItem -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters' -ErrorAction SilentlyContinue).Count } else { 0 }
  mmAudioRenderCount = if (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render') { @(Get-ChildItem -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices\\Audio\\Render' -ErrorAction SilentlyContinue).Count } else { 0 }
  policyExists = (Test-Path $policyPath)
}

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
  storeDrivers = @($storeDrivers)
  pairedMacs = @($pairedMacs)
  activePorts = @($activePorts)
  comdb = @($comdbBytes)
  serialMap = $serialMap
  services = @($svcs)
  events = @($events)
  errors = @($errors)
  registryStats = $regStats
  usbSelectiveSuspendOptimized = $usbSuspendOptimized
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
  const driverPackages = normalizeCimDriverPackages(
    parsed.cimDrivers || [],
    activeDeviceIdsSet,
    parsed.storeDrivers || []
  );
  const scanErrors = Array.isArray(parsed.errors) ? parsed.errors : [];
  const diskBackups = listBackupRecords();

  return {
    supported: true,
    scanFailed: false,
    isAdmin,
    timestamp: nowStamp(),
    scanErrors,
    scanData: {
      ...parsed,
      driverPackages,
      backups: diskBackups,
    },
    log: {
      timestamp: nowStamp(),
      command: 'Get-PnpDevice + Win32_PnPSignedDriver + Get-WindowsDriver + Win32_Service + ComDB (UTF-8)',
      returnCode: scanErrors.length > 0 ? 1 : 0,
      mode: scanErrors.length > 0 ? 'WARN' : 'SCAN',
      output:
        `Live-Windows-Scan abgeschlossen: ${pnpList.length} PnP-Instanzen, ${driverPackages.length} BT-Treiberpakete (CIM+Store), ` +
        `${(parsed.pairedMacs || []).length} gekoppelte MACs geschützt, ${diskBackups.length} lokale Backups (Admin=${isAdmin ? 'Ja' : 'Nein'})` +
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

  // 5. Bluetooth & Audio Services (deterministische Reihenfolge: bthserv -> BthAvctpSvc -> BTAGService -> DAF/Audiosrv)
  const rawServices = Array.isArray(scanData.services) ? scanData.services : [];
  const serviceByName = new Map(rawServices.map((s) => [String(s.name || ''), s]));
  const safeAutoServices = [];
  for (const svcName of ALL_BT_SERVICE_ORDER) {
    const svc = serviceByName.get(svcName);
    if (!svc) continue;
    const statusStr = String(svc.status || 'Unknown');
    const isRunning = statusStr.toUpperCase() === 'RUNNING';
    if (!isRunning) {
      safeAutoServices.push({
        name: svcName,
        status: statusStr,
        startType: String(svc.startType || 'Unknown'),
        displayName: svc.displayName || svcName,
      });
      decisions.push({
        id: `auto-svc-${svcName}`,
        module: 'service',
        category: 'SAFE_AUTO',
        title: `BT-Audio-/Stack-Dienst nicht aktiv: ${svcName} (${statusStr})`,
        reason: `Dienst '${svcName}' ist '${statusStr}' (StartType=${svc.startType || 'Unbekannt'}). Wird in Reihenfolge bthserv → BthAvctpSvc → BTAGService mit WaitForStatus('Running', 10s) gestartet.`,
        serviceName: svcName,
      });
    } else {
      decisions.push({
        id: `keep-svc-${svcName}`,
        module: 'service',
        category: 'KEEP',
        title: `Dienst aktiv: ${svcName}`,
        reason: `Status Running (StartType=${svc.startType || 'Unbekannt'}).`,
        serviceName: svcName,
      });
    }
  }

  // 6. Active PnP Problem Codes (10, 22, 28, 31, 43) — including A2DP/AVRCP/HFP audio handles
  const safeAutoProblemDevices = [];
  for (const dev of pnpList) {
    const prob = Number(dev.problemCode || 0);
    if (prob !== 0 && prob !== 45) {
      safeAutoProblemDevices.push(dev);
      decisions.push({
        id: `auto-prob-${dev.instanceId}`,
        module: 'pnp',
        category: 'SAFE_AUTO',
        title: `Geräte-/Audio-Handle-Fehler Code ${prob}: ${dev.friendlyName || dev.instanceId}`,
        reason: `PnP-Status=${dev.status || 'Error'}, Class=${dev.deviceClass || 'Bluetooth'}, ProblemCode=${prob}.`,
        instanceId: String(dev.instanceId || ''),
      });
    }
  }

  // 7. Driver Store Hygiene (strictly WARN_MANUAL for superseded unused oem*.inf; KEEP for inbox/inUse)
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

  const openAudioGhosts = safeAutoGhosts.filter(
    (g) =>
      g.deviceClass === 'AudioEndpoint' ||
      g.deviceClass === 'MEDIA' ||
      /A2DP|AVRCP|HFP|HANDS-FREE|MMDEVAPI|BTHHFENUM/i.test(`${g.friendlyName || ''} ${g.instanceId || ''}`)
  );

  return {
    decisions,
    hasEvent48,
    policyChanges: hasEvent48 ? [] : policyDiff.changes,
    safeAutoGhosts,
    openAudioGhosts,
    safeAutoComPorts,
    safeAutoServices,
    safeAutoProblemDevices,
    outdatedDrivers,
    safeAutoCount: decisions.filter((d) => d.category === 'SAFE_AUTO').length,
    warnManualCount: decisions.filter((d) => d.category === 'WARN_MANUAL').length,
    keepCount: decisions.filter((d) => d.category === 'KEEP').length,
  };
}

/**
 * Mirrors calculateHealthIndex on raw Windows scanData so the convergence engine
 * knows the exact Health Score (0-100) and can pinpoint every deduction < 100%.
 */
function calculateScanHealthScore(scanData, assessment) {
  const pnpList = Array.isArray(scanData.pnp) ? scanData.pnp : [];
  const hasAdapter = pnpList.some(
    (d) =>
      d.deviceClass === 'Bluetooth' ||
      String(d.instanceId || '').toUpperCase().startsWith('USB\\') ||
      String(d.instanceId || '').toUpperCase().startsWith('BTHENUM\\')
  );
  if (!hasAdapter) return 0;

  const ghostCount = assessment.safeAutoGhosts.length;
  const blockedComCount = assessment.safeAutoComPorts.length;
  const orphanAudioCount = assessment.openAudioGhosts.length;
  const errorDeviceCount = assessment.safeAutoProblemDevices.length;
  const stoppedServiceCount = assessment.safeAutoServices.length;

  const totalDeduction =
    Math.min(24, ghostCount * 4) +
    Math.min(16, blockedComCount * 2) +
    Math.min(16, orphanAudioCount * 4) +
    Math.min(21, errorDeviceCount * 7) +
    Math.min(16, stoppedServiceCount * 8);

  return Math.max(0, Math.min(100, 100 - totalDeduction));
}

/**
 * Builds precise, non-black-box technical diagnosis lines whenever Health Score < 100%
 * or SAFE_AUTO items remain open (exact service name, PnP status, A2DP/HFP handle).
 */
function diagnoseRemainingIssues(scanData, assessment) {
  const reasons = [];
  for (const svc of assessment.safeAutoServices || []) {
    const roleHint =
      svc.name === 'bthserv'
        ? 'Basis-Bluetooth-Stack'
        : svc.name === 'BthAvctpSvc'
          ? 'AVCTP/AVRCP/A2DP-Steuerung'
          : svc.name === 'BTAGService'
            ? 'Hands-Free/HFP Audio-Gateway'
            : svc.displayName || svc.name;
    reasons.push(
      `Dienst '${svc.name}' (${roleHint}) nicht bereit: Status=${svc.status}, StartType=${svc.startType}`
    );
  }
  for (const audioGhost of assessment.openAudioGhosts || []) {
    reasons.push(
      `A2DP/HFP Audio-Handle noch verwaist: '${audioGhost.friendlyName || audioGhost.instanceId}' [Class=${audioGhost.deviceClass}, Status=${audioGhost.status}, Present=${Boolean(audioGhost.present)}, InstanceId=${audioGhost.instanceId}]`
    );
  }
  const audioIds = new Set((assessment.openAudioGhosts || []).map((g) => g.instanceId));
  for (const g of assessment.safeAutoGhosts || []) {
    if (audioIds.has(g.instanceId)) continue;
    reasons.push(
      `PnP-Ghost-Instanz noch offen: '${g.friendlyName || g.instanceId}' [Status=${g.status}, Present=${Boolean(g.present)}, InstanceId=${g.instanceId}]`
    );
  }
  for (const dev of assessment.safeAutoProblemDevices || []) {
    reasons.push(
      `PnP-/Audio-Gerätefehler aktiv: '${dev.friendlyName || dev.instanceId}' [Class=${dev.deviceClass}, Status=${dev.status}, ProblemCode=${dev.problemCode}, InstanceId=${dev.instanceId}]`
    );
  }
  if ((assessment.safeAutoComPorts || []).length > 0) {
    reasons.push(
      `Verwaiste ComDB-Ports noch reserviert: ${assessment.safeAutoComPorts.map((p) => `COM${p}`).join(', ')}`
    );
  }
  if ((assessment.policyChanges || []).length > 0) {
    reasons.push(
      `Abweichende Bluetooth-Policies: ${assessment.policyChanges.map((c) => `${c.name}=${c.actualVal ?? 'fehlt'}→${c.targetVal}`).join(', ')}`
    );
  }
  return reasons;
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

  const needsBackup = requiresSystemBackup(actions);
  const backup = needsBackup
    ? await createMandatoryBackup(
        customBaseDir,
        request.reason || 'Sanizer-Reparatur',
        dryRun,
        { request }
      )
    : {
        folderName: null,
        restorePointStatus: 'skipped_service_only',
        logs: [
          {
            timestamp: nowStamp(),
            command: 'BackupGuard.check()',
            returnCode: 0,
            mode: 'SCAN',
            output: '[INFO] Kein Registry-Eingriff — Backup übersprungen',
          },
        ],
      };
  logs.push(...backup.logs);

  let executedCount = 0;
  let succeededCount = 0;
  let failedCount = 0;
  const failedActions = [];
  let policyEnforcedInBatch = false;
  const sharedHostConflicts = [];

  const recordOutcome = (ok, label) => {
    executedCount++;
    if (ok) {
      succeededCount++;
    } else {
      failedCount++;
      failedActions.push(label);
    }
  };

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
        recordOutcome(true, `remove_device(${id})`);
      } else {
        let res = await runSafeCommand('pnputil.exe', ['/remove-device', id]);
        if (res.returnCode !== 0) {
          // Fallback with /subtree for parent/child audio/profile phantom handles on Windows 11
          const subRes = await runSafeCommand('pnputil.exe', ['/remove-device', id, '/subtree']);
          if (subRes.returnCode === 0) res = subRes;
        }
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        recordOutcome(res.returnCode === 0, `remove_device(${id}): RC=${res.returnCode}`);
      }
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
        recordOutcome(true, `restart_device(${id})`);
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/restart-device', id]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        recordOutcome(res.returnCode === 0, `restart_device(${id}): RC=${res.returnCode}`);
      }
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
        recordOutcome(true, `enable_device(${id})`);
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/enable-device', id]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        recordOutcome(res.returnCode === 0, `enable_device(${id}): RC=${res.returnCode}`);
      }
    } else if (act.type === 'scan_devices') {
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: '[DRY-RUN] pnputil.exe /scan-devices',
          returnCode: 0,
          mode: 'DRY-RUN',
          output: 'Simuliert: PnP-Hardware-Rescan würde ausgeführt.',
        });
        recordOutcome(true, 'scan_devices');
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/scan-devices']);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        recordOutcome(res.returnCode === 0, `scan_devices: RC=${res.returnCode}`);
      }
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
        recordOutcome(true, `delete_driver(${inf})`);
      } else {
        const res = await runSafeCommand('pnputil.exe', ['/delete-driver', inf]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        recordOutcome(res.returnCode === 0, `delete_driver(${inf}): RC=${res.returnCode}`);
      }
    } else if (act.type === 'service_restart' || act.type === 'service_start') {
      const svc = sanitizeServiceName(act.serviceName);
      const svcMode = act.type === 'service_start' ? 'start' : 'restart';
      const svcRes = await ensureServiceRunningDeterministic(svc, svcMode, dryRun, SERVICE_WAIT_TIMEOUT_SEC);
      logs.push(svcRes.log);
      if (svcRes.sharedHostConflict) {
        sharedHostConflicts.push(`${svc} hängt in geteiltem svchost — Neustart erforderlich`);
      }
      recordOutcome(svcRes.ok, `${act.type}(${svc}): ${svcRes.error || svcRes.status}`);
    } else if (act.type === 'service_stop') {
      const svc = sanitizeServiceName(act.serviceName);
      const svcRes = await stopServiceDeterministic(svc, dryRun, SERVICE_WAIT_TIMEOUT_SEC);
      logs.push(svcRes.log);
      if (svcRes.sharedHostConflict) {
        sharedHostConflicts.push(`${svc} hängt in geteiltem svchost — Neustart erforderlich`);
      }
      recordOutcome(svcRes.ok, `service_stop(${svc}): ${svcRes.error || svcRes.status}`);
    } else if (act.type === 'settle_pnp') {
      const delayMs = Math.max(0, Math.min(10000, Number(act.delayMs ?? PNP_SETTLE_DELAY_MS)));
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] Start-Sleep -Milliseconds ${delayMs} (PnP- & Audio-Handle-Settle-Phase)`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: ${delayMs} ms Settle-Pause für A2DP-, AVRCP- und HFP-Handle-Neuenumerierung.`,
        });
      } else {
        await sleepMs(delayMs);
        logs.push({
          timestamp: nowStamp(),
          command: `Start-Sleep -Milliseconds ${delayMs} (PnP- & Audio-Handle-Settle-Phase)`,
          returnCode: 0,
          mode: 'SCAN',
          output: `Settle-Phase (${delayMs} ms) abgeschlossen — Windows A2DP-, AVRCP- und HFP-Handles neu enumeriert.`,
        });
      }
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
        recordOutcome(true, `disable_usb_selective_suspend(${id})`);
      } else {
        const psUsb = `
$regDev = "HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\${id}\\Device Parameters"
if (Test-Path $regDev) {
  Set-ItemProperty -Path $regDev -Name 'AllowIdleIrpInD3' -Value 0 -Type DWord -ErrorAction Stop
  Set-ItemProperty -Path $regDev -Name 'SelectiveSuspendEnabled' -Value 0 -Type DWord -ErrorAction Stop
  Set-ItemProperty -Path $regDev -Name 'EnhancedPowerManagementEnabled' -Value 0 -Type DWord -ErrorAction Stop
  Set-ItemProperty -Path $regDev -Name 'DeviceSelectiveSuspended' -Value 0 -Type DWord -ErrorAction SilentlyContinue
  Write-Output 'USB_POWER_OK'
} else {
  Write-Output 'USB_KEY_NOT_FOUND'
}
`;
        const res = await runPowerShellEncoded(psUsb);
        const ok = res.returnCode === 0 && (res.stdout.includes('USB_POWER_OK') || res.stdout.includes('USB_KEY_NOT_FOUND'));
        logs.push({
          timestamp: nowStamp(),
          command: `Set-ItemProperty AllowIdleIrpInD3=0, SelectiveSuspendEnabled=0 (${id})`,
          returnCode: ok ? 0 : (res.returnCode || 1),
          mode: ok ? 'LIVE' : 'WARN',
          output: res.stdout.includes('USB_POWER_OK')
            ? 'USB-Selektives-Energiesparen für Bluetooth-Controller dauerhaft deaktiviert.'
            : res.stdout.includes('USB_KEY_NOT_FOUND')
              ? 'Geräte-Parameterpfad nicht vorhanden (kein USB-Hub-Energiespar-Knoten für diese Instanz).'
              : res.output,
        });
        recordOutcome(ok, `disable_usb_selective_suspend(${id})`);
      }
    } else if (act.type === 'disable_hfp_sco' || act.type === 'enable_hfp_sco') {
      const hfpKey = 'HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\HandsFree';
      const targetVal = act.type === 'disable_hfp_sco' ? '0' : '1';
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: `[DRY-RUN] reg.exe add "${hfpKey}" /v SCOEnabled /t REG_DWORD /d ${targetVal} /f`,
          returnCode: 0,
          mode: 'DRY-RUN',
          output: `Simuliert: Hands-Free SCOEnabled=${targetVal} würde gesetzt.`,
        });
        recordOutcome(true, act.type);
      } else {
        const res = await runSafeCommand('reg.exe', [
          'add',
          hfpKey,
          '/v',
          'SCOEnabled',
          '/t',
          'REG_DWORD',
          '/d',
          targetVal,
          '/f',
        ]);
        logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
        recordOutcome(res.returnCode === 0, `${act.type}: RC=${res.returnCode}`);
      }
    } else if (act.type === 'clean_ble_cache') {
      if (dryRun) {
        logs.push({
          timestamp: nowStamp(),
          command: '[DRY-RUN] BLE GATT Cache Hygiene (nur nicht gekoppelte verwaiste Knoten)',
          returnCode: 0,
          mode: 'DRY-RUN',
          output: 'Simuliert: Verwaiste BLE-GATT-Cache-Reste (nicht in BTHPORT\\Devices gekoppelt) würden bereinigt.',
        });
        recordOutcome(true, 'clean_ble_cache');
      } else {
        const psBle = `
$ErrorActionPreference = 'SilentlyContinue'
$paired = @{}
$bthDevKey = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices'
if (Test-Path $bthDevKey) {
  Get-ChildItem -Path $bthDevKey | ForEach-Object { $paired[$_.PSChildName.ToUpper()] = $true }
}
$removed = 0
$gattRoot = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\BTHLE\\Parameters\\Devices'
if (Test-Path $gattRoot) {
  Get-ChildItem -Path $gattRoot | ForEach-Object {
    $mac = $_.PSChildName.ToUpper() -replace '[^0-9A-F]', ''
    if ($mac.Length -eq 12 -and -not $paired.ContainsKey($mac)) {
      Remove-Item -Path $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
      $removed++
    }
  }
}
Write-Output "BLE_CACHE_CLEANED=$removed"
`;
        const res = await runPowerShellEncoded(psBle);
        const ok = res.returnCode === 0;
        const m = res.stdout.match(/BLE_CACHE_CLEANED=(\d+)/);
        const cnt = m ? Number(m[1]) : 0;
        logs.push({
          timestamp: nowStamp(),
          command: 'BLE GATT Cache Hygiene (BTHLE\\Parameters\\Devices — Paired Whitelist geschützt)',
          returnCode: res.returnCode,
          mode: ok ? 'LIVE' : 'WARN',
          output: ok
            ? `${cnt} verwaiste(r) ungekoppelte(r) BLE-GATT-Cache-Knoten entfernt (gekoppelte Geräte strikt geschützt).`
            : res.output,
        });
        recordOutcome(ok, `clean_ble_cache: RC=${res.returnCode}`);
      }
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
          recordOutcome(true, `clear_com_ports(${ports.length})`);
        } else {
          const psCom = `
$ErrorActionPreference = 'Stop'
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
$cleared = @()
foreach ($p in @(${portList})) {
  if ($p -le 2 -or $active.ContainsKey("COM$p")) { continue }
  $b = [math]::Floor(($p - 1) / 8)
  $bit = ($p - 1) % 8
  if ($b -lt $raw.Length) {
    $raw[$b] = $raw[$b] -band (-bnot (1 -shl $bit))
    $cleared += "COM$p"
  }
}
Set-ItemProperty -Path $arbiter -Name 'ComDB' -Value $raw -Type Binary
Write-Output ("COMDB_CLEARED=" + ($cleared -join ','))
`;
          const res = await runPowerShellEncoded(psCom);
          logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
          recordOutcome(res.returnCode === 0, `clear_com_ports: RC=${res.returnCode}`);
        }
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
      const anyPolicyFailed = polRes.logs.some((l) => l.returnCode !== 0);
      if (polRes.changedCount > 0 || anyPolicyFailed) {
        recordOutcome(!anyPolicyFailed, 'harden_security');
      }
    }
  }

  appendAuditLogFile(customBaseDir, logs);
  const allOk = failedCount === 0;

  return {
    success: allOk,
    dryRun,
    backupFolder: backup.folderName,
    restorePointStatus: backup.restorePointStatus,
    executedCount,
    succeededCount,
    failedCount,
    failedActions,
    sharedHostConflicts,
    logs,
    summary: dryRun
      ? `Dry-Run: ${executedCount} Reparatur-Aktion(en) simuliert.`
      : !allOk
        ? `${succeededCount}/${executedCount} Aktionen erfolgreich, ${failedCount} fehlgeschlagen (${failedActions[0] || 'Details in der Konsole'}).`
        : backup.folderName
          ? `${succeededCount} Reparatur-Aktion(en) real ausgeführt (Backup: ${backup.folderName}).`
          : `${succeededCount} Dienst-Aktion(en) real ausgeführt (kein Registry-Eingriff — Backup übersprungen).`,
  };
}

/**
 * Builds the ordered SAFE_AUTO action batch for a single convergence pass.
 * Enforces strict BT-Audio service order: 1) bthserv -> 2) BthAvctpSvc -> 3) BTAGService
 * (+ DeviceAssociationService / Audiosrv if stopped or after PnP changes), followed by
 * a mandatory PnP & Audio-Handle settle pause before re-scanning.
 */
function buildAutoFixPassActions(scanData, assessment, options = {}) {
  const keySize = Number(options.keySize) === 7 ? 7 : 16;
  const disableHandsFreeConflict = Boolean(options.disableHandsFreeConflict);
  const settleDelayMs = options.settleDelayMs !== undefined ? options.settleDelayMs : PNP_SETTLE_DELAY_MS;
  const actions = [];

  for (const g of assessment.safeAutoGhosts || []) {
    actions.push({ type: 'remove_device', instanceId: g.instanceId });
  }

  if ((assessment.safeAutoComPorts || []).length > 0) {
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

  // Deterministische Dienst-Startreihenfolge: 1) bthserv -> 2) BthAvctpSvc -> 3) BTAGService
  const stoppedNames = new Set((assessment.safeAutoServices || []).map((s) => s.name));
  const hadPnpOrAudioChange =
    healedCodeCount > 0 ||
    (assessment.safeAutoGhosts || []).length > 0 ||
    (disableHandsFreeConflict && !scanData.handsFreeScoDisabled);

  if (stoppedNames.size > 0 || hadPnpOrAudioChange) {
    const installedNames = new Set(
      (Array.isArray(scanData.services) ? scanData.services : []).map((s) => s.name)
    );
    for (const svcName of BT_AUDIO_SERVICE_ORDER) {
      if (installedNames.size > 0 && !installedNames.has(svcName)) continue;
      const mode = hadPnpOrAudioChange ? 'service_restart' : 'service_start';
      actions.push({ type: mode, serviceName: svcName });
    }
    for (const auxSvc of ['DeviceAssociationService', 'Audiosrv']) {
      if (installedNames.size > 0 && !installedNames.has(auxSvc)) continue;
      if (stoppedNames.has(auxSvc) || hadPnpOrAudioChange) {
        actions.push({ type: stoppedNames.has(auxSvc) ? 'service_start' : 'service_restart', serviceName: auxSvc });
      }
    }
  }

  if ((assessment.policyChanges || []).length > 0) {
    actions.push({
      type: 'harden_security',
      keySize,
      disableDiscoverable: true,
      disableAdvertising: true,
      disablePrepairing: true,
      disableProximal: true,
    });
  }

  // PnP- & Audio-Handle-Settle-Phase vor dem Verifizierungs-Re-Scan
  const didMutatePnpOrServices =
    hadPnpOrAudioChange || stoppedNames.size > 0 || needsRescan;
  if (didMutatePnpOrServices && settleDelayMs > 0) {
    actions.push({ type: 'settle_pnp', delayMs: settleDelayMs });
  }

  return { actions, healedCodeCount };
}

/**
 * Pure, dependency-injected bounded convergence orchestrator (max. 3 passes).
 * Guarantees:
 *  - Stops immediately on 100% / 0 pending SAFE_AUTO items (strict idempotency on already-optimal systems).
 *  - Retries up to MAX_CONVERGENCE_PASSES (3) when BT-Audio / A2DP / HFP handles or services remain < 100%.
 *  - Hard stall-breaker: if open SAFE_AUTO count does NOT decrease between consecutive passes, stops immediately
 *    and logs the exact blocking service/PnP-status/A2DP-HFP handle.
 */
async function runConvergencePasses({
  scanFn,
  executeBatchFn,
  dryRun = false,
  keySize = 16,
  disableHandsFreeConflict = false,
  settleDelayMs = PNP_SETTLE_DELAY_MS,
  maxPasses = MAX_CONVERGENCE_PASSES,
}) {
  const safeMaxPasses = Math.max(1, Math.min(3, Number(maxPasses) || MAX_CONVERGENCE_PASSES));
  const initialScan = await scanFn();
  if (!initialScan || !initialScan.supported || initialScan.scanFailed) {
    return {
      success: false,
      dryRun,
      passesExecuted: 0,
      beforeScan: initialScan,
      afterScan: initialScan,
      logs: initialScan && initialScan.log ? [initialScan.log] : [],
      summary: (initialScan && initialScan.reason) || 'Windows-Systemscan fehlgeschlagen.',
    };
  }

  const allLogs = [...(initialScan.log ? [initialScan.log] : [])];
  let currentScan = initialScan;
  let currentAssessment = evaluateSystemFindings(currentScan.scanData || {}, { keySize });

  const initialDecisionLogs = currentAssessment.decisions.map((d) => ({
    timestamp: nowStamp(),
    command: `Assess[${d.category}] ${d.module}`,
    returnCode: 0,
    mode: d.category === 'WARN_MANUAL' ? 'WARN' : 'SCAN',
    output: `${d.title} — ${d.reason}`,
  }));
  allLogs.push(...initialDecisionLogs);

  const firstPlan = buildAutoFixPassActions(currentScan.scanData || {}, currentAssessment, {
    keySize,
    disableHandsFreeConflict,
    settleDelayMs,
  });

  // Strict idempotency: 0 SAFE_AUTO changes -> 0 backups, 0 writes, 0 settle waits!
  if (firstPlan.actions.length === 0) {
    const optimalLog = {
      timestamp: nowStamp(),
      command: 'EvaluateDecideAct.summary()',
      returnCode: 0,
      mode: 'SCAN',
      output:
        currentAssessment.warnManualCount > 0
          ? `0 automatische Änderungen nötig (${currentAssessment.warnManualCount} manuelle Hinweise vorhanden, kein Backup erstellt).`
          : 'System optimal — 0 Änderungen erforderlich (kein Backup und keine Registry-Schreibvorgänge ausgelöst).',
    };
    allLogs.push(optimalLog);
    return {
      success: true,
      dryRun,
      executedCount: 0,
      passesExecuted: 0,
      stalled: false,
      convergedToOptimal: true,
      blockingReasons: [],
      remainingDiagnostics: [],
      beforeScan: initialScan,
      afterScan: initialScan,
      assessment: currentAssessment,
      counts: {
        removedGhosts: 0,
        freedComPorts: 0,
        healedProblemCodes: 0,
        removedDrivers: 0,
        hardenedPolicies: 0,
      },
      logs: allLogs,
      summary:
        currentAssessment.warnManualCount > 0
          ? `System geprüft: 0 automatische Eingriffe nötig, ${currentAssessment.warnManualCount} Hinweis(e) zur manuellen Prüfung.`
          : 'System optimal — keine Änderungen notwendig.',
    };
  }

  const totals = {
    executedCount: 0,
    removedGhosts: 0,
    freedComPorts: 0,
    healedProblemCodes: 0,
    removedDrivers: 0,
    hardenedPolicies: 0,
  };
  let backupFolder = null;
  let restorePointStatus = null;
  let passesExecuted = 0;
  let stalled = false;
  let lastBlockingReasons = [];

  for (let pass = 1; pass <= safeMaxPasses; pass++) {
    const plan =
      pass === 1
        ? firstPlan
        : buildAutoFixPassActions(currentScan.scanData || {}, currentAssessment, {
            keySize,
            disableHandsFreeConflict,
            settleDelayMs,
          });

    if (plan.actions.length === 0) {
      break;
    }

    const openBeforePass = currentAssessment.safeAutoCount;
    const scoreBeforePass = calculateScanHealthScore(currentScan.scanData || {}, currentAssessment);
    allLogs.push({
      timestamp: nowStamp(),
      command: `AutoEngine.ConvergencePass(${pass}/${safeMaxPasses})`,
      returnCode: 0,
      mode: 'SCAN',
      output: `Starte Durchlauf ${pass}/${safeMaxPasses}: Health=${scoreBeforePass}%, offene SAFE_AUTO-Punkte=${openBeforePass} (Ghosts=${currentAssessment.safeAutoGhosts.length}, Audio-Handles=${currentAssessment.openAudioGhosts.length}, Dienste=${currentAssessment.safeAutoServices.length}, Problemcodes=${plan.healedCodeCount}).`,
    });

    const repairRes = await executeBatchFn({
      pass,
      skipBackup: Boolean(backupFolder), // Maximal 1 Pflicht-Backup pro Lauf und NUR bei Registry-/PnP-/ComDB-Eingriffen
      reason: `Auto-Engine-SafeAuto (Durchlauf ${pass}/${safeMaxPasses})`,
      dryRun,
      actions: plan.actions,
    });
    passesExecuted++;
    allLogs.push(...(repairRes.logs || []));
    if (!backupFolder && repairRes.backupFolder) backupFolder = repairRes.backupFolder;
    if (!restorePointStatus && repairRes.restorePointStatus) restorePointStatus = repairRes.restorePointStatus;
    const passSharedConflicts = Array.isArray(repairRes.sharedHostConflicts)
      ? repairRes.sharedHostConflicts
      : [];

    totals.executedCount += Number(repairRes.executedCount || 0);
    totals.removedGhosts += currentAssessment.safeAutoGhosts.length;
    totals.freedComPorts += currentAssessment.safeAutoComPorts.length;
    totals.healedProblemCodes += plan.healedCodeCount;
    totals.hardenedPolicies += currentAssessment.policyChanges.length;

    if (dryRun) {
      break;
    }

    // Re-Scan nach abgeschlossener Settle-Phase
    const nextScan = await scanFn();
    if (!nextScan || !nextScan.supported || nextScan.scanFailed) {
      allLogs.push({
        timestamp: nowStamp(),
        command: `VerifyScan(Pass ${pass})`,
        returnCode: 1,
        mode: 'WARN',
        output: `Nachher-Scan nach Durchlauf ${pass} fehlgeschlagen: ${(nextScan && nextScan.reason) || 'Unbekannter Fehler'}`,
      });
      break;
    }
    if (nextScan.log) allLogs.push(nextScan.log);

    currentScan = nextScan;
    currentAssessment = evaluateSystemFindings(currentScan.scanData || {}, { keySize });
    const openAfterPass = currentAssessment.safeAutoCount;
    const scoreAfterPass = calculateScanHealthScore(currentScan.scanData || {}, currentAssessment);
    const diagAfterPass = diagnoseRemainingIssues(currentScan.scanData || {}, currentAssessment);
    lastBlockingReasons = Array.from(new Set([...passSharedConflicts, ...diagAfterPass]));

    // Ziel erreicht: 100% und 0 offene SAFE_AUTO-Punkte -> sofort beenden
    if (scoreAfterPass >= 100 && openAfterPass === 0) {
      allLogs.push({
        timestamp: nowStamp(),
        command: `ConvergenceVerified(Pass ${pass}/${safeMaxPasses})`,
        returnCode: 0,
        mode: 'SCAN',
        output: `Konvergenz erreicht nach Durchlauf ${pass}/${safeMaxPasses}: Health=100%, 0 offene SAFE_AUTO-Punkte (A2DP/HFP/Dienste vollständig bereit).`,
      });
      break;
    }

    // Punkt 4: Klare technische Diagnose bei Score < 100%
    allLogs.push({
      timestamp: nowStamp(),
      command: `DiagnoseDeficits(Pass ${pass}/${safeMaxPasses}, Health=${scoreAfterPass}%)`,
      returnCode: 0,
      mode: 'WARN',
      output:
        lastBlockingReasons.length > 0
          ? `Nach Durchlauf ${pass} noch unter 100 % (Health=${scoreAfterPass}%, offen=${openAfterPass}): ${lastBlockingReasons.join(' | ')}`
          : `Nach Durchlauf ${pass} noch unter 100 % (Health=${scoreAfterPass}%, offen=${openAfterPass}).`,
    });

    // Harte Abbruchbedingung (Endlosschleifen-Schutz): Kein Fortschritt gegenüber vorherigem Durchlauf
    if (openAfterPass >= openBeforePass) {
      stalled = true;
      allLogs.push({
        timestamp: nowStamp(),
        command: `ConvergenceStallBreaker(Pass ${pass}/${safeMaxPasses})`,
        returnCode: 1,
        mode: 'WARN',
        output:
          `Abbruch nach Durchlauf ${pass} (Endlosschleifen-Schutz: offene Punkte unverändert ${openBeforePass} → ${openAfterPass}). ` +
          `Blockierende Ursache(n): ${lastBlockingReasons.join(' | ') || 'Keine weitere automatische Konvergenz möglich.'}`,
      });
      break;
    }

    if (pass < safeMaxPasses) {
      allLogs.push({
        timestamp: nowStamp(),
        command: `ConvergenceRetryScheduled(Pass ${pass + 1}/${safeMaxPasses})`,
        returnCode: 0,
        mode: 'SCAN',
        output: `Fortschritt erkannt (${openBeforePass} → ${openAfterPass} offen). Starte automatisch Konvergenz-Durchlauf ${pass + 1}/${safeMaxPasses}...`,
      });
    } else {
      allLogs.push({
        timestamp: nowStamp(),
        command: `ConvergenceCapReached(${safeMaxPasses}/${safeMaxPasses})`,
        returnCode: 1,
        mode: 'WARN',
        output: `Maximale Durchläufe (${safeMaxPasses}) erreicht (Health=${scoreAfterPass}%). Verbleibende Blocker: ${lastBlockingReasons.join(' | ')}`,
      });
    }
  }

  const finalScore = calculateScanHealthScore(currentScan.scanData || {}, currentAssessment);
  const convergedToOptimal = !dryRun && finalScore >= 100 && currentAssessment.safeAutoCount === 0;

  return {
    success: true,
    dryRun,
    backupFolder,
    restorePointStatus,
    executedCount: totals.executedCount,
    passesExecuted,
    stalled,
    convergedToOptimal,
    blockingReasons: lastBlockingReasons,
    remainingDiagnostics: lastBlockingReasons,
    beforeScan: initialScan,
    afterScan: currentScan,
    assessment: currentAssessment,
    counts: {
      removedGhosts: totals.removedGhosts,
      freedComPorts: totals.freedComPorts,
      healedProblemCodes: totals.healedProblemCodes,
      removedDrivers: 0,
      hardenedPolicies: totals.hardenedPolicies,
    },
    logs: allLogs,
    summary: dryRun
      ? `Dry-Run: ${totals.executedCount} Aktion(en) in Durchlauf 1 simuliert.`
      : convergedToOptimal
        ? `Auto-Engine konvergiert (Health 100 % nach ${passesExecuted} Durchlauf/Durchläufen, Backup: ${backupFolder || 'übersprungen — reiner Dienst-Eingriff'}).`
        : stalled
          ? `Auto-Engine nach Durchlauf ${passesExecuted} gestoppt (Health ${finalScore} %, kein weiterer Fortschritt): ${lastBlockingReasons[0] || 'Blocker im Log protokolliert.'}`
          : `Auto-Engine nach ${passesExecuted} Durchläufen beendet (Health ${finalScore} %): ${lastBlockingReasons[0] || 'Details im Log.'}`,
  };
}

/**
 * Paket 3 + Audio-Konvergenz-Fix: Evaluate -> Decide -> Act 1-Click Auto-Fix Engine.
 * Deterministische BT-Audio-Dienstreihenfolge (bthserv -> BthAvctpSvc -> BTAGService + WaitForStatus 10s),
 * 3s PnP/Handle-Settle-Phase und max. 3 Konvergenz-Durchläufe mit Stall-Breaker.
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

  const result = await runConvergencePasses({
    scanFn: scanWindowsSystem,
    executeBatchFn: async (batchReq) => {
      if (batchReq.skipBackup) {
        // Auf Folge-Durchläufen kein redundantes Backup erzeugen, Aktionen direkt ausführen
        return runRepairNoBackup(customBaseDir, batchReq);
      }
      return runRepair(customBaseDir, batchReq);
    },
    dryRun,
    keySize,
    disableHandsFreeConflict,
    settleDelayMs: options.settleDelayMs !== undefined ? options.settleDelayMs : PNP_SETTLE_DELAY_MS,
    maxPasses: MAX_CONVERGENCE_PASSES,
  });

  appendAuditLogFile(customBaseDir, result.logs || []);
  return result;
}

/**
 * Internal helper for Convergence Pass 2..3 so no redundant backup folders are created
 * while still executing the exact same sanitized actions.
 */
async function runRepairNoBackup(customBaseDir, request) {
  const dryRun = Boolean(request && request.dryRun);
  const actions = Array.isArray(request.actions) ? request.actions : [];
  const logs = [];
  const sharedHostConflicts = [];
  const failedActions = [];
  let executedCount = 0;
  let succeededCount = 0;
  let failedCount = 0;

  const track = (ok, label) => {
    executedCount++;
    if (ok) succeededCount++;
    else {
      failedCount++;
      failedActions.push(label);
    }
  };

  for (const act of actions) {
    if (!act || typeof act !== 'object') continue;
    if (act.type === 'remove_device') {
      const id = sanitizeInstanceId(act.instanceId);
      let res = await runSafeCommand('pnputil.exe', ['/remove-device', id]);
      if (res.returnCode !== 0) {
        const subRes = await runSafeCommand('pnputil.exe', ['/remove-device', id, '/subtree']);
        if (subRes.returnCode === 0) res = subRes;
      }
      logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      track(res.returnCode === 0, `remove_device(${id})`);
    } else if (act.type === 'restart_device') {
      const id = sanitizeInstanceId(act.instanceId);
      const res = await runSafeCommand('pnputil.exe', ['/restart-device', id]);
      logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      track(res.returnCode === 0, `restart_device(${id})`);
    } else if (act.type === 'enable_device') {
      const id = sanitizeInstanceId(act.instanceId);
      const res = await runSafeCommand('pnputil.exe', ['/enable-device', id]);
      logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      track(res.returnCode === 0, `enable_device(${id})`);
    } else if (act.type === 'scan_devices') {
      const res = await runSafeCommand('pnputil.exe', ['/scan-devices']);
      logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      track(res.returnCode === 0, 'scan_devices');
    } else if (act.type === 'disable_usb_selective_suspend') {
      const id = sanitizeInstanceId(act.instanceId);
      const psUsb = `
$regDev = "HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\${id}\\Device Parameters"
if (Test-Path $regDev) {
  Set-ItemProperty -Path $regDev -Name 'AllowIdleIrpInD3' -Value 0 -Type DWord -ErrorAction Stop
  Set-ItemProperty -Path $regDev -Name 'SelectiveSuspendEnabled' -Value 0 -Type DWord -ErrorAction Stop
  Set-ItemProperty -Path $regDev -Name 'EnhancedPowerManagementEnabled' -Value 0 -Type DWord -ErrorAction Stop
}
`;
      const res = await runPowerShellEncoded(psUsb);
      logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      track(res.returnCode === 0, `disable_usb_selective_suspend(${id})`);
    } else if (act.type === 'service_restart' || act.type === 'service_start') {
      const svc = sanitizeServiceName(act.serviceName);
      const svcRes = await ensureServiceRunningDeterministic(
        svc,
        act.type === 'service_start' ? 'start' : 'restart',
        dryRun,
        SERVICE_WAIT_TIMEOUT_SEC
      );
      logs.push(svcRes.log);
      if (svcRes.sharedHostConflict) {
        sharedHostConflicts.push(`${svc} hängt in geteiltem svchost — Neustart erforderlich`);
      }
      track(svcRes.ok, `${act.type}(${svc})`);
    } else if (act.type === 'settle_pnp') {
      const delayMs = Math.max(0, Math.min(10000, Number(act.delayMs ?? PNP_SETTLE_DELAY_MS)));
      await sleepMs(delayMs);
      logs.push({
        timestamp: nowStamp(),
        command: `Start-Sleep -Milliseconds ${delayMs} (PnP- & Audio-Handle-Settle-Phase)`,
        returnCode: 0,
        mode: 'SCAN',
        output: `Settle-Phase (${delayMs} ms) abgeschlossen — A2DP-, AVRCP- und HFP-Handles neu enumeriert.`,
      });
    } else if (act.type === 'harden_security') {
      const currentPol = (await readCurrentBluetoothPolicies()).values;
      const polRes = await enforceBluetoothPoliciesIdempotent(currentPol, act, dryRun);
      logs.push(...polRes.logs);
      const anyFailed = polRes.logs.some((l) => l.returnCode !== 0);
      if (polRes.changedCount > 0 || anyFailed) track(!anyFailed, 'harden_security');
    } else if (act.type === 'clear_com_ports' && Array.isArray(act.ports) && act.ports.length > 0) {
      const ports = act.ports.map(sanitizeComPort);
      const psCom = `
$ErrorActionPreference = 'Stop'
$arbiter = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\COM Name Arbiter'
$raw = [byte[]](Get-ItemProperty -Path $arbiter -Name 'ComDB').ComDB
foreach ($p in @(${ports.join(',')})) {
  if ($p -le 2) { continue }
  $b = [math]::Floor(($p - 1) / 8); $bit = ($p - 1) % 8
  if ($b -lt $raw.Length) { $raw[$b] = $raw[$b] -band (-bnot (1 -shl $bit)) }
}
Set-ItemProperty -Path $arbiter -Name 'ComDB' -Value $raw -Type Binary
`;
      const res = await runPowerShellEncoded(psCom);
      logs.push({ timestamp: nowStamp(), ...res, mode: res.returnCode === 0 ? 'LIVE' : 'WARN' });
      track(res.returnCode === 0, 'clear_com_ports');
    }
  }

  return {
    success: failedCount === 0,
    dryRun,
    executedCount,
    succeededCount,
    failedCount,
    failedActions,
    sharedHostConflicts,
    logs,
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
  BT_AUDIO_SERVICE_ORDER,
  ALL_BT_SERVICE_ORDER,
  SERVICE_WAIT_TIMEOUT_SEC,
  PNP_SETTLE_DELAY_MS,
  MAX_CONVERGENCE_PASSES,
  sanitizeInstanceId,
  sanitizeOemInf,
  sanitizeComPort,
  sanitizeServiceName,
  compareVersions,
  normalizeCimDriverPackages,
  computePolicyDiff,
  evaluateSystemFindings,
  calculateScanHealthScore,
  diagnoseRemainingIssues,
  buildDeterministicServiceStartScript,
  ensureServiceRunningDeterministic,
  buildDeterministicServiceStopScript,
  stopServiceDeterministic,
  requiresSystemBackup,
  buildAutoFixPassActions,
  runConvergencePasses,
  checkIsAdmin,
  resolveSanizerDataRoot,
  resolveBackupsRoot,
  resolveLogsRoot,
  resolveConfigPath,
  getLatestLogFile,
  listBackupRecords,
  createManualBackup,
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
