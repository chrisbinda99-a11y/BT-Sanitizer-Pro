// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

const { app, BrowserWindow, ipcMain, Menu, nativeImage, Notification, protocol, shell, Tray } = require('electron');
const fs = require('node:fs');
const path = require('node:path');
const pkg = require('../package.json');
const {
  checkIsAdmin,
  createManualBackup,
  getAutostartStatus,
  getLatestLogFile,
  listBackupRecords,
  resolveBackupsRoot,
  resolveLogsRoot,
  rollbackSecurity,
  runAutoFixAll,
  runRepair,
  runUninstallCleanup,
  scanWindowsSystem,
  setAutostartTask,
} = require('./repairEngine.cjs');

const APP_TITLE =
  (pkg.build && pkg.build.productName) || pkg.productName || pkg.name || 'BT-Sanitizer Pro';
const APP_PROTOCOL_SCHEME = 'app';
const APP_PROTOCOL_HOST = 'bt-sanitizer-pro';
const APP_ORIGIN = `${APP_PROTOCOL_SCHEME}://${APP_PROTOCOL_HOST}`;
const APP_INDEX_URL = `${APP_ORIGIN}/index.html`;

if (protocol && typeof protocol.registerSchemesAsPrivileged === 'function') {
  protocol.registerSchemesAsPrivileged([
    {
      scheme: APP_PROTOCOL_SCHEME,
      privileges: {
        standard: true,
        secure: true,
        supportFetchAPI: true,
        corsEnabled: true,
      },
    },
  ]);
}

const argv = process.argv.slice(1);
const FLAG_HELP = argv.includes('--help') || argv.includes('-h');
const FLAG_UNINSTALL_CLEANUP = argv.includes('--uninstall-cleanup');
const FLAG_REMOVE_BACKUPS = argv.includes('--remove-backups');
const FLAG_TRAY = argv.includes('--tray');
const FLAG_AUTO_OPTIMIZE = argv.includes('--auto-optimize');

let mainWindow = null;
let tray = null;
let isQuitting = false;
let autostartEnabledCache = false;
let currentTrayStatus = 'green'; // 'green' | 'yellow' | 'red'

function isSafeExternalHttpsUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function getMimeType(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const mimeMap = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.mjs': 'text/javascript; charset=utf-8',
    '.cjs': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.ico': 'image/x-icon',
    '.woff': 'font/woff',
    '.woff2': 'font/woff2',
    '.txt': 'text/plain; charset=utf-8',
    '.map': 'application/json; charset=utf-8',
  };
  return mimeMap[ext] || 'application/octet-stream';
}

function escapeHtml(text) {
  return String(text || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function appendRendererErrorLog(message) {
  try {
    const logsDir = resolveLogsRoot();
    fs.mkdirSync(logsDir, { recursive: true });
    const logPath = path.join(logsDir, 'renderer-error.log');
    fs.appendFileSync(logPath, `[${new Date().toISOString()}] ${message}\n`, 'utf8');
  } catch {
    // Logging must never crash the main process
  }
}

function buildFallbackErrorHtml(heading, detail) {
  const safeHeading = escapeHtml(heading);
  const safeDetail = escapeHtml(detail);
  return `<!doctype html>
<html lang="de">
<head><meta charset="utf-8" /><title>${escapeHtml(APP_TITLE)}</title></head>
<body style="margin:0;background:#0B0F17;color:#E6ECF5;font-family:'Segoe UI',system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;box-sizing:border-box;">
  <div style="max-width:560px;width:100%;background:#141A26;border:1px solid #3A2229;border-radius:10px;padding:24px;">
    <h1 style="margin:0 0 8px 0;font-size:17px;color:#F87171;">${safeHeading}</h1>
    <p style="margin:0 0 14px 0;font-size:13px;color:#9AA8BF;line-height:1.5;">Die Oberfläche konnte nicht vollständig geladen werden. Details wurden im Log-Ordner (%LOCALAPPDATA%\\Sanizer\\logs) gespeichert.</p>
    <pre style="margin:0 0 16px 0;padding:12px;background:#0B0F17;border:1px solid #243148;border-radius:6px;font-size:12px;color:#FCA5A5;white-space:pre-wrap;word-break:break-word;">${safeDetail}</pre>
    <button type="button" onclick="window.location.href='${APP_INDEX_URL}'" style="padding:8px 14px;background:#2B7FFF;color:#fff;border:0;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;">Erneut laden</button>
  </div>
</body>
</html>`;
}

function registerAppProtocol() {
  const distRoot = path.resolve(__dirname, '../dist');
  protocol.handle(APP_PROTOCOL_SCHEME, async (request) => {
    try {
      const reqUrl = new URL(request.url);
      if (reqUrl.host !== APP_PROTOCOL_HOST) {
        return new Response('Forbidden', { status: 403 });
      }
      let relPath = decodeURIComponent(reqUrl.pathname || '/');
      if (relPath === '/' || relPath === '') {
        relPath = '/index.html';
      }
      const safeRel = relPath.replace(/^\/+/, '');
      const resolved = path.resolve(distRoot, safeRel);
      const isInsideDist =
        resolved === distRoot || resolved.startsWith(`${distRoot}${path.sep}`);
      if (!isInsideDist) {
        return new Response('Forbidden', { status: 403 });
      }

      let targetPath = resolved;
      if (!fs.existsSync(targetPath) || !fs.statSync(targetPath).isFile()) {
        if (!path.extname(safeRel)) {
          targetPath = path.join(distRoot, 'index.html');
        } else {
          appendRendererErrorLog(`Asset nicht gefunden: ${safeRel}`);
          return new Response('Not Found', { status: 404 });
        }
      }

      if (!fs.existsSync(targetPath)) {
        appendRendererErrorLog(`dist/index.html fehlt unter ${distRoot}`);
        return new Response(
          buildFallbackErrorHtml(
            'Build-Artefakte fehlen (dist/index.html)',
            `Erwarteter Pfad: ${path.join(distRoot, 'index.html')}`
          ),
          { status: 500, headers: { 'content-type': 'text/html; charset=utf-8' } }
        );
      }

      const data = await fs.promises.readFile(targetPath);
      return new Response(data, {
        status: 200,
        headers: { 'content-type': getMimeType(targetPath) },
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      appendRendererErrorLog(`Protocol handler error for ${request.url}: ${msg}`);
      return new Response('Internal Server Error', { status: 500 });
    }
  });
}

function printCliHelp() {
  const helpText = [
    `${APP_TITLE} v${pkg.version || '1.0.0'} — Wissenschaftliches Windows-Bluetooth-Diagnose- & Auto-Fix-Tool`,
    'Copyright (c) 2026 Tiktakticus · https://github.com/chrisbinda99-a11y/bt-sanitizer-pro',
    '',
    'Aufruf-Parameter (CLI):',
    '  --tray                 Startet minimiert im Windows-System-Tray (Hintergrund-Waechter)',
    '  --auto-optimize        Fuehrt beim Start Evaluate->Decide->Act fuer SAFE_AUTO aus',
    '  --uninstall-cleanup    Entfernt Task \\SanizerAutoGuard sowie App-Logs/Config (Backups bleiben)',
    '  --remove-backups       Optional zusammen mit --uninstall-cleanup zum Loeschen der Backups',
    '  --help, -h             Zeigt diese Hilfe an',
    '',
    'Laufzeit-Pfade (Zero-PII, getrennt vom Programmordner):',
    '  Backups: %LOCALAPPDATA%\\Sanizer\\backups',
    '  Logs:    %LOCALAPPDATA%\\Sanizer\\logs',
    '  Config:  %LOCALAPPDATA%\\Sanizer\\config.json',
  ].join('\n');
  process.stdout.write(`${helpText}\n`);
}

function createTrayStatusIcon(status) {
  // 16x16 BGRA raw pixel buffer for crisp cross-DPI status indicator
  const size = 16;
  const buf = Buffer.alloc(size * size * 4);
  const colors = {
    green: [0x5e, 0xc5, 0x22], // #22C55E (B, G, R)
    yellow: [0x0b, 0x9e, 0xf5], // #F59E0B (B, G, R)
    red: [0x44, 0x44, 0xef], // #EF4444 (B, G, R)
  };
  const [b, g, r] = colors[status] || colors.green;
  const cx = 7.5;
  const cy = 7.5;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const idx = (y * size + x) * 4;
      const dist = Math.hypot(x - cx, y - cy);
      if (dist <= 6.2) {
        buf[idx] = b;
        buf[idx + 1] = g;
        buf[idx + 2] = r;
        buf[idx + 3] = 255;
      } else if (dist <= 7.2) {
        // Subtle dark border ring for light & dark Windows taskbars
        buf[idx] = 0x22;
        buf[idx + 1] = 0x16;
        buf[idx + 2] = 0x10;
        buf[idx + 3] = 220;
      } else {
        buf[idx + 3] = 0;
      }
    }
  }
  return nativeImage.createFromBuffer(buf, { width: size, height: size });
}

function showTrayNotification(title, body) {
  try {
    if (Notification.isSupported()) {
      new Notification({ title, body }).show();
    }
  } catch {
    // Notifications are best-effort on Windows
  }
}

function showMainWindowAndFocus(trayAction) {
  if (!mainWindow || mainWindow.isDestroyed()) {
    createMainWindow(true);
  }
  if (!mainWindow) return;
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
  if (trayAction) {
    mainWindow.webContents.send('bt:tray-action', trayAction);
  }
}

function updateTrayAppearance(status, tooltipDetail) {
  currentTrayStatus = status;
  if (!tray) return;
  tray.setImage(createTrayStatusIcon(status));
  const prefix =
    status === 'red'
      ? `${APP_TITLE} — Fehler erkannt`
      : status === 'yellow'
        ? `${APP_TITLE} — Manuelle Prüfung empfohlen`
        : `${APP_TITLE} — System optimal`;
  tray.setToolTip(tooltipDetail ? `${prefix}: ${tooltipDetail}` : prefix);
}

function rebuildTrayMenu() {
  if (!tray) return;
  const menu = Menu.buildFromTemplate([
    {
      label: 'Öffnen',
      click: () => showMainWindowAndFocus(),
    },
    {
      label: 'Jetzt prüfen & optimieren',
      click: () => {
        void runBackgroundOptimize(true);
      },
    },
    {
      label: 'Anleitung & Hilfe',
      click: () => showMainWindowAndFocus('open-guide'),
    },
    {
      label: 'Letztes Log öffnen',
      click: () => {
        const latest = getLatestLogFile();
        const target = latest || resolveLogsRoot();
        void shell.openPath(target);
      },
    },
    { type: 'separator' },
    {
      label: 'Autostart beim Windows-Start',
      type: 'checkbox',
      checked: autostartEnabledCache,
      click: async (menuItem) => {
        const res = await setAutostartTask(menuItem.checked, app.getPath('exe'));
        autostartEnabledCache = Boolean(res.enabled);
        rebuildTrayMenu();
        if (!res.ok) {
          showTrayNotification(APP_TITLE, res.message);
        }
      },
    },
    { type: 'separator' },
    {
      label: 'Beenden',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
}

function setupTray() {
  if (tray) return;
  try {
    tray = new Tray(createTrayStatusIcon(currentTrayStatus));
    tray.on('double-click', () => showMainWindowAndFocus());
    updateTrayAppearance('green', 'Bereit');
    rebuildTrayMenu();

    // Refresh autostart checkbox asynchronously so PowerShell never blocks window creation
    void getAutostartStatus()
      .then((status) => {
        autostartEnabledCache = Boolean(status && status.enabled);
        rebuildTrayMenu();
      })
      .catch(() => {
        autostartEnabledCache = false;
      });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    appendRendererErrorLog(`Tray-Initialisierung übersprungen: ${msg}`);
    tray = null;
  }
}

async function runBackgroundOptimize(fromTrayMenu = false) {
  try {
    const res = await runAutoFixAll(undefined, {
      dryRun: false,
      keySize: 16,
      disableHandsFreeConflict: false,
    });
    if (!res.success) {
      updateTrayAppearance('red', res.summary || 'Scan/Auto-Fix fehlgeschlagen');
      showTrayNotification(`${APP_TITLE} — Hinweis`, res.summary || 'Auto-Optimierung meldete einen Fehler.');
      return res;
    }

    const counts = res.counts || {};
    const totalChanges =
      (counts.removedGhosts || 0) +
      (counts.freedComPorts || 0) +
      (counts.healedProblemCodes || 0) +
      (counts.hardenedPolicies || 0);
    const warnCount = (res.assessment && res.assessment.warnManualCount) || 0;

    if (warnCount > 0) {
      updateTrayAppearance('yellow', `${warnCount} manuelle Hinweise`);
      showTrayNotification(
        `${APP_TITLE} — Manuelle Prüfung`,
        `${totalChanges} sichere Optimierung(en) erledigt, ${warnCount} Hinweis(e) warten auf Prüfung.`
      );
    } else if (totalChanges > 0) {
      updateTrayAppearance('green', `${totalChanges} Optimierung(en) angewendet`);
      showTrayNotification(
        `${APP_TITLE} — Bereinigt`,
        `${totalChanges} Bluetooth-Problem(e) automatisch und sicher behoben.`
      );
    } else {
      updateTrayAppearance('green', 'System optimal');
      if (fromTrayMenu) {
        showTrayNotification(`${APP_TITLE} — Optimal`, 'System optimal — keine Änderungen nötig.');
      }
    }

    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.webContents.send('bt:tray-action', 'refresh-scan');
    }
    return res;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    updateTrayAppearance('red', msg);
    showTrayNotification(`${APP_TITLE} — Fehler`, msg);
    return null;
  }
}

function registerIpcHandlers() {
  ipcMain.handle('bt:get-environment', async () => {
    const [isAdmin, autostart] = await Promise.all([
      checkIsAdmin().catch(() => false),
      getAutostartStatus().catch(() => ({ supported: false, enabled: false })),
    ]);
    autostartEnabledCache = Boolean(autostart && autostart.enabled);
    rebuildTrayMenu();
    return {
      isElectron: true,
      platform: process.platform,
      isWindows: process.platform === 'win32',
      isAdmin: Boolean(isAdmin),
      appVersion: pkg.version || '1.0.0',
      backupsPath: resolveBackupsRoot(),
      logsPath: resolveLogsRoot(),
      autostartEnabled: autostartEnabledCache,
      autostartSupported: Boolean(autostart && autostart.supported),
    };
  });

  ipcMain.handle('bt:scan-system', async () => scanWindowsSystem());

  ipcMain.handle('bt:run-repair', async (_event, request) =>
    runRepair(undefined, request)
  );

  ipcMain.handle('bt:run-auto-fix', async (_event, options) => {
    const res = await runAutoFixAll(undefined, options);
    if (!res.success) {
      updateTrayAppearance('red', res.summary);
    } else if (res.assessment && res.assessment.warnManualCount > 0) {
      updateTrayAppearance('yellow', `${res.assessment.warnManualCount} Hinweise`);
    } else {
      updateTrayAppearance('green', 'System optimal');
    }
    return res;
  });

  ipcMain.handle('bt:rollback-security', async (_event, options) =>
    rollbackSecurity(undefined, options)
  );

  ipcMain.handle('bt:create-backup', async (_event, options) =>
    createManualBackup(undefined, options || {})
  );

  ipcMain.handle('bt:list-backups', async () => listBackupRecords(undefined));

  ipcMain.handle('bt:open-backups-folder', async (_event, subfolder) => {
    const rootDir = resolveBackupsRoot();
    let targetDir = rootDir;
    if (typeof subfolder === 'string' && subfolder.trim().length > 0) {
      const candidate = path.resolve(rootDir, path.basename(subfolder.trim()));
      if (candidate.startsWith(`${rootDir}${path.sep}`) && fs.existsSync(candidate)) {
        targetDir = candidate;
      }
    }
    const err = await shell.openPath(targetDir);
    return { ok: !err, path: targetDir, error: err || null };
  });

  ipcMain.handle('bt:open-latest-log', async () => {
    const latest = getLatestLogFile();
    const target = latest || resolveLogsRoot();
    const err = await shell.openPath(target);
    return { ok: !err, path: target, error: err || null };
  });

  ipcMain.handle('bt:get-autostart', async () => {
    const status = await getAutostartStatus();
    autostartEnabledCache = Boolean(status.enabled);
    rebuildTrayMenu();
    return status;
  });

  ipcMain.handle('bt:set-autostart', async (_event, enabled) => {
    const res = await setAutostartTask(Boolean(enabled), app.getPath('exe'));
    autostartEnabledCache = Boolean(res.enabled);
    rebuildTrayMenu();
    return res;
  });

  ipcMain.handle('bt:uninstall-cleanup', async (_event, options) => {
    const res = await runUninstallCleanup(undefined, options || {});
    autostartEnabledCache = false;
    rebuildTrayMenu();
    return res;
  });
}

function createMainWindow(showImmediately = !FLAG_TRAY) {
  let crashRecoveryAttempts = 0;

  const win = new BrowserWindow({
    width: 1280,
    height: 840,
    minWidth: 960,
    minHeight: 680,
    show: showImmediately,
    title: APP_TITLE,
    autoHideMenuBar: true,
    backgroundColor: '#0B0F17',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      allowRunningInsecureContent: false,
    },
  });

  mainWindow = win;

  // Minimize to System Tray instead of quitting on Window Close (X)
  win.on('close', (event) => {
    if (!isQuitting && tray) {
      event.preventDefault();
      win.hide();
    }
  });

  win.on('closed', () => {
    if (mainWindow === win) mainWindow = null;
  });

  win.webContents.setWindowOpenHandler(({ url }) => {
    if (isSafeExternalHttpsUrl(url)) {
      void shell.openExternal(url);
    }
    return { action: 'deny' };
  });

  win.webContents.on('will-navigate', (event, url) => {
    if (url.startsWith(`${APP_ORIGIN}/`)) {
      return;
    }
    event.preventDefault();
    if (isSafeExternalHttpsUrl(url)) {
      void shell.openExternal(url);
    }
  });

  win.webContents.on('did-fail-load', (_event, errorCode, errorDescription, validatedURL, isMainFrame) => {
    if (!isMainFrame || errorCode === -3) return;
    const summary = `did-fail-load (${errorCode}): ${errorDescription} [${validatedURL}]`;
    appendRendererErrorLog(summary);
    const html = buildFallbackErrorHtml('Oberfläche konnte nicht geladen werden', summary);
    void win.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(html)}`);
  });

  win.webContents.on('render-process-gone', (_event, details) => {
    const summary = `render-process-gone: reason=${details.reason}, exitCode=${details.exitCode}`;
    appendRendererErrorLog(summary);
    if (crashRecoveryAttempts < 1 && !win.isDestroyed()) {
      crashRecoveryAttempts += 1;
      void win.loadURL(APP_INDEX_URL);
    }
  });

  void win.loadURL(APP_INDEX_URL).catch((err) => {
    const msg = err instanceof Error ? err.message : String(err);
    appendRendererErrorLog(`loadURL Fehler: ${msg}`);
  });
}

// Fast-path headless CLI flags (--help and --uninstall-cleanup)
if (FLAG_HELP) {
  printCliHelp();
  app.exit(0);
} else if (FLAG_UNINSTALL_CLEANUP) {
  app.whenReady().then(async () => {
    const res = await runUninstallCleanup(undefined, {
      removeLogs: true,
      removeBackups: FLAG_REMOVE_BACKUPS,
    });
    process.stdout.write(`${res.summary}\n`);
    app.exit(0);
  });
} else {
  // Single-Instance Guard (Paket 4)
  const gotLock = app.requestSingleInstanceLock();
  if (!gotLock) {
    app.quit();
  } else {
    app.on('second-instance', (_event, commandLine) => {
      if (commandLine.includes('--auto-optimize')) {
        void runBackgroundOptimize(false);
      } else {
        showMainWindowAndFocus();
      }
    });

    app.on('before-quit', () => {
      isQuitting = true;
    });

    app.whenReady().then(() => {
      registerAppProtocol();
      registerIpcHandlers();
      createMainWindow(!FLAG_TRAY);
      setupTray();

      if (FLAG_AUTO_OPTIMIZE) {
        void runBackgroundOptimize(false);
      }

      app.on('activate', () => {
        showMainWindowAndFocus();
      });
    });

    app.on('window-all-closed', () => {
      if (isQuitting && process.platform !== 'darwin') {
        app.quit();
      }
    });
  }
}
