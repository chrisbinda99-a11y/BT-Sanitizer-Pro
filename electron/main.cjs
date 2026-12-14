// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

const { app, BrowserWindow, ipcMain, Menu, nativeImage, Notification, shell, Tray } = require('electron');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const pkg = require('../package.json');
const {
  checkIsAdmin,
  getAutostartStatus,
  getLatestLogFile,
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

function getRuntimeBaseDir() {
  if (process.env.PORTABLE_EXECUTABLE_DIR) {
    return process.env.PORTABLE_EXECUTABLE_DIR;
  }
  if (app.isPackaged) {
    return path.dirname(app.getPath('exe'));
  }
  return path.resolve(__dirname, '..');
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
        const latest = getLatestLogFile(getRuntimeBaseDir());
        const target = latest || resolveLogsRoot(getRuntimeBaseDir());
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

async function setupTray() {
  if (tray) return;
  try {
    const status = await getAutostartStatus();
    autostartEnabledCache = Boolean(status.enabled);
  } catch {
    autostartEnabledCache = false;
  }
  tray = new Tray(createTrayStatusIcon(currentTrayStatus));
  tray.on('double-click', () => showMainWindowAndFocus());
  updateTrayAppearance('green', 'Bereit');
  rebuildTrayMenu();
}

async function runBackgroundOptimize(fromTrayMenu = false) {
  try {
    const res = await runAutoFixAll(getRuntimeBaseDir(), {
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
    const isAdmin = await checkIsAdmin();
    const autostart = await getAutostartStatus();
    autostartEnabledCache = Boolean(autostart.enabled);
    rebuildTrayMenu();
    return {
      isElectron: true,
      platform: process.platform,
      isWindows: process.platform === 'win32',
      isAdmin,
      appVersion: pkg.version || '1.0.0',
      backupsPath: resolveBackupsRoot(getRuntimeBaseDir()),
      logsPath: resolveLogsRoot(getRuntimeBaseDir()),
      autostartEnabled: autostartEnabledCache,
      autostartSupported: Boolean(autostart.supported),
    };
  });

  ipcMain.handle('bt:scan-system', async () => scanWindowsSystem());

  ipcMain.handle('bt:run-repair', async (_event, request) =>
    runRepair(getRuntimeBaseDir(), request)
  );

  ipcMain.handle('bt:run-auto-fix', async (_event, options) => {
    const res = await runAutoFixAll(getRuntimeBaseDir(), options);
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
    rollbackSecurity(getRuntimeBaseDir(), options)
  );

  ipcMain.handle('bt:open-backups-folder', async () => {
    const dir = resolveBackupsRoot(getRuntimeBaseDir());
    const err = await shell.openPath(dir);
    return { ok: !err, path: dir, error: err || null };
  });

  ipcMain.handle('bt:open-latest-log', async () => {
    const latest = getLatestLogFile(getRuntimeBaseDir());
    const target = latest || resolveLogsRoot(getRuntimeBaseDir());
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
    const res = await runUninstallCleanup(getRuntimeBaseDir(), options || {});
    autostartEnabledCache = false;
    rebuildTrayMenu();
    return res;
  });
}

function createMainWindow(showImmediately = !FLAG_TRAY) {
  const indexPath = path.join(__dirname, '../dist/index.html');
  const expectedIndexUrl = pathToFileURL(indexPath).href;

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
    const cleanTarget = url.split('#')[0];
    if (cleanTarget !== expectedIndexUrl) {
      event.preventDefault();
      if (isSafeExternalHttpsUrl(url)) {
        void shell.openExternal(url);
      }
    }
  });

  void win.loadFile(indexPath);
}

// Fast-path headless CLI flags (--help and --uninstall-cleanup)
if (FLAG_HELP) {
  printCliHelp();
  app.exit(0);
} else if (FLAG_UNINSTALL_CLEANUP) {
  app.whenReady().then(async () => {
    const res = await runUninstallCleanup(getRuntimeBaseDir(), {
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

    app.whenReady().then(async () => {
      registerIpcHandlers();
      await setupTray();
      createMainWindow(!FLAG_TRAY);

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
