// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

const { app, BrowserWindow, ipcMain, shell } = require('electron');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const pkg = require('../package.json');
const {
  checkIsAdmin,
  resolveBackupsRoot,
  rollbackSecurity,
  runRepair,
  scanWindowsSystem,
} = require('./repairEngine.cjs');

const APP_TITLE =
  (pkg.build && pkg.build.productName) || pkg.productName || pkg.name || 'BT-Sanitizer Pro';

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

function registerIpcHandlers() {
  ipcMain.handle('bt:get-environment', async () => {
    const isAdmin = await checkIsAdmin();
    return {
      isElectron: true,
      platform: process.platform,
      isWindows: process.platform === 'win32',
      isAdmin,
      appVersion: pkg.version || '1.0.0',
      backupsPath: resolveBackupsRoot(getRuntimeBaseDir()),
    };
  });

  ipcMain.handle('bt:scan-system', async () => scanWindowsSystem());

  ipcMain.handle('bt:run-repair', async (_event, request) =>
    runRepair(getRuntimeBaseDir(), request)
  );

  ipcMain.handle('bt:rollback-security', async (_event, options) =>
    rollbackSecurity(getRuntimeBaseDir(), options)
  );

  ipcMain.handle('bt:open-backups-folder', async () => {
    const dir = resolveBackupsRoot(getRuntimeBaseDir());
    const err = await shell.openPath(dir);
    return { ok: !err, path: dir, error: err || null };
  });
}

function createMainWindow() {
  const indexPath = path.join(__dirname, '../dist/index.html');
  const expectedIndexUrl = pathToFileURL(indexPath).href;

  const win = new BrowserWindow({
    width: 1280,
    height: 840,
    minWidth: 960,
    minHeight: 680,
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

app.whenReady().then(() => {
  registerIpcHandlers();
  createMainWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
