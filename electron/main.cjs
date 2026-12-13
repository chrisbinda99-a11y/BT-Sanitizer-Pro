// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// BT-Sanitizer Pro — Sichere Electron-Desktop-Hülle

const { app, BrowserWindow, shell } = require('electron');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const pkg = require('../package.json');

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
