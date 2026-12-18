// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

const { contextBridge, ipcRenderer } = require('electron');

const bridgeApi = {
  getEnvironment: () => ipcRenderer.invoke('bt:get-environment'),
  scanSystem: () => ipcRenderer.invoke('bt:scan-system'),
  runRepair: (request) => ipcRenderer.invoke('bt:run-repair', request),
  runAutoFix: (options) => ipcRenderer.invoke('bt:run-auto-fix', options),
  rollbackSecurity: (options) => ipcRenderer.invoke('bt:rollback-security', options),
  createBackup: (options) => ipcRenderer.invoke('bt:create-backup', options),
  listBackups: () => ipcRenderer.invoke('bt:list-backups'),
  openBackupsFolder: (subfolder) => ipcRenderer.invoke('bt:open-backups-folder', subfolder),
  openLatestLog: () => ipcRenderer.invoke('bt:open-latest-log'),
  getAutostartStatus: () => ipcRenderer.invoke('bt:get-autostart'),
  setAutostart: (enabled) => ipcRenderer.invoke('bt:set-autostart', Boolean(enabled)),
  runUninstallCleanup: (options) => ipcRenderer.invoke('bt:uninstall-cleanup', options),
  onTrayAction: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const handler = (_event, action) => callback(action);
    ipcRenderer.on('bt:tray-action', handler);
    return () => ipcRenderer.removeListener('bt:tray-action', handler);
  },
};

contextBridge.exposeInMainWorld('btSanitizerElectron', bridgeApi);
contextBridge.exposeInMainWorld('btSanitizer', bridgeApi);
