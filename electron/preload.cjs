// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('btSanitizerElectron', {
  getEnvironment: () => ipcRenderer.invoke('bt:get-environment'),
  scanSystem: () => ipcRenderer.invoke('bt:scan-system'),
  runRepair: (request) => ipcRenderer.invoke('bt:run-repair', request),
  rollbackSecurity: (options) => ipcRenderer.invoke('bt:rollback-security', options),
  openBackupsFolder: () => ipcRenderer.invoke('bt:open-backups-folder'),
});
