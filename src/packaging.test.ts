// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Tiktakticus
// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();

function readRootFile(relPath: string): string {
  return fs.readFileSync(path.join(ROOT, relPath), 'utf8');
}

function walkFiles(dir: string): string[] {
  const skip = new Set(['node_modules', 'dist', 'dist_exe', '.git', '.playwright-cli', '.aistudio', 'backups']);
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

test('electron/main.cjs, preload.cjs, and repairEngine.cjs enforce security-by-design without shell interpolation', () => {
  const mainCjs = readRootFile('electron/main.cjs');
  assert.ok(mainCjs.includes('contextIsolation: true'));
  assert.ok(mainCjs.includes('nodeIntegration: false'));
  assert.ok(mainCjs.includes('sandbox: true'));
  assert.ok(mainCjs.includes("parsed.protocol === 'https:'"));
  assert.ok(mainCjs.includes('shell.openExternal'));
  assert.ok(mainCjs.includes('width: 1280'));
  assert.ok(mainCjs.includes('height: 840'));
  assert.ok(mainCjs.includes('minWidth: 960'));
  assert.ok(mainCjs.includes('minHeight: 680'));
  assert.ok(mainCjs.includes('autoHideMenuBar: true'));
  assert.ok(mainCjs.includes("'bt:get-environment'"));
  assert.ok(mainCjs.includes("'bt:scan-system'"));
  assert.ok(mainCjs.includes("'bt:run-repair'"));
  assert.ok(mainCjs.includes("'bt:run-auto-fix'"));
  assert.ok(mainCjs.includes("'bt:rollback-security'"));
  assert.ok(mainCjs.includes("'bt:open-backups-folder'"));
  assert.ok(mainCjs.includes("'bt:create-backup'"));
  assert.ok(mainCjs.includes("'bt:list-backups'"));
  assert.ok(mainCjs.includes("'bt:open-latest-log'"));
  assert.ok(mainCjs.includes("'bt:get-autostart'"));
  assert.ok(mainCjs.includes("'bt:set-autostart'"));
  assert.ok(mainCjs.includes("'bt:uninstall-cleanup'"));
  assert.ok(mainCjs.includes('requestSingleInstanceLock'));
  assert.ok(mainCjs.includes('new Tray'));
  assert.ok(mainCjs.includes('registerSchemesAsPrivileged'));
  assert.ok(mainCjs.includes('protocol.handle'));
  assert.ok(mainCjs.includes('did-fail-load'));
  assert.ok(mainCjs.includes('render-process-gone'));
  assert.equal(mainCjs.includes('getRuntimeBaseDir'), false, 'electron/main.cjs must never divert backups/logs to <exe-dir>');

  const mainTsx = readRootFile('src/main.tsx');
  assert.ok(mainTsx.includes('ErrorBoundary'));

  const preloadCjs = readRootFile('electron/preload.cjs');
  assert.ok(preloadCjs.includes('contextBridge.exposeInMainWorld'));
  assert.ok(preloadCjs.includes('btSanitizerElectron'));
  assert.ok(preloadCjs.includes('btSanitizer'));
  assert.ok(preloadCjs.includes('runAutoFix'));
  assert.ok(preloadCjs.includes('createBackup'));
  assert.ok(preloadCjs.includes('listBackups'));
  assert.ok(preloadCjs.includes('setAutostart'));
  assert.ok(preloadCjs.includes('runUninstallCleanup'));

  const engineCjs = readRootFile('electron/repairEngine.cjs');
  assert.ok(engineCjs.includes('execFile'));
  assert.equal(engineCjs.includes('shell: true'), false);
  assert.equal(engineCjs.includes("'/force'"), false);
  assert.ok(engineCjs.includes('UTF8_PS_PREAMBLE'));
  assert.ok(engineCjs.includes('Win32_PnPSignedDriver'));
  assert.ok(engineCjs.includes('Get-WindowsDriver'));
  assert.ok(engineCjs.includes('Win32_Service'));
  assert.ok(engineCjs.includes('normalizeCimDriverPackages'));
  assert.ok(engineCjs.includes('listBackupRecords'));
  assert.ok(engineCjs.includes('createManualBackup'));
  assert.ok(engineCjs.includes('computePolicyDiff'));
  assert.ok(engineCjs.includes('evaluateSystemFindings'));
  assert.ok(engineCjs.includes('setAutostartTask'));
  assert.ok(engineCjs.includes('runUninstallCleanup'));
  assert.ok(engineCjs.includes('sanitizeInstanceId'));
  assert.ok(engineCjs.includes('sanitizeOemInf'));
  assert.ok(engineCjs.includes('sanitizeComPort'));
  assert.ok(engineCjs.includes('runAutoFixAll'));
  assert.ok(engineCjs.includes('disable_usb_selective_suspend'));
  assert.ok(engineCjs.includes('service_stop'));
  assert.ok(engineCjs.includes('clean_ble_cache'));
  assert.ok(engineCjs.includes('enable_hfp_sco'));
  assert.ok(engineCjs.includes("'/subtree'"));
  assert.ok(engineCjs.includes('success: failedCount === 0'));
  assert.ok(engineCjs.includes('BT_AUDIO_SERVICE_ORDER'));
  assert.ok(engineCjs.includes('BthAvctpSvc'));
  assert.ok(engineCjs.includes('WaitForStatus'));
  assert.ok(engineCjs.includes('StopPending'));
  assert.ok(engineCjs.includes('requiresSystemBackup'));
  assert.ok(engineCjs.includes('Kein Registry-Eingriff — Backup übersprungen'));
  assert.ok(engineCjs.includes('PNP_SETTLE_DELAY_MS'));
  assert.ok(engineCjs.includes('runConvergencePasses'));
  assert.ok(engineCjs.includes('diagnoseRemainingIssues'));

  const liveMapperTs = readRootFile('src/engine/windowsLiveMapper.ts');
  assert.equal(liveMapperTs.includes('pid: state === \'RUNNING\' ? 1000'), false, 'windowsLiveMapper must never hardcode fake PID 1000');

  const appTsx = readRootFile('src/App.tsx');
  assert.ok(appTsx.includes('useState<boolean>(false)'), 'dryRun must default to false (Live-Modus)');
  assert.ok(appTsx.includes('BT-Sanitizer-AutoFix.ps1'));
  assert.ok(appTsx.includes('mapWindowsScanToSystemState'));
  assert.ok(appTsx.includes('createInitialLiveLoadingState'));
  assert.ok(appTsx.includes('handleSingleDeviceAction'));
});

test('all .ts, .tsx, and .cjs files begin with the unified 3-line MIT-SPDX header', () => {
  const files = walkFiles(ROOT).filter((f) => /\.(ts|tsx|cjs)$/.test(f));
  const missing: string[] = [];
  for (const file of files) {
    const firstThree = fs.readFileSync(file, 'utf8').split(/\r?\n/).slice(0, 3);
    if (
      firstThree[0] !== '// SPDX-License-Identifier: MIT' ||
      firstThree[1] !== '// Copyright (c) 2026 Tiktakticus' ||
      firstThree[2] !== '// https://github.com/chrisbinda99-a11y/bt-sanitizer-pro'
    ) {
      missing.push(path.relative(ROOT, file));
    }
  }
  assert.deepEqual(missing, []);
});

test('package.json electron-builder config, THIRD_PARTY_LICENSES.md, and compliance docs are complete and synced', () => {
  const pkg = JSON.parse(readRootFile('package.json'));
  assert.equal(pkg.main, 'electron/main.cjs');
  assert.equal(pkg.author, 'Tiktakticus');
  assert.equal(pkg.license, 'MIT');
  assert.equal(pkg.scripts['build:exe'], 'npm run build && electron-builder --win portable --x64');
  assert.ok(pkg.devDependencies.electron);
  assert.ok(pkg.devDependencies['electron-builder']);
  assert.equal(pkg.build.appId, `io.github.chrisbinda99-a11y.${pkg.name}`);
  assert.equal(pkg.build.copyright, 'Copyright © 2026 Tiktakticus');
  assert.equal(pkg.build.directories.output, 'dist_exe');
  assert.equal(pkg.build.win.icon, 'packaging/sanizer.ico');
  assert.deepEqual(pkg.build.win.target, ['portable']);
  assert.equal(pkg.build.win.requestedExecutionLevel, 'requireAdministrator');
  assert.equal(pkg.build.win.artifactName, '${productName}-v${version}-Windows-Portable.exe');

  for (const requiredFile of [
    'electron/**/*',
    'LICENSE',
    'PRIVACY.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'CHANGELOG.md',
    'THIRD_PARTY_LICENSES.md',
    'README.md',
  ]) {
    assert.ok(pkg.build.files.includes(requiredFile), `package.json build.files missing ${requiredFile}`);
    if (!requiredFile.includes('*')) {
      assert.ok(fs.existsSync(path.join(ROOT, requiredFile)), `Missing file ${requiredFile}`);
    }
  }

  const thirdParty = readRootFile('THIRD_PARTY_LICENSES.md');
  const allPackages = [
    ...Object.keys(pkg.dependencies ?? {}),
    ...Object.keys(pkg.devDependencies ?? {}),
  ];
  for (const dep of allPackages) {
    assert.ok(
      thirdParty.includes(dep),
      `THIRD_PARTY_LICENSES.md missing package ${dep}`
    );
  }
});

test('release readiness artifacts (sanizer.ico, build_release.ps1, version_info, uac_manifest, installer.iss, winget) are present and valid', () => {
  const icoBuf = fs.readFileSync(path.join(ROOT, 'packaging/sanizer.ico'));
  assert.equal(icoBuf.readUInt16LE(0), 0, 'ICO reserved header must be 0');
  assert.equal(icoBuf.readUInt16LE(2), 1, 'ICO type must be 1');
  assert.equal(icoBuf.readUInt16LE(4), 4, 'ICO must embed 4 resolutions (16, 32, 48, 256)');

  const releasePs1 = readRootFile('build_release.ps1');
  assert.ok(releasePs1.includes('Zero-PII'));
  assert.ok(releasePs1.includes('SHA256SUMS.txt'));
  assert.ok(releasePs1.includes('npm run build:exe'));

  const versionInfo = readRootFile('packaging/version_info.txt');
  assert.ok(versionInfo.includes('BT-Sanitizer Pro'));
  assert.ok(versionInfo.includes('Tiktakticus'));

  const uacManifest = readRootFile('packaging/uac_manifest.xml');
  assert.ok(uacManifest.includes('requireAdministrator'));
  assert.ok(uacManifest.includes('PerMonitorV2'));

  const iss = readRootFile('packaging/installer.iss');
  assert.ok(iss.includes('{autopf}\\Sanizer'));
  assert.ok(iss.includes('--uninstall-cleanup'));

  const wgVer = readRootFile('packaging/winget/Tiktakticus.Sanizer.yaml');
  const wgInst = readRootFile('packaging/winget/Tiktakticus.Sanizer.installer.yaml');
  const wgLoc = readRootFile('packaging/winget/Tiktakticus.Sanizer.locale.de-DE.yaml');
  assert.ok(wgVer.includes('PackageIdentifier: Tiktakticus.Sanizer'));
  assert.ok(wgInst.includes('InstallerType: inno'));
  assert.ok(wgLoc.includes('Publisher: Tiktakticus'));
});

test('1_KLICK_EXE_BAUEN.bat, packaging/build_exe.ps1, vite.config.ts, .gitignore, and GitHub workflows are properly configured', () => {
  const bat = readRootFile('1_KLICK_EXE_BAUEN.bat');
  assert.ok(bat.includes('set "PATH=C:\\Program Files\\nodejs;%PATH%"'));
  assert.ok(bat.includes('where node'));
  assert.ok(bat.includes('where npm'));
  assert.ok(bat.includes('https://nodejs.org/'));
  assert.ok(bat.includes('powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0packaging\\build_exe.ps1"'));

  const ps1 = readRootFile('packaging/build_exe.ps1');
  assert.ok(ps1.includes('$env:Path = "C:\\Program Files\\nodejs;$env:Path"'));
  assert.ok(ps1.includes('for ($Attempt = 1; $Attempt -le 3; $Attempt++)'));
  assert.ok(ps1.includes('Start-Sleep -Seconds 2'));
  assert.ok(ps1.includes('OneDrive'));
  assert.ok(ps1.includes('C:\\build'));
  assert.ok(ps1.includes('npm install --legacy-peer-deps'));
  assert.ok(ps1.includes('npm run build:exe'));
  assert.ok(ps1.includes('SHA256SUMS.txt'));
  assert.ok(ps1.includes('explorer.exe'));

  const viteCfg = readRootFile('vite.config.ts');
  assert.ok(viteCfg.includes("base: command === 'serve' ? '/' : './'"));
  assert.equal(viteCfg.includes('__dirname'), false);
  assert.ok(viteCfg.includes('import.meta.dirname'));

  const deployYml = readRootFile('.github/workflows/deploy.yml');
  assert.ok(deployYml.includes('contents: read'));
  assert.ok(deployYml.includes('pages: write'));
  assert.ok(deployYml.includes('id-token: write'));
  assert.ok(deployYml.includes('group: "pages"'));
  assert.ok(deployYml.includes('cancel-in-progress: false'));
  assert.ok(deployYml.includes('actions/configure-pages@v5'));
  assert.ok(deployYml.includes('actions/upload-pages-artifact@v3'));
  assert.ok(deployYml.includes('path: ./dist'));
  assert.ok(deployYml.includes('name: github-pages'));
  assert.ok(deployYml.includes('url: ${{ steps.deployment.outputs.page_url }}'));
  assert.ok(deployYml.includes('actions/deploy-pages@v4'));

  const ciYml = readRootFile('.github/workflows/ci-and-pages.yml');
  assert.ok(ciYml.includes("node-version: '22'"));
  assert.equal(ciYml.includes("cache: 'npm'"), false);
  assert.ok(ciYml.includes('npm install --legacy-peer-deps'));

  const yml = readRootFile('.github/workflows/build-windows-exe.yml');
  assert.ok(yml.includes('runs-on: windows-latest'));
  assert.ok(yml.includes('workflow_dispatch:'));
  assert.ok(yml.includes("'v*'"));
  assert.ok(yml.includes("node-version: '22'"));
  assert.equal(yml.includes("cache: 'npm'"), false);
  assert.ok(yml.includes('Remove-Item -Path "dist_exe" -Recurse -Force'));
  assert.ok(yml.includes('npm install --legacy-peer-deps'));
  assert.ok(yml.includes('npm run build:exe'));
  assert.ok(yml.includes('Get-FileHash'));
  assert.ok(yml.includes('actions/upload-artifact@v4'));

  const gitignore = readRootFile('.gitignore');
  assert.ok(gitignore.includes('dist_exe/'));
  assert.ok(gitignore.includes('backups/'));
});

test('repository contains zero email addresses and zero real secrets across all project files', () => {
  const emailRegex = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
  const secretRegex = /(AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{36}|sk-[0-9A-Za-z]{32,})/;
  const files = walkFiles(ROOT).filter(
    (f) =>
      !f.endsWith('bun.lock') &&
      !f.endsWith('package-lock.json') &&
      !f.endsWith('.ico') &&
      !f.endsWith('.png')
  );
  const emailHits: string[] = [];
  const secretHits: string[] = [];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    const matches = content.match(emailRegex);
    if (matches) {
      emailHits.push(`${path.relative(ROOT, file)}: ${matches.join(', ')}`);
    }
    if (secretRegex.test(content)) {
      secretHits.push(path.relative(ROOT, file));
    }
  }
  assert.deepEqual(emailHits, []);
  assert.deepEqual(secretHits, []);
});
